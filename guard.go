package main

// Automatische IP-Sperre. Das Panel wertet das Access-Log aus und legt die Liste der gesperrten
// Adressen ab, ein eigener Root-Dienst lädt sie in nftables. Diese Regeln liegen getrennt von der
// Ländersperre in einer eigenen Tabelle, damit das Neuladen nur wenige Millisekunden dauert und
// auch dann klappt, während der Update-Agent gerade arbeitet.
//
// Die Erkennung arbeitet nur mit dem, was im Log steht. Anwendungen, die ein falsches Passwort
// mit Status 200 beantworten, lassen sich an Anmeldefehlern daher nicht erkennen.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	banTable       = "pk95proxy_bans"
	banRequestName = "bans-request"
	banDataName    = "bans.json"
	banStatusName  = "bans-status.json"
	maxBans        = 100_000
	maxBanFileSize = 16 << 20

	maxGuardWindows  = 50_000
	guardReload      = 30 * time.Second
	guardPreviewSpan = 24 * time.Hour
	guardPreviewRows = 500_000
	banKeepExpired   = 90 * 24 * time.Hour
	banNotifyEvery   = time.Hour
	// So weit zurück sucht das Panel beim Start nach Hosts, die WordPress und Co. wirklich ausliefern.
	servedLookback = 7 * 24 * time.Hour
	servedMaxRows  = 200_000

	banReasonScan     = "scan"
	banReasonNotFound = "not_found"
	banReasonAuth     = "auth"
	banReasonUnknown  = "unknown_hosts"
	banReasonRepeat   = "repeat"
	banReasonWaf      = "waf"
	banReasonManual   = "manual"

	banSourceAuto   = "auto"
	banSourceManual = "manual"
)

// GuardConfig enthält die Schwellen pro Zeitfenster. 0 schaltet eine einzelne Regel ab.
type GuardConfig struct {
	Enabled       bool `json:"enabled"`
	WindowMinutes int  `json:"window_minutes"`
	ScanHits      int  `json:"scan_hits"`
	NotFound      int  `json:"not_found"`
	AuthFails     int  `json:"auth_fails"`
	UnknownHosts  int  `json:"unknown_hosts"`
	// Dieselbe Seite oder Anmeldung immer wieder, neu in 1.6.0.
	RepeatHits int `json:"repeat_hits"`
	// Von der WAF geblockte Anfragen (nur Modus block), neu in 1.8.0.
	WafBlocks int      `json:"waf_blocks"`
	BanHours  int      `json:"ban_hours"`
	Exempt    []string `json:"exempt"`
	Notify    bool     `json:"notify"`
}

func defaultGuardConfig() GuardConfig {
	return GuardConfig{
		Enabled: true, WindowMinutes: 10, ScanHits: 3, NotFound: 30, AuthFails: 30, UnknownHosts: 5,
		RepeatHits: 30, WafBlocks: 10, BanHours: 24, Exempt: []string{},
	}
}

func (c *GuardConfig) Validate() error {
	check := func(v, lo, hi int, name string) error {
		if v != 0 && (v < lo || v > hi) {
			return invalid("%s muss 0 (aus) oder zwischen %d und %d sein", name, lo, hi)
		}
		return nil
	}
	if c.WindowMinutes < 1 || c.WindowMinutes > 120 {
		return invalid("Das Zeitfenster muss zwischen 1 und 120 Minuten liegen")
	}
	if c.BanHours < 1 || c.BanHours > 8760 {
		return invalid("Die Sperrdauer muss zwischen 1 und 8760 Stunden liegen")
	}
	for _, e := range []error{
		check(c.ScanHits, 1, 100, "Scan-Pfade"),
		check(c.NotFound, 5, 1000, "Nicht gefundene Seiten"),
		check(c.AuthFails, 3, 1000, "Anmeldefehler"),
		check(c.UnknownHosts, 2, 100, "Unbekannte Hostnamen"),
		check(c.RepeatHits, 10, 1000, "Wiederholungen"),
		check(c.WafBlocks, 1, 1000, "WAF-Blocks"),
	} {
		if e != nil {
			return e
		}
	}
	exempt, err := normalizeCIDRs(c.Exempt)
	if err != nil {
		return err
	}
	c.Exempt = exempt
	return nil
}

func (d *DB) loadGuardConfig(q querier) (GuardConfig, error) {
	c := defaultGuardConfig()
	raw, err := getSetting(q, "guard_config")
	if err != nil || raw == "" {
		return c, err
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return defaultGuardConfig(), err
	}
	if c.Exempt == nil {
		c.Exempt = []string{}
	}
	return c, nil
}

// --- Erkennung -----------------------------------------------------------

// Diese Pfade hat kein Mensch und keine Anwendung auf einem fremden Server zu suchen. Sie zählen
// auch bei Status 200, weil viele Single-Page-Apps auf alles ihre Startseite ausliefern.
var scanPathRe = regexp.MustCompile(`(?:^|/)\.(?:env(?:[._/-]|$)|git(?:/|$|ignore$|config$|-credentials$)|svn/|hg/|aws/|ssh/|docker/|kube/|npmrc$|htpasswd$|htaccess$|ds_store$|config/gcloud|bash_history$|vscode/|idea/)|phpinfo|php-?info\.php|/wp-config|/vendor/phpunit|/boaform|/shell\.php|/etc/passwd|\.\./|%2e%2e`)

// Diese Pfade gibt es bei manchen echten Anwendungen, etwa WordPress oder der CGI-Oberfläche
// von NUT. Sie zählen darum nur, wenn der Server sie nicht ausliefert: bei 4xx immer, bei 3xx
// nur auf Hosts, die diese Anwendung nie mit 2xx ausgeliefert haben. Viele Anwendungen leiten
// jede unbekannte Adresse zur Anmeldung weiter, ein Scanner sieht dann nur 302.
var scanFamilies = []struct {
	name string
	re   *regexp.Regexp
}{
	// Auch die Suche nach Benutzern: /wp-json/wp/v2/users, /wp-json/buddypress/v1/members,
	// /wp-sitemap-users-1.xml, /author-sitemap.xml.
	{"wordpress", regexp.MustCompile(`/wp-(?:login\.php|admin|content|includes|json(?:/|$)|sitemap)|/xmlrpc\.php|/author-sitemap\.xml`)},
	{"phpmyadmin", regexp.MustCompile(`/phpmyadmin|/pma/`)},
	{"adminer", regexp.MustCompile(`/adminer`)},
	{"cgi", regexp.MustCompile(`/cgi-bin/`)},
	{"php-probe", regexp.MustCompile(`/(?:info|test|pi|p|php|i|phpversion|server-info|server-status)\.php`)},
	{"actuator", regexp.MustCompile(`/actuator`)},
	{"solr", regexp.MustCompile(`/solr/`)},
	{"tomcat", regexp.MustCompile(`/manager/html`)},
	{"exchange", regexp.MustCompile(`/owa/|/ecp/`)},
}

// scanFamily nennt die Anwendung zu einem Pfad aus scanFamilies, sonst "". path ist klein geschrieben.
func scanFamily(path string) string {
	for _, f := range scanFamilies {
		if f.re.MatchString(path) {
			return f.name
		}
	}
	return ""
}

// servedFamilies merkt sich je Host die Anwendungen aus scanFamilies, die er mit 2xx ausgeliefert hat.
type servedFamilies map[string]map[string]bool

func (s servedFamilies) learn(host, family string) {
	if len(s) >= maxGuardWindows && s[host] == nil {
		return
	}
	if s[host] == nil {
		s[host] = map[string]bool{}
	}
	s[host][family] = true
}

// Anmeldungen mancher Anwendungen, die falsche Passwörter mit 400 oder 422 beantworten.
var loginPathRe = regexp.MustCompile(`login|signin|sign-in|/auth|token|session`)

type banDecision struct {
	Key     string `json:"ip"`
	Reason  string `json:"reason"`
	Detail  string `json:"detail"`
	Host    string `json:"host"`
	Country string `json:"country"`
	TS      int64  `json:"ts"`
}

type ipWindow struct {
	start    int64
	total    int
	notFound int
	auth     int
	scan     map[uint64]struct{}
	missing  map[uint64]struct{}
	unknown  map[uint64]struct{}
	// Von der WAF geblockte Anfragen.
	wafBlocks int
	// Seiten und Anmeldungen je Host und Pfad, für die Regel Wiederholung.
	pages   int
	repeats map[uint64]*repeatCount
}

type repeatCount struct {
	n     int
	first int64
}

// Anmeldeformulare für die Regel Wiederholung. Enger als loginPathRe: Token- und Session-Endpunkte
// fragen Anwendungen regelmäßig von selbst ab.
var repeatLoginRe = regexp.MustCompile(`login|signin|sign-in`)

// isRepeatable: Nur Seiten und abgeschickte Anmeldeformulare zählen für die Wiederholung. Assets,
// Livewire und Abfragen von Schnittstellen wiederholen sich bei normalen Anwendungen ständig.
// Ein POST auf die Anmeldung zählt auch mit Status 200: So antworten viele Anwendungen auf ein
// falsches Passwort.
func isRepeatable(r RequestRow, path string) bool {
	return r.IsPage || (r.Method == http.MethodPost && repeatLoginRe.MatchString(path))
}

func hashString(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// addBounded begrenzt die Größe der Mengen. Mehr als die Schwelle muss niemand zählen.
func addBounded(m map[uint64]struct{}, s string) map[uint64]struct{} {
	if m == nil {
		m = map[uint64]struct{}{}
	}
	if len(m) < 2048 {
		m[hashString(s)] = struct{}{}
	}
	return m
}

// detector wertet Zugriffe aus. Er rechnet nur mit den Zeitstempeln der Zeilen und lässt sich
// darum auch über gespeicherte Zugriffe laufen.
type detector struct {
	cfg     GuardConfig
	known   map[string]bool
	exempt  []netip.Prefix
	banned  map[string]bool
	windows map[string]*ipWindow
	served  servedFamilies
}

func newDetector(cfg GuardConfig, known map[string]bool, exempt []netip.Prefix, banned map[string]bool) *detector {
	if banned == nil {
		banned = map[string]bool{}
	}
	return &detector{cfg: cfg, known: known, exempt: exempt, banned: banned, windows: map[string]*ipWindow{}, served: servedFamilies{}}
}

// banKey liefert die zu sperrende Einheit: IPv4 einzeln, IPv6 als /64, weil einem einzelnen
// Anschluss dort ein ganzes Netz gehört und Scanner darin beliebig wechseln können.
func banKey(raw string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap().WithZone("")
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	p, err := addr.Prefix(bits)
	return p, err == nil
}

func prefixKey(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// parseBanTarget ist die Umkehrung von prefixKey und nimmt auch einzelne Adressen an.
func parseBanTarget(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func overlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, e := range list {
		if e.Overlaps(p) {
			return true
		}
	}
	return false
}

func parsePrefixes(lists ...[]string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, list := range lists {
		for _, s := range list {
			if p, err := parseBanTarget(s); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func (d *detector) sweep(now int64) {
	window := int64(d.cfg.WindowMinutes) * 60_000
	for k, w := range d.windows {
		if now-w.start > window {
			delete(d.windows, k)
		}
	}
	// Mehr aktive Adressen als erwartet: lieber Zählerstände verlieren als den Speicher füllen.
	if len(d.windows) > maxGuardWindows {
		d.windows = map[string]*ipWindow{}
	}
}

// feed verarbeitet eine Zeile und meldet eine neue Sperre, sobald eine Regel auslöst.
// window liefert das Zeitfenster einer Adresse, oder nil, wenn sie nie gesperrt wird oder es schon ist.
func (d *detector) window(ip string, ts int64) (string, *ipWindow) {
	prefix, ok := banKey(ip)
	if !ok || !blockable(prefix) || overlapsAny(prefix, d.exempt) {
		return "", nil
	}
	key := prefixKey(prefix)
	if d.banned[key] {
		return "", nil
	}
	window := int64(d.cfg.WindowMinutes) * 60_000
	w := d.windows[key]
	if w == nil || ts-w.start > window {
		if w == nil && len(d.windows) >= maxGuardWindows {
			d.sweep(ts)
		}
		w = &ipWindow{start: ts}
		d.windows[key] = w
	}
	return key, w
}

func (d *detector) ban(key string, dec banDecision) *banDecision {
	d.banned[key] = true
	delete(d.windows, key)
	dec.Key = key
	return &dec
}

// feedWaf zählt einen von der WAF geblockten Zugriff. Treffer im Modus detect zählen nicht.
func (d *detector) feedWaf(ev WafEvent) *banDecision {
	if ev.Action != wafActionBlocked || d.cfg.WafBlocks <= 0 {
		return nil
	}
	key, w := d.window(ev.IP, ev.TS)
	if w == nil {
		return nil
	}
	w.wafBlocks++
	if w.wafBlocks < d.cfg.WafBlocks {
		return nil
	}
	last := ""
	if len(ev.Rules) > 0 {
		last = strconv.Itoa(ev.Rules[0].ID) + " "
	}
	return d.ban(key, banDecision{Reason: banReasonWaf, Detail: fmt.Sprintf("%d WAF-Blocks, zuletzt %s%s", w.wafBlocks, last, truncate(ev.Path, 120)),
		Host: ev.Host, Country: ev.Country, TS: ev.TS})
}

func (d *detector) feed(r RequestRow) *banDecision {
	path := strings.ToLower(r.Path)
	family := scanFamily(path)
	// Lernen aus allen Zugriffen, auch aus internen: Die Verwaltung eines echten WordPress ist der beste Beleg.
	if family != "" && r.Status >= 200 && r.Status < 300 {
		d.served.learn(r.Host, family)
	}
	if strings.HasPrefix(r.Path, "/.well-known/acme-challenge/") {
		return nil
	}
	key, w := d.window(r.IP, r.TS)
	if w == nil {
		return nil
	}
	w.total++
	failed := r.Status >= 400 && r.Status < 500
	redirected := r.Status >= 300 && r.Status < 400 && !d.served[r.Host][family]
	if scanPathRe.MatchString(path) || (family != "" && (failed || redirected)) {
		w.scan = addBounded(w.scan, path)
	}
	var repeat *repeatCount
	if isRepeatable(r, path) {
		w.pages++
		k := hashString(r.Host + "\x00" + path)
		if repeat = w.repeats[k]; repeat == nil && len(w.repeats) < 2048 {
			if w.repeats == nil {
				w.repeats = map[uint64]*repeatCount{}
			}
			repeat = &repeatCount{first: r.TS}
			w.repeats[k] = repeat
		}
		if repeat != nil {
			repeat.n++
		}
	}
	if r.Status == 404 {
		w.notFound++
		w.missing = addBounded(w.missing, path)
	}
	if r.Status == 401 || r.Status == 403 || r.Status == 407 ||
		((r.Status == 400 || r.Status == 422 || r.Status == 429) && r.Method == http.MethodPost && loginPathRe.MatchString(path)) {
		w.auth++
	}
	if !d.known[r.Host] {
		w.unknown = addBounded(w.unknown, r.Host)
	}

	// Bei Seiten und Anmeldefehlern müssen auch zwei Drittel aller Anfragen scheitern. Eine Mediathek
	// mit fehlenden Vorschaubildern erzeugt schnell eine 404 pro erfolgreicher Anfrage.
	var reason, detail string
	switch {
	case d.cfg.ScanHits > 0 && len(w.scan) >= d.cfg.ScanHits:
		reason, detail = banReasonScan, fmt.Sprintf("%d Scan-Pfade, zuletzt %s", len(w.scan), truncate(r.Path, 120))
	case d.cfg.AuthFails > 0 && w.auth >= d.cfg.AuthFails && w.auth*3 >= w.total*2:
		reason, detail = banReasonAuth, fmt.Sprintf("%d Anmeldefehler bei %d Anfragen", w.auth, w.total)
	case d.cfg.NotFound > 0 && len(w.missing) >= d.cfg.NotFound && w.notFound*3 >= w.total*2:
		reason, detail = banReasonNotFound, fmt.Sprintf("%d nicht gefundene Seiten bei %d Anfragen", len(w.missing), w.total)
	case d.cfg.UnknownHosts > 0 && len(w.unknown) >= d.cfg.UnknownHosts:
		reason, detail = banReasonUnknown, fmt.Sprintf("%d unbekannte Hostnamen, zuletzt %s", len(w.unknown), truncate(r.Host, 80))
	// Derselbe Pfad muss zwei Drittel der Seiten ausmachen: Wer viel klickt, verteilt sich auf viele Seiten.
	case d.cfg.RepeatHits > 0 && repeat != nil && repeat.n >= d.cfg.RepeatHits && repeat.n*3 >= w.pages*2:
		reason, detail = banReasonRepeat, fmt.Sprintf("%d× %s in %s", repeat.n, truncate(r.Path, 120), shortDuration(r.TS-repeat.first))
	default:
		return nil
	}
	return d.ban(key, banDecision{Reason: reason, Detail: detail, Host: r.Host, Country: r.Country, TS: r.TS})
}

// shortDuration schreibt eine Spanne in ms knapp: „45 s“, „3 min“.
func shortDuration(ms int64) string {
	if ms < 120_000 {
		return fmt.Sprintf("%d s", (ms+500)/1000)
	}
	return fmt.Sprintf("%d min", (ms+30_000)/60_000)
}

// loadServedFamilies sucht in den Zugriffen der letzten Tage nach Hosts, die Pfade aus scanFamilies
// mit 2xx ausgeliefert haben. So zählen Weiterleitungen auf einem echten WordPress auch direkt nach
// einem Neustart nicht als Scan. Der LIKE-Vorfilter grenzt nur ein, entscheidend ist scanFamily.
func (d *DB) loadServedFamilies(ctx context.Context, since int64) (servedFamilies, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT DISTINCT host, path FROM requests WHERE ts > ? AND status BETWEEN 200 AND 299 AND (
		path LIKE '%/wp-%' OR path LIKE '%/xmlrpc.php%' OR path LIKE '%/author-sitemap.xml%' OR path LIKE '%/phpmyadmin%' OR
		path LIKE '%/pma/%' OR path LIKE '%/adminer%' OR path LIKE '%/cgi-bin/%' OR path LIKE '%.php%' OR path LIKE '%/actuator%' OR
		path LIKE '%/solr/%' OR path LIKE '%/manager/html%' OR path LIKE '%/owa/%' OR path LIKE '%/ecp/%') LIMIT ?`, since, servedMaxRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := servedFamilies{}
	for rows.Next() {
		var host, path string
		if err := rows.Scan(&host, &path); err != nil {
			return nil, err
		}
		if f := scanFamily(strings.ToLower(path)); f != "" {
			out.learn(host, f)
		}
	}
	return out, rows.Err()
}

// --- Laufzeit ------------------------------------------------------------

type guardState struct {
	mu        sync.Mutex
	det       *detector
	served    servedFamilies // überdauert das Neuladen der Regeln
	loaded    time.Time
	publishMu sync.Mutex
	published string
}

// guardInputs lädt alles, was die Erkennung aus der Datenbank braucht.
func (a *App) guardInputs() (GuardConfig, map[string]bool, []netip.Prefix, error) {
	cfg, err := a.db.loadGuardConfig(a.db.sql)
	if err != nil {
		return cfg, nil, nil, err
	}
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return cfg, nil, nil, err
	}
	settings, err := a.db.GetSettings(a.db.sql)
	if err != nil {
		return cfg, nil, nil, err
	}
	known := map[string]bool{}
	for _, h := range hosts {
		if h.Enabled {
			for _, d := range h.Domains {
				known[d] = true
			}
		}
	}
	return cfg, known, parsePrefixes(cfg.Exempt, settings.InternalRanges, settings.TrustedProxies), nil
}

func (a *App) resetGuard() {
	a.guard.mu.Lock()
	a.guard.loaded = time.Time{}
	a.guard.mu.Unlock()
}

// guardObserve wertet neu eingelesene Zeilen aus. Fehler dürfen das Einlesen nie aufhalten.
func (a *App) guardObserve(ctx context.Context, rows []RequestRow) {
	a.guardRun(ctx, func(det *detector, oldest int64) []banDecision {
		var decisions []banDecision
		for _, r := range rows {
			// Ältere Zeilen stammen aus einem erneuten Einlesen und sagen nichts über jetzt aus.
			if r.TS < oldest {
				continue
			}
			if dec := det.feed(r); dec != nil {
				decisions = append(decisions, *dec)
			}
		}
		return decisions
	})
}

// guardObserveWaf zählt von der WAF geblockte Anfragen für die Regel WAF-Blocks.
func (a *App) guardObserveWaf(ctx context.Context, evs []WafEvent) {
	a.guardRun(ctx, func(det *detector, oldest int64) []banDecision {
		var decisions []banDecision
		for _, ev := range evs {
			if ev.TS < oldest {
				continue
			}
			if dec := det.feedWaf(ev); dec != nil {
				decisions = append(decisions, *dec)
			}
		}
		return decisions
	})
}

// guardRun lädt bei Bedarf die Regeln neu, lässt feed die Erkennung füttern und legt neue Sperren an.
func (a *App) guardRun(ctx context.Context, feed func(det *detector, oldest int64) []banDecision) {
	now := time.Now()
	a.guard.mu.Lock()
	if a.guard.det == nil || now.Sub(a.guard.loaded) > guardReload {
		cfg, known, exempt, err := a.guardInputs()
		if err != nil {
			a.guard.mu.Unlock()
			log.Printf("IP-Sperre: %v", err)
			return
		}
		banned, err := a.db.activeBanKeys(now)
		if err != nil {
			a.guard.mu.Unlock()
			log.Printf("IP-Sperre: %v", err)
			return
		}
		if a.guard.served == nil {
			served, err := a.db.loadServedFamilies(ctx, now.Add(-servedLookback).UnixMilli())
			if err != nil {
				a.guard.mu.Unlock()
				log.Printf("IP-Sperre: %v", err)
				return
			}
			a.guard.served = served
		}
		next := newDetector(cfg, known, exempt, banned)
		next.served = a.guard.served
		// Zählerstände übernehmen, solange das Zeitfenster gleich bleibt.
		if a.guard.det != nil && a.guard.det.cfg.WindowMinutes == cfg.WindowMinutes {
			next.windows = a.guard.det.windows
		}
		next.sweep(now.UnixMilli())
		a.guard.det, a.guard.loaded = next, now
	}
	det := a.guard.det
	var decisions []banDecision
	if det.cfg.Enabled {
		decisions = feed(det, now.Add(-time.Duration(det.cfg.WindowMinutes)*time.Minute).UnixMilli())
	}
	cfg := det.cfg
	a.guard.mu.Unlock()
	if len(decisions) == 0 {
		return
	}
	if _, err := a.db.saveBans(decisions, cfg.BanHours, banSourceAuto, now); err != nil {
		log.Printf("IP-Sperre: %v", err)
		a.resetGuard() // Beim nächsten Mal neu entscheiden, statt die Adresse zu überspringen.
		return
	}
	for _, dec := range decisions {
		log.Printf("IP-Sperre: %s gesperrt (%s)", dec.Key, dec.Reason)
	}
	if err := a.publishBans(); err != nil {
		log.Printf("IP-Sperre: %v", err)
	}
}

// runGuard hebt abgelaufene Sperren auf und stellt sicher, dass die Liste beim Agenten liegt.
func (a *App) runGuard(ctx context.Context) {
	for {
		if err := a.publishBans(); err != nil && ctx.Err() == nil {
			log.Printf("IP-Sperre: %v", err)
		}
		a.notifyBans(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// --- Datenbank -----------------------------------------------------------

type IPBan struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
	Host      string `json:"host"`
	Country   string `json:"country"`
	Source    string `json:"source"`
	Strikes   int    `json:"strikes"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"` // 0 bedeutet dauerhaft.
}

// banDuration verlängert die Sperre bei Wiederholungstätern: einmal, sieben- und dreißigfach.
func banDuration(hours, strikes int) time.Duration {
	factor := 1
	switch {
	case strikes >= 3:
		factor = 30
	case strikes == 2:
		factor = 7
	}
	d := time.Duration(hours) * time.Duration(factor) * time.Hour
	if d > 365*24*time.Hour {
		d = 365 * 24 * time.Hour
	}
	return d
}

// saveBans legt Sperren an und meldet, wie viele neu sind. Bestehende aktive Sperren bleiben.
func (d *DB) saveBans(decisions []banDecision, hours int, source string, now time.Time) (int, error) {
	tx, err := d.sql.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM ip_bans WHERE expires_at=0 OR expires_at>?`, now.UnixMilli()).Scan(&active); err != nil {
		return 0, err
	}
	added := 0
	for _, dec := range decisions {
		if active+added >= maxBans {
			return added, invalid("Die Sperrliste ist voll (%d Einträge)", maxBans)
		}
		var expires int64
		strikes := 0
		err := tx.QueryRow(`SELECT expires_at, strikes FROM ip_bans WHERE ip=?`, dec.Key).Scan(&expires, &strikes)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return added, err
		case expires == 0 || expires > now.UnixMilli():
			continue
		}
		strikes++
		_, err = tx.Exec(`INSERT OR REPLACE INTO ip_bans(ip,reason,detail,host,country,source,strikes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			dec.Key, dec.Reason, dec.Detail, dec.Host, dec.Country, source, strikes, now.UnixMilli(), now.Add(banDuration(hours, strikes)).UnixMilli())
		if err != nil {
			return added, err
		}
		added++
	}
	return added, tx.Commit()
}

func (d *DB) activeBans(now time.Time, limit int) ([]IPBan, error) {
	query := `SELECT ip,reason,detail,host,country,source,strikes,created_at,expires_at FROM ip_bans WHERE expires_at=0 OR expires_at>? ORDER BY created_at DESC, ip`
	args := []any{now.UnixMilli()}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := d.sql.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IPBan{}
	for rows.Next() {
		var b IPBan
		if err := rows.Scan(&b.IP, &b.Reason, &b.Detail, &b.Host, &b.Country, &b.Source, &b.Strikes, &b.CreatedAt, &b.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (d *DB) activeBanKeys(now time.Time) (map[string]bool, error) {
	bans, err := d.activeBans(now, 0)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(bans))
	for _, b := range bans {
		out[b.IP] = true
	}
	return out, nil
}

// --- Übergabe an den Agenten ---------------------------------------------

type banEntry struct {
	IP      string `json:"ip"`
	Expires int64  `json:"expires"`
}

type banFile struct {
	Bans []banEntry `json:"bans"`
}

// BanStatus schreibt der Agent. Die Datei ist vom Panel nur lesbar.
type BanStatus struct {
	AppliedAt int64  `json:"applied_at"`
	Count     int    `json:"count"`
	Error     string `json:"error,omitempty"`
	Dropped   int64  `json:"dropped"`
}

// publishBans legt die Liste ab, wenn sie sich geändert hat, und stößt den Agenten an.
func (a *App) publishBans() error {
	if a.cfg.AgentDir == "" {
		return nil
	}
	a.guard.publishMu.Lock()
	defer a.guard.publishMu.Unlock()
	bans, err := a.db.activeBans(time.Now(), 0)
	if err != nil {
		return err
	}
	entries := make([]banEntry, len(bans))
	for i, b := range bans {
		entries[i] = banEntry{IP: b.IP, Expires: b.ExpiresAt}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].IP < entries[j].IP })
	raw, err := json.Marshal(banFile{Bans: entries})
	if err != nil {
		return err
	}
	if string(raw) == a.guard.published {
		return nil
	}
	dir := filepath.Join(a.cfg.AgentDir, "request")
	if err := writeFileAtomic(filepath.Join(dir, banDataName), raw, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, banRequestName), []byte("bans\n"), 0o600); err != nil {
		return err
	}
	a.guard.published = string(raw)
	return nil
}

// parseBanFile prüft jede Zeile. Die Datei stammt vom rechtelosen Panel und wird nur als Daten
// behandelt: Private Netze bleiben auch dann ungesperrt, wenn sie darin stehen.
func parseBanFile(raw []byte, now time.Time) (v4, v6 []addrRange, count int, err error) {
	var f banFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, nil, 0, err
	}
	for _, e := range f.Bans {
		if count >= maxBans {
			break
		}
		if e.Expires != 0 && e.Expires <= now.UnixMilli() {
			continue
		}
		p, err := parseBanTarget(e.IP)
		if err != nil || !blockable(p) {
			continue
		}
		count++
		if p.Addr().Is4() {
			v4 = append(v4, prefixRange(p))
		} else {
			v6 = append(v6, prefixRange(p))
		}
	}
	return mergeRanges(v4), mergeRanges(v6), count, nil
}

func writeElements(b *strings.Builder, table, set string, ranges []addrRange) {
	if len(ranges) == 0 {
		return
	}
	fmt.Fprintf(b, "add element inet %s %s {\n", table, set)
	for _, r := range ranges {
		if r.from == r.to {
			fmt.Fprintf(b, "  %s,\n", r.from)
		} else {
			fmt.Fprintf(b, "  %s-%s,\n", r.from, r.to)
		}
	}
	b.WriteString("}\n")
}

// buildBanRules wird atomar geladen. Die Tabelle bleibt dabei bestehen, damit der Zähler weiterläuft.
//
// Anders als bei der Ländersperre sind bestehende Verbindungen nicht ausgenommen, sonst könnte
// ein Scanner über seine offene Verbindung weitermachen. Port 80 ist mit gesperrt: Let's Encrypt
// ruft nur den Challenge-Pfad auf, und der löst keine Regel aus.
func buildBanRules(v4, v6 []addrRange) string {
	var b strings.Builder
	fmt.Fprintf(&b, `table inet %[1]s {
  set banned4 { type ipv4_addr; flags interval; }
  set banned6 { type ipv6_addr; flags interval; }
  counter dropped { }
  chain input { type filter hook input priority -20; policy accept; }
}
flush set inet %[1]s banned4
flush set inet %[1]s banned6
flush chain inet %[1]s input
`, banTable)
	writeElements(&b, banTable, "banned4", v4)
	writeElements(&b, banTable, "banned6", v6)
	fmt.Fprintf(&b, `add rule inet %[1]s input ip saddr @banned4 tcp dport { 80, 443 } counter name dropped drop
add rule inet %[1]s input ip saddr @banned4 udp dport 443 counter name dropped drop
add rule inet %[1]s input ip6 saddr @banned6 tcp dport { 80, 443 } counter name dropped drop
add rule inet %[1]s input ip6 saddr @banned6 udp dport 443 counter name dropped drop
`, banTable)
	dropLegacyTable(&b, legacyBanTable)
	return b.String()
}

// applyBans lädt die Liste in nftables. Scheitert das, bleibt das bisherige Regelwerk aktiv.
func (a *agent) applyBans(ctx context.Context) BanStatus {
	st := BanStatus{AppliedAt: a.now().UnixMilli()}
	var v4, v6 []addrRange
	raw, err := readUntrusted(filepath.Join(a.requestDir(), banDataName), maxBanFileSize)
	switch {
	case err == nil:
		v4, v6, st.Count, err = parseBanFile(raw, a.now())
		if err != nil {
			st.Error = "Die Sperrliste ist ungültig: " + err.Error()
			return st
		}
	case !os.IsNotExist(err):
		st.Error = "Die Sperrliste ist nicht lesbar: " + err.Error()
		return st
	}
	rules := filepath.Join(a.dir, "bans.nft")
	if err := os.WriteFile(rules, []byte(buildBanRules(v4, v6)), 0o600); err != nil {
		st.Error = err.Error()
		return st
	}
	if out, err := a.run(ctx, nil, "nft", "-f", rules); err != nil {
		st.Error = "Die Sperrliste konnte nicht geladen werden: " + tail(out, 300)
		return st
	}
	st.Dropped = a.readDropped(ctx, banTable)
	return st
}

// runBans verarbeitet einen Auftrag des Panels. Der Auftrag wird vor dem Lesen entfernt: Kommt
// währenddessen eine neue Liste, startet die Path-Unit danach noch einmal.
func (a *agent) runBans(ctx context.Context) {
	lock, err := os.OpenFile(filepath.Join(a.dir, "bans.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		log.Fatalf("Agent: %v", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		log.Fatalf("Agent: %v", err)
	}
	if err := os.Remove(filepath.Join(a.requestDir(), banRequestName)); err != nil && !os.IsNotExist(err) {
		log.Printf("Agent: %v", err)
	}
	st := a.applyBans(ctx)
	if st.Error != "" {
		log.Printf("Agent: %s", st.Error)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		log.Printf("Agent: %v", err)
		return
	}
	if err := a.writeShared(banStatusName, raw); err != nil {
		log.Printf("Agent: %v", err)
	}
}

func (a *App) readBanStatus() (*BanStatus, error) {
	raw, err := os.ReadFile(filepath.Join(a.cfg.AgentDir, banStatusName))
	if err != nil {
		return nil, err
	}
	var st BanStatus
	return &st, json.Unmarshal(raw, &st)
}

// --- Benachrichtigung ----------------------------------------------------

func composeBanMessage(bans []IPBan) notifyMessage {
	var b strings.Builder
	fmt.Fprintf(&b, "🛡️ %s automatisch gesperrt\n", plural(len(bans), "IP-Adresse", "IP-Adressen"))
	for i, ban := range bans {
		if i == 10 {
			fmt.Fprintf(&b, "… und %d weitere\n", len(bans)-10)
			break
		}
		fmt.Fprintf(&b, "%s (%s): %s\n", ban.IP, ban.Country, ban.Detail)
	}
	return notifyMessage{Subject: "PK95 Proxy: IP-Adressen gesperrt", Text: b.String()}
}

// notifyBans sendet höchstens einmal pro Stunde eine Sammelnachricht, Scanner kommen in Wellen.
func (a *App) notifyBans(ctx context.Context, now time.Time) {
	cfg, err := a.db.loadGuardConfig(a.db.sql)
	if err != nil {
		log.Printf("IP-Sperre: %v", err)
		return
	}
	raw, _ := getSetting(a.db.sql, "notify_ban_last")
	last, _ := strconv.ParseInt(raw, 10, 64)
	// Ausgeschaltet läuft der Zeitpunkt mit, damit beim Einschalten keine Altlasten kommen.
	if !cfg.Notify || last == 0 {
		if err := setSetting(a.db.sql, "notify_ban_last", strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
			log.Printf("IP-Sperre: %v", err)
		}
		return
	}
	if now.Sub(time.UnixMilli(last)) < banNotifyEvery {
		return
	}
	bans, err := a.db.activeBans(now, 0)
	if err != nil {
		log.Printf("IP-Sperre: %v", err)
		return
	}
	fresh := []IPBan{}
	for _, b := range bans {
		if b.Source == banSourceAuto && b.CreatedAt > last {
			fresh = append(fresh, b)
		}
	}
	if len(fresh) > 0 {
		if err := a.deliverAll(ctx, composeBanMessage(fresh)); err != nil {
			log.Printf("IP-Sperre: Benachrichtigung fehlgeschlagen: %v", err)
			return
		}
	}
	if err := setSetting(a.db.sql, "notify_ban_last", strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
		log.Printf("IP-Sperre: %v", err)
	}
}

// --- API -----------------------------------------------------------------

func (a *App) handlePutGuard(w http.ResponseWriter, r *http.Request, _ string) {
	// Auf die gespeicherten Werte: Fehlt ein Feld (ältere Oberfläche ohne repeat_hits), bleibt es, wie es war.
	// Eine unlesbare gespeicherte Einstellung liefert die Vorgaben, das Speichern ersetzt sie.
	c, _ := a.db.loadGuardConfig(a.db.sql)
	if !readJSON(w, r, &c) {
		return
	}
	if err := c.Validate(); err != nil {
		writeErr(w, err)
		return
	}
	raw, err := json.Marshal(c)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := setSetting(a.db.sql, "guard_config", string(raw)); err != nil {
		writeErr(w, err)
		return
	}
	a.resetGuard()
	// "Nie sperren" gilt auch für die Blocklisten.
	a.kickBlocklists()
	writeJSON(w, http.StatusOK, c)
}

// guardPreview lässt die aktuellen Regeln über die Zugriffe der letzten 24 Stunden laufen.
func (a *App) guardPreview(ctx context.Context, cfg GuardConfig, now time.Time) ([]banDecision, error) {
	_, known, exempt, err := a.guardInputs()
	if err != nil {
		return nil, err
	}
	banned, err := a.db.activeBanKeys(now)
	if err != nil {
		return nil, err
	}
	det := newDetector(cfg, known, exempt, banned)
	// Was vor dem Zeitraum ausgeliefert wurde, zählt mit; der Rest lernt der Probelauf unterwegs.
	if det.served, err = a.db.loadServedFamilies(ctx, now.Add(-servedLookback).UnixMilli()); err != nil {
		return nil, err
	}
	rows, err := a.db.sql.QueryContext(ctx, `SELECT ts,host,method,path,status,ip,country,is_page FROM requests WHERE ts>? ORDER BY ts LIMIT ?`,
		now.Add(-guardPreviewSpan).UnixMilli(), guardPreviewRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []banDecision{}
	for rows.Next() {
		var r RequestRow
		if err := rows.Scan(&r.TS, &r.Host, &r.Method, &r.Path, &r.Status, &r.IP, &r.Country, &r.IsPage); err != nil {
			return nil, err
		}
		if dec := det.feed(r); dec != nil {
			out = append(out, *dec)
		}
	}
	return out, rows.Err()
}

func (a *App) handleGuardScan(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Apply bool `json:"apply"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	// In der Demo nur der Probelauf (demoAllowedWrites): apply legt Sperren an.
	if in.Apply && a.demoLocked(w) {
		return
	}
	cfg, err := a.db.loadGuardConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	now := time.Now()
	decisions, err := a.guardPreview(r.Context(), cfg, now)
	if err != nil {
		writeErr(w, err)
		return
	}
	added := 0
	if in.Apply {
		if added, err = a.db.saveBans(decisions, cfg.BanHours, banSourceAuto, now); err != nil {
			writeErr(w, err)
			return
		}
		a.resetGuard()
		if err := a.publishBans(); err != nil {
			log.Printf("IP-Sperre: %v", err)
			writeError(w, http.StatusBadGateway, "Die Sperrliste konnte nicht abgelegt werden")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"matches": decisions, "added": added})
}

func (a *App) handleAddBan(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		IP    string `json:"ip"`
		Hours int    `json:"hours"` // 0 bedeutet dauerhaft.
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Hours < 0 || in.Hours > 87600 {
		writeError(w, http.StatusBadRequest, "Die Sperrdauer ist ungültig")
		return
	}
	p, err := parseBanTarget(strings.TrimSpace(in.IP))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Bitte eine IP-Adresse oder einen CIDR-Bereich angeben")
		return
	}
	// Eine einzelne IPv6-Adresse sperrt wie die Erkennung den Anschluss.
	if p.Addr().Is6() && p.IsSingleIP() {
		p, _ = p.Addr().Prefix(64)
	}
	if !blockable(p) {
		writeError(w, http.StatusBadRequest, "Private und besondere Adressbereiche können nicht gesperrt werden")
		return
	}
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
		writeError(w, http.StatusBadRequest, "Der Bereich ist zu groß")
		return
	}
	_, _, exempt, err := a.guardInputs()
	if err != nil {
		writeErr(w, err)
		return
	}
	if overlapsAny(p, exempt) {
		writeError(w, http.StatusBadRequest, "Diese Adresse steht auf der Liste „Nie sperren“ oder gehört zu den internen Netzen")
		return
	}
	now := time.Now()
	var expires int64
	if in.Hours > 0 {
		expires = now.Add(time.Duration(in.Hours) * time.Hour).UnixMilli()
	}
	country := ""
	if a.geo != nil {
		country = a.geo.Country(p.Addr().String())
	}
	_, err = a.db.sql.Exec(`INSERT OR REPLACE INTO ip_bans(ip,reason,detail,host,country,source,strikes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		prefixKey(p), banReasonManual, "Von Hand gesperrt", "", country, banSourceManual, 1, now.UnixMilli(), expires)
	if err != nil {
		writeErr(w, err)
		return
	}
	a.resetGuard()
	if err := a.publishBans(); err != nil {
		log.Printf("IP-Sperre: %v", err)
		writeError(w, http.StatusBadGateway, "Die Sperrliste konnte nicht abgelegt werden")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"ip": prefixKey(p)})
}

// handleDeleteBan hebt eine Sperre auf. Mit exempt=1 kommt die Adresse auf die Liste „Nie sperren“.
func (a *App) handleDeleteBan(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := parseBanTarget(r.URL.Query().Get("ip"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige Adresse")
		return
	}
	key := prefixKey(p)
	tx, err := a.db.sql.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM ip_bans WHERE ip=?`, key); err != nil {
		writeErr(w, err)
		return
	}
	if r.URL.Query().Get("exempt") == "1" {
		cfg, err := a.db.loadGuardConfig(tx)
		if err != nil {
			writeErr(w, err)
			return
		}
		cfg.Exempt = append(cfg.Exempt, p.String())
		if err := cfg.Validate(); err != nil {
			writeErr(w, err)
			return
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			writeErr(w, err)
			return
		}
		if err := setSetting(tx, "guard_config", string(raw)); err != nil {
			writeErr(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, err)
		return
	}
	// Auch die Zählerstände vergessen, sonst sperrt die nächste Zeile die Adresse gleich wieder.
	a.guard.mu.Lock()
	a.guard.loaded = time.Time{}
	if a.guard.det != nil {
		delete(a.guard.det.windows, key)
	}
	a.guard.mu.Unlock()
	if err := a.publishBans(); err != nil {
		log.Printf("IP-Sperre: %v", err)
		writeError(w, http.StatusBadGateway, "Die Sperrliste konnte nicht abgelegt werden")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handlePutHideServer(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	value := "0"
	if in.Enabled {
		value = "1"
	}
	err := a.applyChange(r.Context(), func(tx *sql.Tx) error { return setSetting(tx, "hide_server", value) })
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": in.Enabled})
}
