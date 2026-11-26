package main

// WAF-Erweiterungen (Vertrag WAF2, 1.9.0): Erkennungsstufe, Ausnahmen pro Parameter, Regelgruppen,
// Umgehung für eigene Netze und Grenzwerte pro Host. Alles kommt nur aus geprüften Feldern in die
// Coraza-Direktiven; freier Text gelangt nie dorthin.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wafMaxBypass          = 50
	wafMaxTargetLength    = 100
	wafMaxContentTypes    = 30
	wafMaxRestrictedExts  = 200
	wafGroupRuleID0       = 98101
	wafBypassCacheTTL     = time.Minute
	wafMaxFileSizeLimitKB = 1 << 20
)

// --- Grenzwerte ----------------------------------------------------------

// WafLimits: null bzw. nil heißt CRS-Standard.
type WafLimits struct {
	AllowedMethods       []string `json:"allowed_methods"`
	AllowedContentTypes  []string `json:"allowed_content_types"`
	RestrictedExtensions []string `json:"restricted_extensions"`
	MaxArgs              *int     `json:"max_args"`
	ArgNameLength        *int     `json:"arg_name_length"`
	ArgLength            *int     `json:"arg_length"`
	TotalArgLength       *int     `json:"total_arg_length"`
	MaxFileSizeKB        *int     `json:"max_file_size_kb"`
	CombinedFileSizesKB  *int     `json:"combined_file_sizes_kb"`
}

// WafNumberLimits: nur die Zahlenfelder, für suggested.
type WafNumberLimits struct {
	MaxArgs             int `json:"max_args"`
	ArgNameLength       int `json:"arg_name_length"`
	ArgLength           int `json:"arg_length"`
	TotalArgLength      int `json:"total_arg_length"`
	MaxFileSizeKB       int `json:"max_file_size_kb"`
	CombinedFileSizesKB int `json:"combined_file_sizes_kb"`
}

// wafAllowedMethodList: Methoden, die sich erlauben lassen, auch für WebDAV und CalDAV.
var wafAllowedMethodList = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL",
	"COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "MKCALENDAR", "ACL"}

// Standardwerte von CRS 4.25 (REQUEST-901-INITIALIZATION). Für die Zahlen setzt CRS keine Grenze.
var (
	crsDefaultMethods      = []string{"GET", "HEAD", "POST", "OPTIONS"}
	crsDefaultContentTypes = []string{"application/x-www-form-urlencoded", "multipart/form-data", "text/xml", "application/xml", "application/soap+xml", "application/json"}
	crsDefaultExtensions   = strings.Fields(".ani .asa .asax .ascx .back .backup .bak .bck .bk .bkp .bat .cdx .cer .cfg .cmd .cnf .com .compositefont " +
		".config .conf .copy .crt .cs .csproj .csr .dat .db .dbf .dist .dll .dos .dpkg-dist .drv .gadget .hta .htr .htw .ida .idc .idq " +
		".inc .inf .ini .jks .jse .key .licx .lnk .log .mdb .msc .ocx .old .pass .pdb .pfx .pif .pem .pol .prf .printer .pwd .rdb .rdp .reg " +
		".resources .resx .sav .save .scr .sct .sh .shs .sql .sqlite .sqlite3 .swap .swo .swp .sys .temp .tfstate .tlb .tmp .vb .vbe .vbs " +
		".vbproj .vsdisco .vxd .webinfo .ws .wsc .wsf .wsh .xsd .xsx")
)

func wafLimitDefaults() WafLimits {
	return WafLimits{AllowedMethods: crsDefaultMethods, AllowedContentTypes: crsDefaultContentTypes, RestrictedExtensions: crsDefaultExtensions}
}

// wafLimitSuggested: die Vorschläge aus crs-setup.conf, nur für die Zahlen.
func wafLimitSuggested() WafNumberLimits {
	return WafNumberLimits{MaxArgs: 255, ArgNameLength: 100, ArgLength: 400, TotalArgLength: 64000, MaxFileSizeKB: 1024, CombinedFileSizesKB: 1024}
}

var (
	wafContentTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)
	wafExtensionRe   = regexp.MustCompile(`^\.[a-z0-9_-]{1,20}$`)
)

func validateLimits(l WafLimits, f fieldErrors) {
	const p = "limits."
	if l.AllowedMethods != nil {
		if len(l.AllowedMethods) == 0 {
			f[p+"allowed_methods"] = "Mindestens eine Methode"
		}
		known := map[string]bool{}
		for _, m := range wafAllowedMethodList {
			known[m] = true
		}
		seen := map[string]bool{}
		for i, m := range l.AllowedMethods {
			switch {
			case !known[m]:
				f[p+"allowed_methods."+strconv.Itoa(i)] = "Unbekannte Methode"
			case seen[m]:
				f[p+"allowed_methods."+strconv.Itoa(i)] = "Doppelt"
			}
			seen[m] = true
		}
	}
	if l.AllowedContentTypes != nil {
		if len(l.AllowedContentTypes) == 0 || len(l.AllowedContentTypes) > wafMaxContentTypes {
			f[p+"allowed_content_types"] = fmt.Sprintf("1 bis %d Einträge", wafMaxContentTypes)
		}
		for i, t := range l.AllowedContentTypes {
			if !wafContentTypeRe.MatchString(t) || len(t) > 100 {
				f[p+"allowed_content_types."+strconv.Itoa(i)] = "Ein Medientyp wie application/json, klein geschrieben, ohne Parameter"
			}
		}
	}
	if l.RestrictedExtensions != nil {
		if len(l.RestrictedExtensions) > wafMaxRestrictedExts {
			f[p+"restricted_extensions"] = fmt.Sprintf("Höchstens %d Einträge", wafMaxRestrictedExts)
		}
		for i, e := range l.RestrictedExtensions {
			if !wafExtensionRe.MatchString(e) {
				f[p+"restricted_extensions."+strconv.Itoa(i)] = "Eine Endung wie .bak, klein geschrieben"
			}
		}
	}
	for _, n := range []struct {
		name    string
		v       *int
		lo, max int
	}{
		{"max_args", l.MaxArgs, 1, 10_000}, {"arg_name_length", l.ArgNameLength, 1, 10_000}, {"arg_length", l.ArgLength, 1, 1_000_000},
		{"total_arg_length", l.TotalArgLength, 1, 100_000_000}, {"max_file_size_kb", l.MaxFileSizeKB, 1, wafMaxFileSizeLimitKB},
		{"combined_file_sizes_kb", l.CombinedFileSizesKB, 1, wafMaxFileSizeLimitKB},
	} {
		if n.v != nil && (*n.v < n.lo || *n.v > n.max) {
			f[p+n.name] = fmt.Sprintf("Zwischen %d und %d", n.lo, n.max)
		}
	}
}

// limitSetvars liefert die setvar-Aktionen für gesetzte Grenzwerte. Die Werte sind geprüft und
// enthalten weder Anführungszeichen noch Kommas.
func limitSetvars(l WafLimits) []string {
	var out []string
	if l.AllowedMethods != nil {
		out = append(out, "setvar:'tx.allowed_methods="+strings.Join(l.AllowedMethods, " ")+"'")
	}
	if l.AllowedContentTypes != nil {
		parts := make([]string, len(l.AllowedContentTypes))
		for i, t := range l.AllowedContentTypes {
			parts[i] = "|" + t + "|"
		}
		out = append(out, "setvar:'tx.allowed_request_content_type="+strings.Join(parts, " ")+"'")
	}
	if l.RestrictedExtensions != nil {
		parts := make([]string, len(l.RestrictedExtensions))
		for i, e := range l.RestrictedExtensions {
			parts[i] = e + "/"
		}
		// Eine leere Liste sperrt nichts; einen Wert braucht CRS trotzdem, sonst setzt 901 den Standard.
		v := strings.Join(parts, " ")
		if v == "" {
			v = "/"
		}
		out = append(out, "setvar:'tx.restricted_extensions="+v+"'")
	}
	num := func(name string, v *int, factor int) {
		if v != nil {
			out = append(out, "setvar:tx."+name+"="+strconv.Itoa(*v*factor))
		}
	}
	num("max_num_args", l.MaxArgs, 1)
	num("arg_name_length", l.ArgNameLength, 1)
	num("arg_length", l.ArgLength, 1)
	num("total_arg_length", l.TotalArgLength, 1)
	num("max_file_size", l.MaxFileSizeKB, 1024)
	num("combined_file_sizes", l.CombinedFileSizesKB, 1024)
	return out
}

// --- Ausnahmen pro Parameter ---------------------------------------------

// wafExceptionTargets: Collections, auf die sich eine Ausnahme beschränken lässt.
var wafExceptionTargets = []string{"ARGS", "ARGS_GET", "ARGS_POST", "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES", "REQUEST_COOKIES",
	"REQUEST_COOKIES_NAMES", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "FILES", "FILES_NAMES"}

var wafTargetNameRe = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]+$`)

// validTarget: leer oder "COLLECTION:name" genau wie rules[].target im Protokoll.
func validTarget(t string) string {
	if t == "" {
		return ""
	}
	if len(t) > wafMaxTargetLength {
		return fmt.Sprintf("Höchstens %d Zeichen", wafMaxTargetLength)
	}
	coll, name, ok := strings.Cut(t, ":")
	if !ok || name == "" {
		return "Format COLLECTION:name, etwa ARGS:content"
	}
	known := false
	for _, c := range wafExceptionTargets {
		known = known || c == coll
	}
	if !known {
		return "Unbekannte Collection, erlaubt: " + strings.Join(wafExceptionTargets, ", ")
	}
	if !wafTargetNameRe.MatchString(name) {
		return "Der Name darf nur Buchstaben, Ziffern und _ . - [ ] enthalten"
	}
	return ""
}

func wafExclusionKey(e WafExclusion) string {
	return strconv.Itoa(e.RuleID) + "\x00" + e.PathPrefix + "\x00" + e.Target
}

// --- Regelgruppen --------------------------------------------------------

type WafGroup struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"`
	Description string   `json:"description"`
	tags        []string // CRS-Tags; nicht Teil der Antwort
}

// wafGroups beruhen auf den Tags, die CRS 4.25 vergibt. Auswertung, Initialisierung und reine
// Antwortregeln gibt es hier nicht: Sie lassen sich nicht abschalten.
var wafGroups = []WafGroup{
	{ID: "php", Label: "PHP", Kind: "technology", Description: "Angriffe auf PHP-Anwendungen. Abschalten, wenn kein PHP hinter dem Host läuft.", tags: []string{"language-php"}},
	{ID: "java", Label: "Java", Kind: "technology", Description: "Angriffe auf Java-Anwendungen (Deserialisierung, Expression Language).", tags: []string{"language-java"}},
	{ID: "nodejs", Label: "Node.js und JavaScript", Kind: "technology", Description: "Angriffe auf Node.js (Prototype Pollution, serverseitiges JavaScript).", tags: []string{"language-javascript", "platform-nodejs"}},
	{ID: "shell", Label: "Shell", Kind: "technology", Description: "Befehle für Unix-Shells in Parametern.", tags: []string{"language-shell"}},
	{ID: "ruby", Label: "Ruby", Kind: "technology", Description: "Angriffe auf Ruby-Anwendungen.", tags: []string{"language-ruby"}},
	{ID: "windows", Label: "Windows und IIS", Kind: "technology", Description: "Angriffe auf Windows, IIS, ASP.NET und PowerShell.", tags: []string{"platform-windows", "platform-iis", "language-aspnet", "language-powershell"}},
	{ID: "unix", Label: "Unix", Kind: "technology", Description: "Unix-Befehle und -Dateien (etwa /etc/passwd).", tags: []string{"platform-unix"}},
	{ID: "internet-explorer", Label: "Internet Explorer", Kind: "technology", Description: "XSS-Muster, die nur alte Internet-Explorer-Versionen ausführen.", tags: []string{"platform-internet-explorer"}},
	{ID: "sqli", Label: "SQL-Injection", Kind: "attack", Description: "Eingeschleuste SQL-Befehle.", tags: []string{"attack-sqli"}},
	{ID: "xss", Label: "Cross-Site-Scripting", Kind: "attack", Description: "Eingeschleustes HTML und JavaScript.", tags: []string{"attack-xss"}},
	{ID: "rce", Label: "Befehlsausführung", Kind: "attack", Description: "Versuche, Befehle auf dem Server auszuführen.", tags: []string{"attack-rce"}},
	{ID: "lfi", Label: "Lokale Dateien", Kind: "attack", Description: "Zugriff auf lokale Dateien, Path Traversal.", tags: []string{"attack-lfi"}},
	{ID: "rfi", Label: "Entfernte Dateien", Kind: "attack", Description: "Einbinden entfernter Dateien über URLs.", tags: []string{"attack-rfi"}},
	{ID: "fixation", Label: "Session Fixation", Kind: "attack", Description: "Vorgegebene Sitzungs-IDs in Anfragen.", tags: []string{"attack-fixation"}},
	{ID: "protocol", Label: "Protokoll", Kind: "attack", Description: "Verstöße gegen HTTP: Methoden, Content-Types, Endungen, Grenzwerte, fehlerhafte Header.", tags: []string{"attack-protocol"}},
	{ID: "php-injection", Label: "PHP-Injection", Kind: "attack", Description: "Eingeschleuster PHP-Code.", tags: []string{"attack-injection-php"}},
	{ID: "java-injection", Label: "Java-Injection", Kind: "attack", Description: "Eingeschleuster Java-Code.", tags: []string{"attack-injection-java"}},
	{ID: "generic-injection", Label: "Allgemeine Injection", Kind: "attack", Description: "Allgemeine Code-Injection (etwa Template- oder Ausdruckssprachen).", tags: []string{"attack-injection-generic", "attack-generic"}},
	{ID: "ssrf", Label: "SSRF", Kind: "attack", Description: "Server-Side Request Forgery über interne Adressen.", tags: []string{"attack-ssrf"}},
	{ID: "ssti", Label: "Template-Injection", Kind: "attack", Description: "Server-Side Template Injection.", tags: []string{"attack-ssti"}},
	{ID: "multipart", Label: "Multipart", Kind: "attack", Description: "Manipulierte Multipart-Header bei Uploads.", tags: []string{"attack-multipart-header"}},
	{ID: "scanner", Label: "Scanner", Kind: "attack", Description: "Bekannte Sicherheitsscanner am User-Agent.", tags: []string{"attack-reputation-scanner"}},
	{ID: "deprecated-header", Label: "Veraltete Header", Kind: "attack", Description: "Veraltete oder gefährliche Header.", tags: []string{"attack-deprecated-header"}},
}

func wafGroupByID(id string) (WafGroup, bool) {
	for _, g := range wafGroups {
		if g.ID == id {
			return g, true
		}
	}
	return WafGroup{}, false
}

func (a *App) handleWafGroups(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, wafGroups)
}

// --- Umgehung für eigene Netze -------------------------------------------

// normalizeBypassCIDRs prüft eine Liste: einzelne IPs werden zu /32 bzw. /128, zu weite Netze und
// mehr als wafMaxBypass Einträge sind Fehler unter <field> bzw. <field>.N.
func normalizeBypassCIDRs(list []string, field string, f fieldErrors) []string {
	out := []string{}
	if len(list) > wafMaxBypass {
		f[field] = fmt.Sprintf("Höchstens %d Einträge", wafMaxBypass)
	}
	seen := map[string]bool{}
	for i, raw := range list {
		p, err := parseBanTarget(strings.TrimSpace(raw))
		key := field + "." + strconv.Itoa(i)
		switch {
		case err != nil:
			f[key] = "Eine IP-Adresse oder ein Netz in CIDR-Schreibweise"
			continue
		case p.Addr().Is4() && p.Bits() < 8:
			f[key] = "Zu weit: Für IPv4 mindestens /8"
			continue
		case p.Addr().Is6() && p.Bits() < 16:
			f[key] = "Zu weit: Für IPv6 mindestens /16"
			continue
		}
		s := p.Masked().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// WafSettings: globale Einstellungen der WAF (/api/waf/settings).
type WafSettings struct {
	UseInternalNetworks bool     `json:"use_internal_networks"`
	BypassCIDRs         []string `json:"bypass_cidrs"`
}

func (d *DB) loadWafSettings(q querier) WafSettings {
	s := WafSettings{BypassCIDRs: []string{}}
	if raw, err := getSetting(q, "waf_settings"); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &s)
	}
	if s.BypassCIDRs == nil {
		s.BypassCIDRs = []string{}
	}
	return s
}

func (a *App) handleGetWafSettings(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, a.db.loadWafSettings(a.db.sql))
}

// handlePutWafSettings ersetzt das Objekt.
func (a *App) handlePutWafSettings(w http.ResponseWriter, r *http.Request, _ string) {
	in := WafSettings{BypassCIDRs: []string{}}
	if !readLenientJSON(w, r, &in) {
		return
	}
	f := fieldErrors{}
	in.BypassCIDRs = normalizeBypassCIDRs(in.BypassCIDRs, "bypass_cidrs", f)
	if len(f) > 0 {
		writeWafErr(w, f)
		return
	}
	raw, _ := json.Marshal(in)
	if err := a.applyChange(r.Context(), func(tx *sql.Tx) error { return setSetting(tx, "waf_settings", string(raw)) }); err != nil {
		writeWafErr(w, err)
		return
	}
	a.wafBypass.reset()
	writeJSON(w, http.StatusOK, in)
}

// globalWafBypass: die globale Liste, mit use_internal_networks auch die Netze der Liste „Intern“.
func globalWafBypass(s WafSettings, internal []string) []string {
	out := append([]string{}, s.BypassCIDRs...)
	if s.UseInternalNetworks {
		out = append(out, internal...)
	}
	return out
}

// hostWafBypass: Netze, die für diesen Host an der WAF vorbeigehen (global und Host zusammen).
func hostWafBypass(c WafConfig, global []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range append(append([]string{}, global...), c.BypassCIDRs...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type wafBypassState struct {
	mu    sync.Mutex
	at    time.Time
	hosts map[int64]int64
	total int64
}

func (s *wafBypassState) reset() {
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}

// wafBypassCounts zählt die heutigen Anfragen an Hosts mit WAF von Adressen aus deren Umgehung,
// aus dem Access-Log. Das Ergebnis liegt eine Minute im Speicher.
func (a *App) wafBypassCounts(ctx context.Context, now time.Time) (map[int64]int64, int64) {
	st := &a.wafBypass
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.at.IsZero() && now.Sub(st.at) < wafBypassCacheTTL {
		return st.hosts, st.total
	}
	perHost, total := map[int64]int64{}, int64(0)
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return perHost, 0
	}
	settings, err := a.caddySettings(a.db.sql)
	if err != nil {
		return perHost, 0
	}
	ranges := map[int64][]netip.Prefix{}
	for id, c := range settings.Waf {
		ranges[id] = parsePrefixes(hostWafBypass(c, settings.WafBypass))
	}
	y, m, d := now.Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, now.Location()).UnixMilli()
	rows, err := a.db.sql.QueryContext(ctx, `SELECT host, ip, COUNT(*) FROM requests WHERE ts >= ? GROUP BY host, ip`, start)
	if err != nil {
		return perHost, 0
	}
	defer rows.Close()
	for rows.Next() {
		var host, ip string
		var n int64
		if rows.Scan(&host, &ip, &n) != nil {
			continue
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		for _, h := range hosts {
			if !certCovers(h.Domains, host) {
				continue
			}
			for _, p := range ranges[h.ID] {
				if p.Contains(addr) {
					perHost[h.ID] += n
					total += n
					break
				}
			}
			break
		}
	}
	st.hosts, st.total, st.at = perHost, total, now
	return perHost, total
}
