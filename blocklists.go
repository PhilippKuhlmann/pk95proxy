package main

// Blocklisten per Schalter. Das Panel lädt die Listen, fasst sie zusammen und legt das Ergebnis ab, der
// Root-Agent lädt es in nftables. Abgewiesen wird dort, also noch vor dem TLS-Handshake.
//
// Gesperrt wird nur Port 443: Let's Encrypt prüft unter anderem aus der Cloud, und über Port 80 gibt es
// ohnehin nur die Weiterleitung auf HTTPS. Mit aktiver Liste nutzt Caddy darum nur die Prüfung über Port 80.
//
// Solange kein Schalter an ist, lädt das Panel nichts herunter und sperrt nichts.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	blocklistTable       = "pk95proxy_blocklists"
	blocklistRequestName = "blocklists-request"
	blocklistDataName    = "blocklists.txt"
	blocklistStatusName  = "blocklists-status.json"
	blocklistHashName    = "blocklists.hash"
	blocklistDirName     = "blocklists"
	blocklistSettingsKey = "blocklists"

	blocklistRefresh     = 6 * time.Hour
	blocklistRetry       = 30 * time.Minute
	blocklistTick        = 5 * time.Minute
	blocklistStatusEvery = time.Minute
	maxBlocklistDownload = 32 << 20
	maxBlocklistRanges   = 500_000
	maxBlocklistFile     = 32 << 20
	maxCustomBlocklists  = 32
	minBlocklistBits4    = 8
	minBlocklistBits6    = 16
)

const firehol = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"

type blocklistDef struct {
	ID          string
	Name        string
	Description string
	Warning     string
	Recommended bool
	URLs        []string
	Includes    []string
}

// Die Gesamtliste umfasst nur Listen bekannter Angreifer. Tor, Cloud und KI-Bots treffen auch harmlose Besucher.
var blocklistCatalog = []blocklistDef{
	{ID: "all", Name: "Gesamtliste", Recommended: true, Includes: []string{"spamhaus", "firehol", "blocklistde", "dshield", "botnets"},
		Description: "Spamhaus DROP, FireHOL, blocklist.de, DShield und Botnetze zusammen. Ohne Tor, Cloud-Netze und KI-Bots."},
	{ID: "spamhaus", Name: "Spamhaus DROP", Description: "Netze, die vollständig von Kriminellen kontrolliert werden.",
		URLs: []string{"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"}},
	{ID: "firehol", Name: "FireHOL", Description: "FireHOL Level 1, eine Sammlung von Netzen mit sehr wenigen Fehlalarmen.",
		URLs: []string{firehol + "firehol_level1.netset"}},
	{ID: "blocklistde", Name: "blocklist.de", Description: "Adressen, die andere Server in den letzten Tagen wegen Angriffen gemeldet haben. Trifft selten auch befallene Privatanschlüsse.",
		URLs: []string{"https://lists.blocklist.de/lists/all.txt"}},
	{ID: "dshield", Name: "DShield", Description: "Die Netze, aus denen gerade am meisten gescannt wird.",
		URLs: []string{firehol + "dshield.netset"}},
	{ID: "botnets", Name: "Botnetze", Description: "Steuerserver von Botnetzen, vom Feodo Tracker (abuse.ch).",
		URLs: []string{"https://feodotracker.abuse.ch/downloads/ipblocklist.txt"}},
	{ID: "tor", Name: "Tor", Description: "Alle Tor-Ausgangsknoten.", Warning: "Sperrt auch alle harmlosen Tor-Nutzer.",
		URLs: []string{"https://check.torproject.org/torbulkexitlist"}},
	{ID: "cloud", Name: "Cloud-Netze", Description: "AWS, Google Cloud, Oracle Cloud und DigitalOcean. Andere Anbieter, etwa Azure oder Hetzner, sind nicht dabei.",
		Warning: "Sperrt auch nützliche Dienste aus diesen Netzen, etwa externes Monitoring, Webhooks und VPNs. Solche Adressen gehören unter „Nie sperren“.",
		URLs: []string{"https://ip-ranges.amazonaws.com/ip-ranges.json", "https://www.gstatic.com/ipranges/cloud.json",
			"https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", "https://digitalocean.com/geo/google.csv"}},
	{ID: "aibots", Name: "KI-Bots", Description: "OpenAI und Perplexity. Anbieter, die keine Adressen veröffentlichen, erkennt diese Liste nicht.",
		URLs: []string{"https://openai.com/gptbot.json", "https://openai.com/searchbot.json", "https://openai.com/chatgpt-user.json",
			"https://www.perplexity.ai/perplexitybot.json", "https://www.perplexity.ai/perplexity-user.json"}},
}

type CustomBlocklist struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

type BlocklistConfig struct {
	Enabled []string          `json:"enabled"`
	Custom  []CustomBlocklist `json:"custom"`
}

func (d *DB) loadBlocklistConfig(q querier) (BlocklistConfig, error) {
	cfg := BlocklistConfig{Enabled: []string{}, Custom: []CustomBlocklist{}}
	raw, err := getSetting(q, blocklistSettingsKey)
	if err != nil || raw == "" {
		return cfg, err
	}
	return cfg, json.Unmarshal([]byte(raw), &cfg)
}

func saveBlocklistConfig(q querier, cfg BlocklistConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return setSetting(q, blocklistSettingsKey, string(raw))
}

func blocklistDefs(cfg BlocklistConfig) []blocklistDef {
	defs := append([]blocklistDef{}, blocklistCatalog...)
	for _, c := range cfg.Custom {
		defs = append(defs, blocklistDef{ID: c.ID, Name: c.Name, URLs: []string{c.URL}})
	}
	return defs
}

// wantedBlocklistURLs liefert die Adressen aller eingeschalteten Listen, enthaltene Listen eingeschlossen.
func wantedBlocklistURLs(cfg BlocklistConfig) []string {
	defs := map[string]blocklistDef{}
	for _, d := range blocklistDefs(cfg) {
		defs[d.ID] = d
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(d blocklistDef) {
		for _, u := range d.URLs {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	for _, id := range cfg.Enabled {
		d, ok := defs[id]
		if !ok {
			continue
		}
		add(d)
		for _, inc := range d.Includes {
			add(defs[inc])
		}
	}
	sort.Strings(out)
	return out
}

// --- Listen lesen --------------------------------------------------------

func isBlocklistAddrChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.' || c == '/'
}

func blocklistPrefix(tok string) (netip.Prefix, bool) {
	if !strings.ContainsAny(tok, ".:") {
		return netip.Prefix{}, false
	}
	if strings.Contains(tok, "/") {
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapOffset(p.Addr())), true
	}
	a, err := netip.ParseAddr(tok)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func unmapOffset(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

// parseBlocklist findet Adressen in Text, CSV und JSON, damit auch unbekannte Listen ohne Update funktionieren.
// Zu große Netze bleiben draußen: Eine defekte Liste soll nicht halb das Internet sperren. Private Netze
// stehen wirklich in manchen Listen, FireHOL etwa führt 10.0.0.0/8, und dürfen hier nie gesperrt werden.
func parseBlocklist(raw []byte) (out []netip.Prefix, skipped int) {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' || bytes.HasPrefix(line, []byte("//")) {
			continue
		}
		if line[0] != '{' && line[0] != '[' && line[0] != '"' {
			if i := bytes.IndexAny(line, "#;"); i >= 0 {
				line = line[:i]
			}
		}
		for i := 0; i < len(line); {
			if !isBlocklistAddrChar(line[i]) {
				i++
				continue
			}
			j := i
			for j < len(line) && isBlocklistAddrChar(line[j]) {
				j++
			}
			p, ok := blocklistPrefix(string(line[i:j]))
			i = j
			if !ok {
				continue
			}
			min := minBlocklistBits4
			if p.Addr().Is6() {
				min = minBlocklistBits6
			}
			if p.Bits() < min || !blockable(p) {
				skipped++
				continue
			}
			out = append(out, p.Masked())
		}
	}
	return out, skipped
}

// subtractRanges nimmt Ausnahmen aus sortierten, zusammengefassten Bereichen heraus.
func subtractRanges(in, exempt []addrRange) []addrRange {
	out := make([]addrRange, 0, len(in))
	j := 0
	for _, r := range in {
		for j < len(exempt) && exempt[j].to.Less(r.from) {
			j++
		}
		from, done := r.from, false
		for k := j; k < len(exempt) && !r.to.Less(exempt[k].from); k++ {
			if from.Less(exempt[k].from) {
				out = append(out, addrRange{from, exempt[k].from.Prev()})
			}
			next := exempt[k].to.Next()
			if !next.IsValid() || r.to.Less(next) {
				done = true
				break
			}
			from = next
		}
		if !done {
			out = append(out, addrRange{from, r.to})
		}
	}
	return out
}

func splitFamilies(list []netip.Prefix) (v4, v6 []addrRange) {
	for _, p := range list {
		if p.Addr().Is4() {
			v4 = append(v4, prefixRange(p))
		} else {
			v6 = append(v6, prefixRange(p))
		}
	}
	return mergeRanges(v4), mergeRanges(v6)
}

// --- Herunterladen -------------------------------------------------------

type feedState struct {
	FetchedAt int64  `json:"fetched_at"`
	Count     int    `json:"count"`
	Error     string `json:"error,omitempty"`
	ErrorAt   int64  `json:"error_at,omitempty"`
}

type blocklistRuntime struct {
	mu        sync.Mutex
	feeds     map[string]*feedState
	loaded    bool
	published string
	error     string
	lastAsked time.Time
}

func (a *App) blocklistDir() string { return filepath.Join(a.cfg.DataDir, blocklistDirName) }

func (a *App) feedPath(u string) string {
	sum := sha256.Sum256([]byte(u))
	return filepath.Join(a.blocklistDir(), hex.EncodeToString(sum[:16])+".txt")
}

func blocklistHTTPClient() *http.Client {
	return &http.Client{
		Timeout: time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 || r.URL.Scheme != "https" {
				return errors.New("unerlaubte Weiterleitung")
			}
			return nil
		},
	}
}

func (a *App) downloadFeed(ctx context.Context, u string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PK95-Proxy")
	client := a.blocklistHTTP
	if client == nil {
		client = blocklistHTTPClient()
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Antwort %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBlocklistDownload+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBlocklistDownload {
		return nil, errors.New("Die Liste ist zu groß")
	}
	list, _ := parseBlocklist(raw)
	// Eine Fehlerseite mit Status 200 soll nicht die letzte gute Fassung ersetzen.
	if len(list) == 0 {
		return nil, errors.New("Die Antwort enthält keine Adressen")
	}
	return list, nil
}

func (a *App) loadFeedStateLocked() {
	if a.blocklists.loaded {
		return
	}
	a.blocklists.loaded = true
	a.blocklists.feeds = map[string]*feedState{}
	raw, err := os.ReadFile(filepath.Join(a.blocklistDir(), "state.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &a.blocklists.feeds); err != nil {
			log.Printf("Blocklisten: %v", err)
			a.blocklists.feeds = map[string]*feedState{}
		}
	}
}

func (a *App) saveFeedStateLocked() {
	raw, err := json.Marshal(a.blocklists.feeds)
	if err == nil {
		err = writeFileAtomic(filepath.Join(a.blocklistDir(), "state.json"), raw, 0o600)
	}
	if err != nil {
		log.Printf("Blocklisten: %v", err)
	}
}

// refreshBlocklists lädt fällige Listen. Scheitert eine, bleibt ihre letzte Fassung aktiv.
func (a *App) refreshBlocklists(ctx context.Context, now time.Time) error {
	cfg, err := a.db.loadBlocklistConfig(a.db.sql)
	if err != nil {
		return err
	}
	wanted := wantedBlocklistURLs(cfg)
	a.blocklists.mu.Lock()
	a.loadFeedStateLocked()
	// Ausgeschaltete Listen löschen: Beim Einschalten sollen keine alten Daten gelten.
	keep := map[string]bool{}
	for _, u := range wanted {
		keep[u] = true
	}
	for u := range a.blocklists.feeds {
		if !keep[u] {
			delete(a.blocklists.feeds, u)
			if err := os.Remove(a.feedPath(u)); err != nil && !os.IsNotExist(err) {
				log.Printf("Blocklisten: %v", err)
			}
		}
	}
	due := []string{}
	for _, u := range wanted {
		st := a.blocklists.feeds[u]
		switch {
		case st == nil:
			due = append(due, u)
		case st.Error != "" && now.UnixMilli()-st.ErrorAt >= blocklistRetry.Milliseconds():
			due = append(due, u)
		case st.Error == "" && now.UnixMilli()-st.FetchedAt >= blocklistRefresh.Milliseconds():
			due = append(due, u)
		}
	}
	a.saveFeedStateLocked()
	a.blocklists.mu.Unlock()

	for _, u := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		list, err := a.downloadFeed(ctx, u)
		var body bytes.Buffer
		for _, p := range list {
			body.WriteString(p.String())
			body.WriteByte('\n')
		}
		if err == nil {
			err = writeFileAtomic(a.feedPath(u), body.Bytes(), 0o600)
		}
		a.blocklists.mu.Lock()
		st := a.blocklists.feeds[u]
		if st == nil {
			st = &feedState{}
			a.blocklists.feeds[u] = st
		}
		if err != nil {
			st.Error, st.ErrorAt = err.Error(), now.UnixMilli()
			log.Printf("Blocklisten: %s: %v", u, err)
		} else {
			*st = feedState{FetchedAt: now.UnixMilli(), Count: len(list)}
		}
		a.saveFeedStateLocked()
		a.blocklists.mu.Unlock()
	}
	return nil
}

// buildBlocklistData fasst alle Listen zusammen und nimmt interne Netze und "Nie sperren" heraus.
func (a *App) buildBlocklistData() ([]byte, int, error) {
	cfg, err := a.db.loadBlocklistConfig(a.db.sql)
	if err != nil {
		return nil, 0, err
	}
	_, _, exempt, err := a.guardInputs()
	if err != nil {
		return nil, 0, err
	}
	all := []netip.Prefix{}
	for _, u := range wantedBlocklistURLs(cfg) {
		raw, err := os.ReadFile(a.feedPath(u))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		list, _ := parseBlocklist(raw)
		all = append(all, list...)
	}
	v4, v6 := splitFamilies(all)
	ex4, ex6 := splitFamilies(exempt)
	ex4, ex6 = addNeverBlocked(ex4, ex6)
	v4, v6 = subtractRanges(v4, ex4), subtractRanges(v6, ex6)
	if n := len(v4) + len(v6); n > maxBlocklistRanges {
		return nil, n, fmt.Errorf("Zusammen sind es %d Netze, möglich sind %d. Es bleibt die letzte Fassung aktiv", n, maxBlocklistRanges)
	}
	var b bytes.Buffer
	for _, r := range append(v4, v6...) {
		if r.from == r.to {
			fmt.Fprintf(&b, "%s\n", r.from)
		} else {
			fmt.Fprintf(&b, "%s-%s\n", r.from, r.to)
		}
	}
	return b.Bytes(), len(v4) + len(v6), nil
}

func (a *App) requestBlocklistApply() error {
	return writeFileAtomic(filepath.Join(a.cfg.AgentDir, "request", blocklistRequestName), []byte("blocklists\n"), 0o600)
}

func (a *App) publishBlocklists() error {
	if a.cfg.AgentDir == "" {
		return nil
	}
	data, _, err := a.buildBlocklistData()
	a.blocklists.mu.Lock()
	defer a.blocklists.mu.Unlock()
	if err != nil {
		a.blocklists.error = err.Error()
		return err
	}
	a.blocklists.error = ""
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if hash == a.blocklists.published {
		return nil
	}
	path := filepath.Join(a.cfg.AgentDir, "request", blocklistDataName)
	// Nie eingeschaltet: keine Tabelle anlegen, die niemand braucht.
	if _, err := os.Stat(path); len(data) == 0 && os.IsNotExist(err) {
		a.blocklists.published = hash
		return nil
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	if err := a.requestBlocklistApply(); err != nil {
		return err
	}
	a.blocklists.published = hash
	return nil
}

func (a *App) kickBlocklists() {
	select {
	case a.blocklistKick <- struct{}{}:
	default:
	}
}

func (a *App) runBlocklists(ctx context.Context) {
	for {
		now := time.Now()
		if err := a.refreshBlocklists(ctx, now); err != nil && ctx.Err() == nil {
			log.Printf("Blocklisten: %v", err)
		}
		if err := a.publishBlocklists(); err != nil && ctx.Err() == nil {
			log.Printf("Blocklisten: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-a.blocklistKick:
		case <-time.After(blocklistTick):
		}
	}
}

// --- API -----------------------------------------------------------------

type blocklistView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Warning     string   `json:"warning,omitempty"`
	Recommended bool     `json:"recommended,omitempty"`
	Custom      bool     `json:"custom,omitempty"`
	URLs        []string `json:"urls"`
	Enabled     bool     `json:"enabled"`
	IncludedBy  string   `json:"included_by,omitempty"`
	Count       int      `json:"count"`
	FetchedAt   int64    `json:"fetched_at,omitempty"`
	Error       string   `json:"error,omitempty"`
	Pending     bool     `json:"pending,omitempty"`
}

func (a *App) readBlocklistStatus() (*BlocklistStatus, error) {
	raw, err := os.ReadFile(filepath.Join(a.cfg.AgentDir, blocklistStatusName))
	if err != nil {
		return nil, err
	}
	var st BlocklistStatus
	return &st, json.Unmarshal(raw, &st)
}

// askBlocklistCounter lässt den Agenten den Zähler lesen, aber nur wenn jemand hinsieht. In der
// Demo gibt es keinen Agenten, und Lesen legt dort auch keinen Auftrag ab.
func (a *App) askBlocklistCounter(cfg BlocklistConfig) {
	if a.demo || len(cfg.Enabled) == 0 || a.cfg.AgentDir == "" {
		return
	}
	a.blocklists.mu.Lock()
	due := time.Since(a.blocklists.lastAsked) >= blocklistStatusEvery
	if due {
		a.blocklists.lastAsked = time.Now()
	}
	a.blocklists.mu.Unlock()
	if due {
		if err := a.requestBlocklistApply(); err != nil {
			log.Printf("Blocklisten: %v", err)
		}
	}
}

func (a *App) blocklistOverview() (map[string]any, error) {
	cfg, err := a.db.loadBlocklistConfig(a.db.sql)
	if err != nil {
		return nil, err
	}
	enabled := map[string]bool{}
	for _, id := range cfg.Enabled {
		enabled[id] = true
	}
	includedBy := map[string]string{}
	for _, d := range blocklistCatalog {
		if enabled[d.ID] {
			for _, inc := range d.Includes {
				includedBy[inc] = d.Name
			}
		}
	}
	a.blocklists.mu.Lock()
	defer a.blocklists.mu.Unlock()
	a.loadFeedStateLocked()
	lists := []blocklistView{}
	customIDs := map[string]bool{}
	for _, c := range cfg.Custom {
		customIDs[c.ID] = true
	}
	for _, d := range blocklistDefs(cfg) {
		v := blocklistView{ID: d.ID, Name: d.Name, Description: d.Description, Warning: d.Warning, Recommended: d.Recommended,
			Custom: customIDs[d.ID], URLs: d.URLs, Enabled: enabled[d.ID], IncludedBy: includedBy[d.ID]}
		if v.URLs == nil {
			v.URLs = []string{}
		}
		for _, u := range d.URLs {
			st := a.blocklists.feeds[u]
			if st == nil {
				v.Pending = v.Pending || v.Enabled || v.IncludedBy != ""
				continue
			}
			v.Count += st.Count
			if st.FetchedAt > 0 && (v.FetchedAt == 0 || st.FetchedAt < v.FetchedAt) {
				v.FetchedAt = st.FetchedAt
			}
			if st.Error != "" && v.Error == "" {
				v.Error = st.Error
			}
			v.Pending = v.Pending || (st.FetchedAt == 0 && st.Error == "")
		}
		lists = append(lists, v)
	}
	view := map[string]any{"lists": lists, "error": a.blocklists.error}
	return view, nil
}

func (a *App) handleGetBlocklists(w http.ResponseWriter, _ *http.Request, _ string) {
	view, err := a.blocklistOverview()
	if err != nil {
		writeErr(w, err)
		return
	}
	cfg, err := a.db.loadBlocklistConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	a.askBlocklistCounter(cfg)
	if st, err := a.readBlocklistStatus(); err == nil {
		view["status"] = st
	}
	writeJSON(w, http.StatusOK, view)
}

func (a *App) handlePutBlocklist(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	id := r.PathValue("id")
	// Über applyChange: Caddy prüft mit aktiver Liste nur noch über Port 80.
	err := a.applyChange(r.Context(), func(tx *sql.Tx) error {
		cfg, err := a.db.loadBlocklistConfig(tx)
		if err != nil {
			return err
		}
		known := false
		for _, d := range blocklistDefs(cfg) {
			known = known || d.ID == id
		}
		if !known {
			return sql.ErrNoRows
		}
		next := []string{}
		for _, e := range cfg.Enabled {
			if e != id {
				next = append(next, e)
			}
		}
		if in.Enabled {
			next = append(next, id)
		}
		cfg.Enabled = next
		return saveBlocklistConfig(tx, cfg)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.kickBlocklists()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func normalizeBlocklistURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return "", invalid("Bitte eine vollständige Adresse mit https:// angeben")
	}
	return raw, nil
}

func (a *App) handleAddBlocklist(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 60 {
		writeError(w, http.StatusBadRequest, "Bitte einen Namen mit höchstens 60 Zeichen angeben")
		return
	}
	u, err := normalizeBlocklistURL(in.URL)
	if err != nil {
		writeErr(w, err)
		return
	}
	sum := sha256.Sum256([]byte(u))
	item := CustomBlocklist{ID: "custom-" + hex.EncodeToString(sum[:8]), Name: in.Name, URL: u}
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		cfg, err := a.db.loadBlocklistConfig(tx)
		if err != nil {
			return err
		}
		if len(cfg.Custom) >= maxCustomBlocklists {
			return invalid("Es sind höchstens %d eigene Listen möglich", maxCustomBlocklists)
		}
		for _, d := range blocklistDefs(cfg) {
			for _, existing := range d.URLs {
				if existing == u {
					return invalid("Diese Liste gibt es schon als %s", d.Name)
				}
			}
		}
		cfg.Custom = append(cfg.Custom, item)
		cfg.Enabled = append(cfg.Enabled, item.ID)
		return saveBlocklistConfig(tx, cfg)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.kickBlocklists()
	writeJSON(w, http.StatusCreated, item)
}

func (a *App) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request, _ string) {
	id := r.PathValue("id")
	err := a.applyChange(r.Context(), func(tx *sql.Tx) error {
		cfg, err := a.db.loadBlocklistConfig(tx)
		if err != nil {
			return err
		}
		custom := []CustomBlocklist{}
		for _, c := range cfg.Custom {
			if c.ID != id {
				custom = append(custom, c)
			}
		}
		if len(custom) == len(cfg.Custom) {
			return sql.ErrNoRows
		}
		enabled := []string{}
		for _, e := range cfg.Enabled {
			if e != id {
				enabled = append(enabled, e)
			}
		}
		cfg.Custom, cfg.Enabled = custom, enabled
		return saveBlocklistConfig(tx, cfg)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.kickBlocklists()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Root-Agent ----------------------------------------------------------

type BlocklistStatus struct {
	AppliedAt int64  `json:"applied_at"`
	Networks  int    `json:"networks"`
	Dropped   int64  `json:"dropped"`
	Error     string `json:"error,omitempty"`
}

// parseBlocklistFile prüft jede Zeile. Die Datei stammt vom rechtelosen Panel: Eine ungültige Zeile verwirft
// die ganze Datei, und private Netze bleiben auch dann offen, wenn sie darin stehen.
func parseBlocklistFile(raw []byte) (v4, v6 []addrRange, err error) {
	total := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		if total++; total > maxBlocklistRanges {
			return nil, nil, fmt.Errorf("mehr als %d Netze", maxBlocklistRanges)
		}
		fromText, toText, isRange := strings.Cut(line, "-")
		from, err := netip.ParseAddr(fromText)
		if err != nil {
			return nil, nil, err
		}
		to := from
		if isRange {
			if to, err = netip.ParseAddr(toText); err != nil {
				return nil, nil, err
			}
		}
		if from.Is4() != to.Is4() || from.Zone() != "" || to.Zone() != "" || to.Less(from) || from.Is4In6() || to.Is4In6() {
			return nil, nil, fmt.Errorf("ungültiger Bereich %q", line)
		}
		if from.Is4() {
			v4 = append(v4, addrRange{from, to})
		} else {
			v6 = append(v6, addrRange{from, to})
		}
	}
	never4, never6 := addNeverBlocked(nil, nil)
	return subtractRanges(mergeRanges(v4), never4), subtractRanges(mergeRanges(v6), never6), nil
}

// buildBlocklistRules wird atomar geladen, die Tabelle bleibt bestehen, damit der Zähler weiterläuft.
func buildBlocklistRules(v4, v6 []addrRange) string {
	var b strings.Builder
	fmt.Fprintf(&b, `table inet %[1]s {
  set listed4 { type ipv4_addr; flags interval; }
  set listed6 { type ipv6_addr; flags interval; }
  counter dropped { }
  chain input { type filter hook input priority -15; policy accept; }
}
flush set inet %[1]s listed4
flush set inet %[1]s listed6
flush chain inet %[1]s input
`, blocklistTable)
	writeElements(&b, blocklistTable, "listed4", v4)
	writeElements(&b, blocklistTable, "listed6", v6)
	fmt.Fprintf(&b, `add rule inet %[1]s input ip saddr @listed4 tcp dport 443 counter name dropped drop
add rule inet %[1]s input ip saddr @listed4 udp dport 443 counter name dropped drop
add rule inet %[1]s input ip6 saddr @listed6 tcp dport 443 counter name dropped drop
add rule inet %[1]s input ip6 saddr @listed6 udp dport 443 counter name dropped drop
`, blocklistTable)
	dropLegacyTable(&b, legacyBlocklistTable)
	return b.String()
}

func (a *agent) previousBlocklistStatus() BlocklistStatus {
	var st BlocklistStatus
	if raw, err := os.ReadFile(filepath.Join(a.dir, blocklistStatusName)); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

// applyBlocklists lädt die Liste nur neu, wenn sie sich geändert hat. Sonst liest es nur den Zähler:
// Ein Neuladen dauert bei großen Listen und ist dafür unnötig. Scheitert es, bleibt das Regelwerk aktiv.
func (a *agent) applyBlocklists(ctx context.Context, force bool) BlocklistStatus {
	prev := a.previousBlocklistStatus()
	raw, err := readUntrusted(filepath.Join(a.requestDir(), blocklistDataName), maxBlocklistFile)
	if err != nil && !os.IsNotExist(err) {
		prev.Error = "Die Blocklisten sind nicht lesbar: " + err.Error()
		return prev
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	hashPath := filepath.Join(a.dir, blocklistHashName)
	if old, err := os.ReadFile(hashPath); !force && err == nil && string(old) == hash {
		if _, err := a.run(ctx, nil, "nft", "list", "counter", "inet", blocklistTable, "dropped"); err == nil {
			prev.Dropped = a.readDropped(ctx, blocklistTable)
			prev.Error = ""
			return prev
		}
	}
	v4, v6, err := parseBlocklistFile(raw)
	if err != nil {
		prev.Error = "Die Blocklisten sind ungültig: " + err.Error()
		return prev
	}
	rules := filepath.Join(a.dir, "blocklists.nft")
	if err := os.WriteFile(rules, []byte(buildBlocklistRules(v4, v6)), 0o600); err != nil {
		prev.Error = err.Error()
		return prev
	}
	if out, err := a.run(ctx, nil, "nft", "-f", rules); err != nil {
		prev.Error = "Die Blocklisten konnten nicht geladen werden: " + tail(out, 300)
		return prev
	}
	if err := os.WriteFile(hashPath, []byte(hash), 0o600); err != nil {
		log.Printf("Agent: %v", err)
	}
	return BlocklistStatus{AppliedAt: a.now().UnixMilli(), Networks: len(v4) + len(v6), Dropped: a.readDropped(ctx, blocklistTable)}
}

// runBlocklists verarbeitet einen Auftrag. Beim Booten fehlt die Tabelle, dann zählt force.
func (a *agent) runBlocklists(ctx context.Context, force bool) {
	lock, err := os.OpenFile(filepath.Join(a.dir, "blocklists.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		log.Fatalf("Agent: %v", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		log.Fatalf("Agent: %v", err)
	}
	if err := os.Remove(filepath.Join(a.requestDir(), blocklistRequestName)); err != nil && !os.IsNotExist(err) {
		log.Printf("Agent: %v", err)
	}
	// Nie eingeschaltet: Beim Booten keine leere Tabelle anlegen.
	if _, err := os.Stat(filepath.Join(a.requestDir(), blocklistDataName)); force && os.IsNotExist(err) {
		// Eine Tabelle unter dem früheren Namen hätte hier keinen Auftrag mehr.
		if _, err := a.run(ctx, nil, "nft", "list", "table", "inet", legacyBlocklistTable); err == nil {
			_, _ = a.run(ctx, nil, "nft", "delete", "table", "inet", legacyBlocklistTable)
		}
		return
	}
	st := a.applyBlocklists(ctx, force)
	if st.Error != "" {
		log.Printf("Agent: %s", st.Error)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		log.Printf("Agent: %v", err)
		return
	}
	if err := a.writeShared(blocklistStatusName, raw); err != nil {
		log.Printf("Agent: %v", err)
	}
}
