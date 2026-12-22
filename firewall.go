package main

// Die Ländersperre liegt in nftables statt in Caddy: Caddy kann ohne Fremd-Plugin nicht nach
// Ländern filtern, und Kernel-Sets bleiben auch bei Hunderttausenden Netzen schnell.
//
// Gesperrt wird nur Port 443. Port 80 bleibt offen, weil Let's Encrypt von Servern in
// mehreren Ländern aus prüft, dort gibt es meist nur die Weiterleitung auf HTTPS. Hosts, die
// Caddy über Port 80 selbst ausliefert (HTTP erlaubt, interne Namen), bekommen dieselben Netze
// in Caddy (geoHTTPRanges); die Prüfungen von Let's Encrypt beantwortet Caddy vor allen Routen.
//
// Zwei Modi: "block" sperrt die gewählten Länder, "allow" lässt nur sie zu. Adressen, die in
// keiner Datenbank stehen, kommen im Modus "allow" also nicht mehr durch.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"database/sql"

	"github.com/oschwald/maxminddb-golang"
)

const (
	firewallTable  = "pk95proxy_geo"
	maxGeoIPSize   = 128 << 20
	actionFirewall = "firewall"
	maxBansShown   = 500
)

var countryCodeRe = regexp.MustCompile(`^[A-Z]{2}$`)

var defaultGeoIP = filepath.Join(defaultDataDir, "geoip.mmdb")

type FirewallStatus struct {
	Mode      string   `json:"mode"`
	Countries []string `json:"countries"`
	Networks  int      `json:"networks"`
	AppliedAt int64    `json:"applied_at"`
	Error     string   `json:"error,omitempty"`
	Dropped   int64    `json:"dropped"`
}

func normalizeCountries(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if !countryCodeRe.MatchString(c) {
			return nil, invalid("%q ist kein gültiger Ländercode", c)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out, nil
}

type addrRange struct{ from, to netip.Addr }

// prefixRange liefert erste und letzte Adresse eines Netzes.
func prefixRange(p netip.Prefix) addrRange {
	p = p.Masked()
	first := p.Addr()
	raw := first.AsSlice()
	bits := p.Bits()
	for i := range raw {
		for b := 0; b < 8; b++ {
			if i*8+b >= bits {
				raw[i] |= 1 << (7 - b)
			}
		}
	}
	last, _ := netip.AddrFromSlice(raw)
	return addrRange{first, last}
}

// mergeRanges fasst angrenzende und überlappende Bereiche zusammen, das hält die Sets klein.
func mergeRanges(in []addrRange) []addrRange {
	sort.Slice(in, func(i, j int) bool { return in[i].from.Less(in[j].from) })
	out := []addrRange{}
	for _, r := range in {
		if n := len(out); n > 0 {
			cur := &out[n-1]
			if !cur.to.Next().IsValid() || !cur.to.Next().Less(r.from) {
				if cur.to.Less(r.to) {
					cur.to = r.to
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// blockable schützt vor Selbstaussperrung: Private Netze werden nie gesperrt, auch wenn eine
// fehlerhafte oder manipulierte Länder-Datenbank sie einem Land zuordnet.
func blockable(p netip.Prefix) bool {
	a := p.Masked().Addr()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, special := range neverBlocked {
		if netip.MustParsePrefix(special).Overlaps(p) {
			return false
		}
	}
	return true
}

var neverBlocked = []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10", "::1/128"}

// addNeverBlocked ergänzt die Freigabelisten um alle Netze, die nie gesperrt werden dürfen.
func addNeverBlocked(v4, v6 []addrRange) ([]addrRange, []addrRange) {
	for _, s := range neverBlocked {
		p := netip.MustParsePrefix(s)
		if p.Addr().Is4() {
			v4 = append(v4, prefixRange(p))
		} else {
			v6 = append(v6, prefixRange(p))
		}
	}
	return mergeRanges(v4), mergeRanges(v6)
}

// loadCountryNetworks liest alle Netze der gewählten Länder. Die Datei gehört dem Panel und
// wird daher ohne Symlinks gelesen und nur als Daten behandelt.
func loadCountryNetworks(path string, countries []string) (v4, v6 []addrRange, err error) {
	raw, err := readUntrusted(path, maxGeoIPSize)
	if err != nil {
		return nil, nil, err
	}
	reader, err := maxminddb.FromBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	wanted := map[string]bool{}
	for _, c := range countries {
		wanted[c] = true
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	networks := reader.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() {
		rec.Country.ISOCode = ""
		ipnet, err := networks.Network(&rec)
		if err != nil {
			return nil, nil, err
		}
		if !wanted[rec.Country.ISOCode] {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		ones, _ := ipnet.Mask.Size()
		if addr.Is4() && ones > 32 {
			ones -= 96
		}
		prefix := netip.PrefixFrom(addr, ones)
		if !prefix.IsValid() || !blockable(prefix) {
			continue
		}
		if addr.Is4() {
			v4 = append(v4, prefixRange(prefix))
		} else {
			v6 = append(v6, prefixRange(prefix))
		}
	}
	if err := networks.Err(); err != nil {
		return nil, nil, err
	}
	return mergeRanges(v4), mergeRanges(v6), nil
}

func writeSet(b *bytes.Buffer, name, kind string, ranges []addrRange) {
	fmt.Fprintf(b, "  set %s {\n    type %s\n    flags interval\n", name, kind)
	if len(ranges) > 0 {
		b.WriteString("    elements = {\n")
		for _, r := range ranges {
			if r.from == r.to {
				fmt.Fprintf(b, "      %s,\n", r.from)
			} else {
				fmt.Fprintf(b, "      %s-%s,\n", r.from, r.to)
			}
		}
		b.WriteString("    }\n")
	}
	b.WriteString("  }\n")
}

// buildFirewallRules erzeugt ein Regelwerk, das nft atomar lädt. Das vorherige
// Anlegen und Löschen ersetzt eine bestehende Tabelle, ohne dass der Schutz kurz fehlt.
func buildFirewallRules(mode string, v4, v6 []addrRange) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", firewallTable, firewallTable)
	dropLegacyTable(&b, legacyFirewallTable)
	if len(v4) == 0 && len(v6) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n", firewallTable)
	set4, set6, match4, match6 := "blocked4", "blocked6", "@blocked4", "@blocked6"
	if mode == geoModeAllow {
		set4, set6, match4, match6 = "allowed4", "allowed6", "!= @allowed4", "!= @allowed6"
	}
	writeSet(&b, set4, "ipv4_addr", v4)
	writeSet(&b, set6, "ipv6_addr", v6)
	fmt.Fprintf(&b, `  counter dropped {
  }
  chain input {
    type filter hook input priority -10; policy accept;
    iif lo accept
    ct state established,related accept
    ip saddr %[1]s tcp dport 443 counter name dropped drop
    ip saddr %[1]s udp dport 443 counter name dropped drop
    ip6 saddr %[2]s tcp dport 443 counter name dropped drop
    ip6 saddr %[2]s udp dport 443 counter name dropped drop
  }
}
`, match4, match6)
	return b.String()
}

// loadGeoPolicy liest den Auftrag des Panels. Eine unbrauchbare Datei hebt die Sperre auf, statt
// beim Booten alle Besucher auszusperren. Dateien ohne Modus stammen aus der Zeit vor der Freigabeliste.
func (a *agent) loadGeoPolicy() (string, []string) {
	raw, err := readUntrusted(filepath.Join(a.requestDir(), "geoblock.json"), 16<<10)
	if err != nil {
		return geoModeBlock, []string{}
	}
	var in struct {
		Mode      string   `json:"mode"`
		Countries []string `json:"countries"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return geoModeBlock, []string{}
	}
	out, err := normalizeCountries(in.Countries)
	if err != nil || (in.Mode != "" && in.Mode != geoModeBlock && in.Mode != geoModeAllow) {
		return geoModeBlock, []string{}
	}
	if in.Mode == geoModeAllow && len(out) > 0 {
		return geoModeAllow, out
	}
	if in.Mode == geoModeAllow {
		return geoModeBlock, []string{}
	}
	return geoModeBlock, out
}

// applyFirewall setzt die Sperre aus der Datei um. Scheitert das, bleibt das bisherige
// Regelwerk aktiv, weil nft die Datei nur vollständig oder gar nicht lädt.
func (a *agent) applyFirewall(ctx context.Context) FirewallStatus {
	mode, countries := a.loadGeoPolicy()
	st := FirewallStatus{Mode: mode, Countries: countries, AppliedAt: a.now().UnixMilli()}
	var v4, v6 []addrRange
	if len(countries) > 0 {
		var err error
		v4, v6, err = a.loadNetworks(defaultGeoIP, countries)
		if err != nil {
			st.Error = "Die Länder-Datenbank konnte nicht gelesen werden: " + err.Error()
			return st
		}
	}
	st.Networks = len(v4) + len(v6)
	if mode == geoModeAllow {
		// Eine leere oder defekte Datenbank würde sonst alle Besucher aussperren.
		if st.Networks == 0 {
			st.Error = "Für die freigegebenen Länder wurden keine Netze gefunden, die bisherige Regel bleibt aktiv"
			return st
		}
		v4, v6 = addNeverBlocked(v4, v6)
	}
	rules := filepath.Join(a.dir, "firewall.nft")
	if err := os.WriteFile(rules, []byte(buildFirewallRules(mode, v4, v6)), 0o600); err != nil {
		st.Error = err.Error()
		return st
	}
	if out, err := a.run(ctx, nil, "nft", "-f", rules); err != nil {
		st.Error = "Die Sperre konnte nicht geladen werden: " + tail(out, 300)
	}
	return st
}

func (a *agent) readDropped(ctx context.Context, table string) int64 {
	out, err := a.run(ctx, nil, "nft", "-j", "list", "counter", "inet", table, "dropped")
	if err != nil {
		return 0
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets int64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return 0
	}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			return e.Counter.Packets
		}
	}
	return 0
}

// --- Panel-Seite ---------------------------------------------------------

func (d *DB) loadCountryList(q querier, key string) ([]string, error) {
	raw, err := getSetting(q, key)
	if err != nil || raw == "" {
		return []string{}, err
	}
	out := []string{}
	return out, json.Unmarshal([]byte(raw), &out)
}

func (d *DB) loadGeoMode(q querier) (string, error) {
	mode, err := getSetting(q, "geo_mode")
	if err != nil || mode != geoModeAllow {
		return geoModeBlock, err
	}
	return mode, nil
}

func (a *App) handleGetSecurity(w http.ResponseWriter, _ *http.Request, _ string) {
	mode, err := a.db.loadGeoMode(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	blocked, err := a.db.loadCountryList(a.db.sql, "geo_block")
	if err != nil {
		writeErr(w, err)
		return
	}
	allowed, err := a.db.loadCountryList(a.db.sql, "geo_allow")
	if err != nil {
		writeErr(w, err)
		return
	}
	guard, err := a.db.loadGuardConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	settings, err := a.db.GetSettings(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	now := time.Now()
	bans, err := a.db.activeBans(now, maxBansShown)
	if err != nil {
		writeErr(w, err)
		return
	}
	var bansTotal int
	if err := a.db.sql.QueryRow(`SELECT COUNT(*) FROM ip_bans WHERE expires_at=0 OR expires_at>?`, now.UnixMilli()).Scan(&bansTotal); err != nil {
		writeErr(w, err)
		return
	}
	view := map[string]any{
		"mode": mode, "blocked": blocked, "allowed": allowed, "guard": guard, "bans": bans,
		"bans_total": bansTotal, "hide_server": settings.HideServer,
	}
	if st, err := a.readBanStatus(); err == nil {
		view["ban_status"] = st
	}
	if status, err := a.readAgentStatus(); err == nil {
		view["firewall"] = status.Firewall
		view["running"] = status.Running
	}
	if st, err := a.readBlocklistStatus(); err == nil {
		view["blocklist_networks"] = st.Networks
	}
	_, queued := os.Stat(a.requestPath())
	view["queued"] = queued == nil
	writeJSON(w, http.StatusOK, view)
}

func (a *App) handlePutSecurity(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Mode      string   `json:"mode"`
		Countries []string `json:"countries"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	countries, err := normalizeCountries(in.Countries)
	if err != nil {
		writeErr(w, err)
		return
	}
	listKey := "geo_block"
	switch in.Mode {
	case geoModeBlock:
	case geoModeAllow:
		listKey = "geo_allow"
		if len(countries) == 0 {
			writeError(w, http.StatusBadRequest, "Bitte mindestens ein Land freigeben, sonst wäre niemand mehr von außen erreichbar")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "Unbekannter Modus")
		return
	}
	if status, err := a.readAgentStatus(); err == nil && status.Running != "" {
		writeError(w, http.StatusConflict, "Es läuft gerade ein Update, bitte gleich noch einmal versuchen")
		return
	}
	if _, err := os.Stat(a.requestPath()); err == nil {
		writeError(w, http.StatusConflict, "Es wartet bereits ein Auftrag, bitte gleich noch einmal versuchen")
		return
	}
	raw, err := json.Marshal(countries)
	if err != nil {
		writeErr(w, err)
		return
	}
	// Mit aktiver Sperre darf Let's Encrypt nur über Port 80 prüfen, das regelt Caddys Konfiguration.
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		if err := setSetting(tx, "geo_mode", in.Mode); err != nil {
			return err
		}
		return setSetting(tx, listKey, string(raw))
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	fileBody, err := json.Marshal(map[string]any{"mode": in.Mode, "countries": countries})
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := writeFileAtomic(filepath.Join(a.cfg.AgentDir, "request", "geoblock.json"), fileBody, 0o600); err != nil {
		log.Printf("Ländersperre: %v", err)
		writeError(w, http.StatusBadGateway, "Die Sperre konnte nicht abgelegt werden")
		return
	}
	if err := writeFileAtomic(a.requestPath(), []byte(actionFirewall+"\n"), 0o600); err != nil {
		log.Printf("Ländersperre: %v", err)
		writeError(w, http.StatusBadGateway, "Der Auftrag konnte nicht abgelegt werden")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"mode": in.Mode, "countries": countries})
}

// rangePrefixes splits an address range into the fewest prefixes that cover it exactly.
func rangePrefixes(r addrRange) []netip.Prefix {
	var out []netip.Prefix
	from, to := r.from, r.to
	for from.IsValid() && from.Compare(to) <= 0 {
		bits := from.BitLen()
		// Largest prefix that starts at from and does not reach past to.
		for bits > 0 {
			p := netip.PrefixFrom(from, bits-1).Masked()
			if p.Addr() != from || prefixRange(p).to.Compare(to) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(from, bits)
		out = append(out, p)
		last := prefixRange(p).to
		if last == to {
			break
		}
		from = last.Next()
	}
	return out
}

// countryNetworks reads the networks of countries from the GeoIP database (replaced in tests).
var countryNetworks = loadCountryNetworks

// geoHTTPRanges: the networks of the country rule as prefixes for Caddy, the same ones the agent
// loads into nftables. Cached until mode, countries or the database change.
func (a *App) geoHTTPRanges(allow bool, countries []string) []string {
	path := filepath.Join(a.cfg.DataDir, "geoip.mmdb")
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	key := fmt.Sprintf("%v|%s|%d|%d", allow, strings.Join(countries, ","), fi.Size(), fi.ModTime().UnixNano())
	a.geoHTTP.mu.Lock()
	defer a.geoHTTP.mu.Unlock()
	if a.geoHTTP.key == key {
		return a.geoHTTP.ranges
	}
	v4, v6, err := countryNetworks(path, countries)
	if err != nil {
		log.Printf("Ländersperre für HTTP: %v", err)
		return nil
	}
	// Like the agent: an allow list without networks would lock everybody out.
	if allow && len(v4)+len(v6) == 0 {
		return nil
	}
	if allow {
		v4, v6 = addNeverBlocked(v4, v6)
	}
	out := []string{}
	for _, r := range append(v4, v6...) {
		for _, p := range rangePrefixes(r) {
			out = append(out, p.String())
		}
	}
	a.geoHTTP.key, a.geoHTTP.ranges = key, out
	return out
}
