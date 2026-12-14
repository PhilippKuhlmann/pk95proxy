package main

// Beispieldaten der Seite Sicherheit wie im Demo von PK95 Core: Ländersperre, Blocklisten (Gesamtliste
// und KI-Bots), Regeln der automatischen IP-Sperre, gesperrte Adressen und „Server-Header verbergen“.
// Was sonst der Root-Agent meldet (Netzbereiche, verworfene Pakete), steht in seinen Statusdateien.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

func init() {
	demoSeeders = append(demoSeeders, seedDemoSecurity)
}

// demoBans: gesperrte Adressen; strikes 1, 2 und 3 sperren 1, 7 und 30 Stunden, hours 0 dauerhaft.
var demoBans = []struct {
	ip, reason, detail, host, country string
	strikes                           int
	minutesAgo                        int
	hours                             int
}{
	{"198.51.100.230", banReasonRepeat, "30× /api/token/ in 52 s", "paperless.muster.example", "DE", 1, 12, 1},
	{"192.0.2.41", banReasonWaf, "12 Blocks der Web-Firewall", "git.muster.example", "IN", 1, 21, 1},
	{"203.0.113.77", banReasonAuth, "24 fehlgeschlagene Anmeldungen", "vault.muster.example", "NL", 1, 38, 1},
	{"192.0.2.188", banReasonScan, "/.env", "nextcloud.muster.example", "US", 2, 130, 7},
	{"203.0.113.9", banReasonNotFound, "41 verschiedene Pfade mit 404", "wiki.muster.example", "VN", 2, 300, 7},
	{"203.0.113.212", banReasonUnknown, "dev.muster.example, staging.muster.example, mail.muster.example", "", "BR", 3, 660, 30},
	{"203.0.113.150", banReasonScan, "/wp-login.php", "status.muster.example", "SG", 3, 1200, 30},
	{"192.0.2.99", banReasonManual, "Von Hand gesperrt: wiederholte Spam-Anfragen", "", "US", 1, 12 * 1440, 0},
}

// demoFeedCounts: Netze je Adresse der Blocklisten nach dem letzten Abruf (Summen wie in PK95 Core).
var demoFeedCounts = map[string]int{
	"https://www.spamhaus.org/drop/drop_v4.json":              1_342,
	"https://www.spamhaus.org/drop/drop_v6.json":              70,
	firehol + "firehol_level1.netset":                         4_486,
	"https://lists.blocklist.de/lists/all.txt":                54_917,
	firehol + "dshield.netset":                                20,
	"https://feodotracker.abuse.ch/downloads/ipblocklist.txt": 399,
	"https://openai.com/gptbot.json":                          21,
	"https://openai.com/searchbot.json":                       9,
	"https://openai.com/chatgpt-user.json":                    344,
	"https://www.perplexity.ai/perplexitybot.json":            18,
	"https://www.perplexity.ai/perplexity-user.json":          20,
}

func seedDemoSecurity(s *demoSeed) error {
	a := s.app
	countries := []string{"CN", "IR", "KP", "RU"}
	if _, err := s.call("PUT", "/api/security/countries", map[string]any{"mode": "block", "countries": countries}); err != nil {
		return err
	}
	// Den Auftrag erledigt sonst der Root-Agent: Auftrag weg, Ergebnis in seinen Status.
	_ = os.Remove(a.requestPath())
	_ = os.Remove(filepath.Join(a.cfg.AgentDir, "request", "geoblock.json"))
	status := map[string]any{}
	statusPath := filepath.Join(a.cfg.AgentDir, "status.json")
	if raw, err := os.ReadFile(statusPath); err == nil {
		_ = json.Unmarshal(raw, &status)
	}
	// Nur das eigene Feld: Den Rest der Datei (Updates) füllt seedDemoUpdates.
	status["firewall"] = FirewallStatus{Mode: "block", Countries: countries, Networks: 9843,
		AppliedAt: s.ms(2*24*time.Hour + 90*time.Minute), Dropped: 184_233}
	if err := writeSecurityDemoJSON(statusPath, status); err != nil {
		return err
	}

	// Regeln der automatischen Sperre; nie gesperrt: die öffentliche IP des Büros und das Steuerbüro.
	guard := GuardConfig{Enabled: true, WindowMinutes: 10, ScanHits: 3, NotFound: 30, AuthFails: 10, UnknownHosts: 5,
		RepeatHits: 30, WafBlocks: 10, BanHours: 1, Exempt: []string{"198.51.100.24", "192.0.2.77"}, Notify: true}
	if _, err := s.call("PUT", "/api/security/guard", guard); err != nil {
		return err
	}
	if _, err := s.call("PUT", "/api/security/hide-server", map[string]any{"enabled": true}); err != nil {
		return err
	}

	// Gesperrte Adressen, wie die Erkennung sie einträgt; die letzte von Hand und dauerhaft.
	for _, b := range demoBans {
		created := s.now.Add(-time.Duration(b.minutesAgo) * time.Minute)
		expires, source := int64(0), banSourceManual
		if b.hours > 0 {
			expires, source = created.Add(time.Duration(b.hours)*time.Hour).UnixMilli(), banSourceAuto
		}
		if err := s.exec(`INSERT INTO ip_bans(ip,reason,detail,host,country,source,strikes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			b.ip, b.reason, b.detail, b.host, b.country, source, b.strikes, created.UnixMilli(), expires); err != nil {
			return err
		}
	}
	if err := writeSecurityDemoJSON(filepath.Join(a.cfg.AgentDir, banStatusName), BanStatus{AppliedAt: s.ms(12 * time.Minute), Count: len(demoBans), Dropped: 4127}); err != nil {
		return err
	}

	// Blocklisten: Gesamtliste und KI-Bots, vor 17 Minuten abgerufen.
	for _, id := range []string{"all", "aibots"} {
		if _, err := s.call("PUT", "/api/blocklists/"+id, map[string]any{"enabled": true}); err != nil {
			return err
		}
	}
	fetched := s.ms(17 * time.Minute)
	feeds := map[string]*feedState{}
	for u, n := range demoFeedCounts {
		feeds[u] = &feedState{FetchedAt: fetched, Count: n}
	}
	if err := os.MkdirAll(a.blocklistDir(), 0o750); err != nil {
		return err
	}
	if err := writeSecurityDemoJSON(filepath.Join(a.blocklistDir(), "state.json"), feeds); err != nil {
		return err
	}
	// Der Panel-Prozess hat den Stand vielleicht schon gelesen.
	a.blocklists.mu.Lock()
	a.blocklists.loaded = false
	a.blocklists.mu.Unlock()
	return writeSecurityDemoJSON(filepath.Join(a.cfg.AgentDir, blocklistStatusName), BlocklistStatus{AppliedAt: fetched, Networks: 61_646, Dropped: 23_871})
}

func writeSecurityDemoJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o640)
}
