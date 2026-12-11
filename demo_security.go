package main

// Beispieldaten der Seite Sicherheit: eine Ländersperre, die Gesamtliste der Blocklisten mit eigener
// Liste, Regeln der automatischen IP-Sperre und gesperrte Adressen aus 198.51.100.0/24 und 203.0.113.0/24.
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

func seedDemoSecurity(s *demoSeed) error {
	a := s.app
	countries := []string{"CN", "KP", "RU"}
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
	// Nur das eigene Feld: Den Rest der Datei (Updates) füllt gegebenenfalls ein anderer Seeder.
	status["firewall"] = FirewallStatus{Mode: "block", Countries: countries, Networks: 9214, AppliedAt: s.ms(6*24*time.Hour + 5*time.Hour), Dropped: 48213}
	if err := writeSecurityDemoJSON(statusPath, status); err != nil {
		return err
	}

	// Regeln der automatischen Sperre: Vorgaben, dazu Ausnahmen und Benachrichtigung.
	guard := defaultGuardConfig()
	guard.Exempt = []string{"198.51.100.10", "203.0.113.0/29"}
	guard.Notify = true
	if _, err := s.call("PUT", "/api/security/guard", guard); err != nil {
		return err
	}

	// Gesperrte Adressen, wie die Erkennung sie einträgt.
	hour := time.Hour
	bans := []struct {
		ip, reason, detail, host, country string
		strikes                           int
		age, length                       time.Duration
	}{
		{"203.0.113.45", "scan", "5 Scan-Pfade, zuletzt /.env", "cloud.example.com", "NL", 1, 40 * time.Minute, 24 * hour},
		{"198.51.100.77", "auth", "34 Anmeldefehler bei 41 Anfragen", "vault.example.com", "US", 1, 3 * hour, 24 * hour},
		{"203.0.113.128", "not_found", "52 nicht gefundene Seiten bei 60 Anfragen", "wiki.example.com", "FR", 2, 9 * hour, 7 * 24 * hour},
		{"198.51.100.201", "unknown_hosts", "6 unbekannte Hostnamen, zuletzt admin.example.com", "admin.example.com", "SE", 1, 14 * hour, 24 * hour},
		{"203.0.113.91", "repeat", "38× /login in 4 Min.", "git.example.com", "PL", 1, 20 * hour, 24 * hour},
		{"198.51.100.150", "waf", "12 WAF-Blocks, zuletzt /index.php?id=1%27", "docs.example.com", "GB", 3, 2 * 24 * hour, 30 * 24 * hour},
		{"203.0.113.17", "scan", "3 Scan-Pfade, zuletzt /.git/config", "home.example.com", "", 1, 5 * hour, 24 * hour},
	}
	for _, b := range bans {
		created := s.now.Add(-b.age)
		if err := s.exec(`INSERT INTO ip_bans(ip,reason,detail,host,country,source,strikes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			b.ip, b.reason, b.detail, b.host, b.country, banSourceAuto, b.strikes, created.UnixMilli(), created.Add(b.length).UnixMilli()); err != nil {
			return err
		}
	}
	// Von Hand über die Oberfläche: ein Netz dauerhaft.
	if _, err := s.call("POST", "/api/security/bans", map[string]any{"ip": "198.51.100.224/28", "hours": 0}); err != nil {
		return err
	}
	if err := writeSecurityDemoJSON(filepath.Join(a.cfg.AgentDir, banStatusName), BanStatus{AppliedAt: s.ms(2 * time.Minute), Count: len(bans) + 1, Dropped: 3127}); err != nil {
		return err
	}

	// Blocklisten: die Gesamtliste und eine eigene Liste; Stand der Abrufe wie nach dem letzten Laden.
	if _, err := s.call("PUT", "/api/blocklists/all", map[string]any{"enabled": true}); err != nil {
		return err
	}
	if _, err := s.post("/api/blocklists", map[string]any{"name": "Liste der Firma", "url": "https://example.com/sperrliste.txt"}); err != nil {
		return err
	}
	cfg, err := a.db.loadBlocklistConfig(a.db.sql)
	if err != nil {
		return err
	}
	feeds := map[string]*feedState{}
	counts := []int{1432, 3911, 24587, 20, 486, 57}
	i := 0
	for _, d := range blocklistDefs(cfg) {
		for _, u := range d.URLs {
			feeds[u] = &feedState{FetchedAt: s.ms(time.Duration(70+i*3) * time.Minute), Count: counts[i%len(counts)]}
			i++
		}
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
	return writeSecurityDemoJSON(filepath.Join(a.cfg.AgentDir, blocklistStatusName), BlocklistStatus{AppliedAt: s.ms(time.Minute), Networks: 29874, Dropped: 15342})
}

func writeSecurityDemoJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o640)
}
