package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Demo der Wartung wie im Demo von PK95 Core (updates()): Prüfergebnis des Update-Dienstes mit Caddy,
// Coraza und CRS ohne ausstehende Updates, vier Läufe im Verlauf, automatische Updates aus und ein
// Schwachstellenbericht ohne Funde. Einen Dienst, der Aufträge abarbeitet, gibt es im Demo nicht:
// Angestoßene Aufträge bleiben in der Warteschlange.
func init() { demoSeeders = append(demoSeeders, seedDemoUpdates) }

// demoGeoIPLoaded: Die Länder-Datenbank kommt am Monatsersten um 4:12 Uhr; vorher gilt die des Vormonats.
func demoGeoIPLoaded(now time.Time) time.Time {
	y, m, _ := now.Date()
	t := time.Date(y, m, 1, 4, 12, 0, 0, now.Location())
	if !t.Before(now) {
		t = t.AddDate(0, -1, 0)
	}
	return t
}

func seedDemoUpdates(s *demoSeed) error {
	geoip := demoGeoIPLoaded(s.now)
	run := func(ago time.Duration, action, trigger, log string) AgentRun {
		started := s.ms(ago)
		return AgentRun{ID: started, Started: started, Finished: started + 41_000, Action: action, Trigger: trigger, OK: true, Changes: []Upgrade{}, Log: log}
	}
	status := AgentStatus{
		CheckedAt: s.ms(3*time.Hour + 12*time.Minute), Debian: "13.2", Kernel: "6.17.2-1-pve",
		Components: []Component{
			{Name: "Caddy", Package: "caddy", Installed: "v2.11.4"},
			{Name: "PK95 Proxy", Package: "pk95proxy"}, // Version setzt withRunningVersion
			{Name: "Coraza (WAF)", Package: "coraza", Installed: "v2.6.2"},
			{Name: "OWASP CRS", Package: "crs", Installed: "4.25.0"},
		},
		Upgrades: []Upgrade{},
		Runs: []AgentRun{
			run(3*time.Hour+12*time.Minute, actionCheck, triggerAuto, "Komponenten geprüft\nCaddy v2.11.4, Coraza v2.6.2, CRS 4.25.0"),
			run(2*24*time.Hour+90*time.Minute, actionFirewall, triggerAuto, "Ländersperre neu geladen: 4 Länder, 9.843 Netzbereiche"),
			run(s.now.Sub(geoip), actionGeoIP, triggerAuto, "Länder-Datenbank geladen (DB-IP Lite, "+geoip.Format("01/2006")+")"),
			run(9*24*time.Hour+50*time.Minute, actionCheck, triggerManual, "Komponenten geprüft"),
		},
	}
	// Den Stand der Ländersperre (demo_security.go) übernehmen statt ihn zu überschreiben.
	path := filepath.Join(s.app.cfg.AgentDir, "status.json")
	var current AgentStatus
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &current)
	}
	status.Firewall = current.Firewall
	if err := writeSecurityDemoJSON(path, status); err != nil {
		return err
	}
	// Direkt in die Datei: Unter PK95 Core lehnt die API das Ändern ab.
	policy, err := json.Marshal(AutoPolicy{OS: "off"})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.app.policyPath(), policy, 0o600); err != nil {
		return err
	}
	report, err := json.Marshal(VulnReport{CheckedAt: s.ms(5*time.Hour + 21*time.Minute), CaddyChecked: true, Vulns: []Vuln{}})
	if err != nil {
		return err
	}
	return setSetting(s.app.db.sql, "vuln_report", string(report))
}
