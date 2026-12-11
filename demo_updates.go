package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Demo der Wartung: ein Prüfergebnis des Update-Dienstes mit ausstehenden Paketen und ein paar
// Läufen im Verlauf. Ohne Datei zeigte die Seite nur „Noch kein Stand vorhanden“. Einen Dienst,
// der Aufträge abarbeitet, gibt es im Demo nicht: Angestoßene Aufträge bleiben in der Warteschlange.
func init() { demoSeeders = append(demoSeeders, seedDemoUpdates) }

func seedDemoUpdates(s *demoSeed) error {
	at := func(d time.Duration) int64 { return s.ms(d) }
	status := AgentStatus{
		CheckedAt: at(2 * time.Hour), Debian: "13.1", Kernel: "6.8.12-15-pve",
		Components: []Component{
			{Name: "Caddy", Package: "caddy", Installed: "2.10.0", Available: "2.10.2", Action: actionCaddy},
			{Name: "OpenSSL", Package: "libssl3t64", Installed: "3.5.1-1", Available: "3.5.4-1~deb13u1", Security: true},
			{Name: "OpenSSH-Server", Package: "openssh-server", Installed: "1:10.0p1-7"},
			{Name: "systemd", Package: "systemd", Installed: "257.8-1~deb13u2"},
			{Name: "glibc", Package: "libc6", Installed: "2.41-12"},
			{Name: "curl", Package: "curl", Installed: "8.14.1-2", Available: "8.14.1-2+deb13u1"},
			{Name: "Go (PK95 Proxy)", Package: "proxypanel", Action: actionPanel},
		},
		Upgrades: []Upgrade{
			{Package: "libssl3t64", From: "3.5.1-1", To: "3.5.4-1~deb13u1", Security: true},
			{Package: "openssl", From: "3.5.1-1", To: "3.5.4-1~deb13u1", Security: true},
			{Package: "curl", From: "8.14.1-2", To: "8.14.1-2+deb13u1"},
			{Package: "libcurl4t64", From: "8.14.1-2", To: "8.14.1-2+deb13u1"},
			{Package: "tzdata", From: "2025b-4", To: "2025b-4+deb13u1"},
		},
		Runs: []AgentRun{
			{ID: 4, Started: at(26 * time.Hour), Finished: at(26*time.Hour - 40*time.Second), Action: actionSecurity, Trigger: triggerAuto, OK: true,
				Changes: []Upgrade{{Package: "libexpat1", From: "2.7.1-2", To: "2.7.1-2+deb13u1", Security: true}},
				Log:     "Paketlisten werden gelesen…\nlibexpat1 (2.7.1-2+deb13u1) wird eingerichtet …"},
			{ID: 3, Started: at(50 * time.Hour), Finished: at(50*time.Hour - 15*time.Second), Action: actionCheck, Trigger: triggerManual, OK: true, Changes: []Upgrade{}},
			{ID: 2, Started: at(74 * time.Hour), Finished: at(74*time.Hour - 90*time.Second), Action: actionCaddy, Trigger: triggerAuto, OK: false, RolledBack: true,
				Error: "Die neue Version startete nicht, die alte wurde wiederhergestellt", Changes: []Upgrade{},
				Log: "caddy 2.10.2 wird geladen …\nStart fehlgeschlagen, Rückfall auf 2.10.0"},
			{ID: 1, Started: at(98 * time.Hour), Finished: at(98*time.Hour - time.Minute), Action: actionGeoIP, Trigger: triggerAuto, OK: true, Changes: []Upgrade{}},
		},
	}
	// Felder anderer Seeder (etwa "firewall" aus demo_security.go) bleiben erhalten.
	path := filepath.Join(s.app.cfg.AgentDir, "status.json")
	merged := map[string]json.RawMessage{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &merged)
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	own := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &own); err != nil {
		return err
	}
	for k, v := range own {
		if _, set := merged[k]; !set || string(v) != "null" {
			merged[k] = v
		}
	}
	if raw, err = json.Marshal(merged); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o640)
}
