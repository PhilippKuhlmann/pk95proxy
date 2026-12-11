package main

import (
	"fmt"
	"time"
)

func init() { demoLateSeeders = append(demoLateSeeders, seedDemoOverview) }

// seedDemoOverview füllt, was auf der Übersicht sonst leer bliebe: die Web-Firewall von heute
// (WAF auf zwei Hosts, Treffer der letzten Tage) und die Kachel "Gesperrte Adressen" (IP-Sperren,
// einige von heute). Hat ein anderer Seeder davon schon etwas angelegt, bleibt es dabei.
func seedDemoOverview(s *demoSeed) error {
	var n int
	if err := s.app.db.sql.QueryRow(`SELECT COUNT(*) FROM waf_hosts WHERE mode<>'off'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		for domain, mode := range map[string]string{"cloud.example.com": wafModeBlock, "wiki.example.com": wafModeDetect} {
			if _, err := s.call("PUT", fmt.Sprintf("/api/hosts/%d/waf", s.hostIDs[domain]), map[string]any{"mode": mode}); err != nil {
				return err
			}
		}
	}
	if err := s.app.db.sql.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if err := seedDemoWafEvents(s); err != nil {
			return err
		}
	}
	if err := s.app.db.sql.QueryRow(`SELECT COUNT(*) FROM ip_bans`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return seedDemoBans(s)
	}
	return nil
}

var demoWafRules = []struct {
	id       int
	msg, sev string
	path     string
}{
	{930120, "OS File Access Attempt", "CRITICAL", "/.env"},
	{942100, "SQL Injection Attack Detected via libinjection", "CRITICAL", "/search"},
	{941100, "XSS Attack Detected via libinjection", "CRITICAL", "/search"},
	{913100, "Found User-Agent associated with security scanner", "CRITICAL", "/wp-login.php"},
	{920350, "Host header is a numeric IP address", "WARNING", "/"},
}

// seedDemoWafEvents: Treffer der letzten drei Tage auf den beiden Hosts; cloud blockt, wiki erkennt nur.
func seedDemoWafEvents(s *demoSeed) error {
	hosts := []struct {
		domain, action string
	}{{"cloud.example.com", "block"}, {"wiki.example.com", "detect"}}
	r := s.rnd
	for i := 0; i < 60; i++ {
		h := hosts[r.Intn(len(hosts))]
		rule := demoWafRules[r.Intn(len(demoWafRules))]
		// die Hälfte heute, der Rest verteilt über die zwei Tage davor
		age := time.Duration(r.Int63n(int64(3 * 24 * time.Hour)))
		if i%2 == 0 {
			age = time.Duration(r.Int63n(int64(s.now.Sub(midnightOf(s.now)) + time.Minute)))
		}
		action := h.action
		if action == "block" && rule.sev != "CRITICAL" {
			action = "detect"
		}
		rules := fmt.Sprintf(`[{"id":%d,"msg":%q,"severity":%q,"target":"REQUEST_FILENAME","paranoia":1}]`, rule.id, rule.msg, rule.sev)
		if err := s.exec(`INSERT INTO waf_events(ts,host_id,host,method,path,ip,country,score,action,rules,rule_ids,detection_score,min_paranoia,block_paranoia)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			s.now.Add(-age).UnixMilli(), s.hostIDs[h.domain], h.domain, "GET", rule.path, fmt.Sprintf("203.0.113.%d", 200+r.Intn(40)),
			[]string{"US", "NL", "CN", "RU", "DE"}[r.Intn(5)], 5, action, rules, fmt.Sprintf(",%d,", rule.id), 5, 1, 1); err != nil {
			return err
		}
	}
	return nil
}

func midnightOf(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

// seedDemoBans: fünf Sperren der Automatik und eine von Hand, drei davon von heute.
func seedDemoBans(s *demoSeed) error {
	today := s.now.Sub(midnightOf(s.now))
	bans := []struct {
		ip, reason, detail, host, country, source string
		age, ttl                                  time.Duration
	}{
		{"198.51.100.201", banReasonScan, "6 Scan-Pfade, zuletzt /wp-login.php", "cloud.example.com", "US", banSourceAuto, today / 3, 24 * time.Hour},
		{"198.51.100.202", banReasonNotFound, "40 nicht gefundene Seiten bei 44 Anfragen", "wiki.example.com", "NL", banSourceAuto, today / 2, 24 * time.Hour},
		{"2001:db8:95::7", banReasonWaf, "5 WAF-Blocks in 2 Min.", "cloud.example.com", "CN", banSourceAuto, today / 4, 24 * time.Hour},
		{"198.51.100.203", banReasonAuth, "12 Anmeldefehler bei 15 Anfragen", "vault.example.com", "RU", banSourceAuto, today + 5*time.Hour, 7 * 24 * time.Hour},
		{"203.0.113.250", banReasonUnknown, "9 unbekannte Hostnamen, zuletzt 192.0.2.1", "", "BR", banSourceAuto, today + 30*time.Hour, 7 * 24 * time.Hour},
		{"2001:db8:bad::/48", banReasonManual, "Von Hand gesperrt", "", "", banSourceManual, 6 * 24 * time.Hour, 0},
	}
	for _, b := range bans {
		created := s.now.Add(-b.age)
		expires := int64(0)
		if b.ttl > 0 {
			expires = created.Add(b.ttl).UnixMilli()
		}
		if err := s.exec(`INSERT OR IGNORE INTO ip_bans(ip,reason,detail,host,country,source,strikes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			b.ip, b.reason, b.detail, b.host, b.country, b.source, 1, created.UnixMilli(), expires); err != nil {
			return err
		}
	}
	return nil
}
