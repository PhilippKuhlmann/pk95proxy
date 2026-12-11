package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

func init() {
	demoSeeders = append(demoSeeders, seedDemoWaf)
}

// demoWafRule: eine CRS-Regel, wie sie im Protokoll erscheint, mit Pfad und Methode des Angriffs.
type demoWafRule struct {
	rule   WafRule
	method string
	paths  []string
}

// demoWafAttacks: typische Treffer aus dem Internet, Regeln und Texte von OWASP CRS 4.
var demoWafAttacks = []demoWafRule{
	{WafRule{ID: 930130, Msg: "Restricted File Access Attempt", Severity: "CRITICAL", Target: "REQUEST_FILENAME", Paranoia: 1}, "GET",
		[]string{"/.env", "/.git/config", "/.env.backup", "/config/.env"}},
	{WafRule{ID: 930120, Msg: "OS File Access Attempt", Severity: "CRITICAL", Target: "ARGS:file", Paranoia: 1}, "GET",
		[]string{"/index.php?file=../../etc/passwd", "/download?file=/etc/shadow"}},
	{WafRule{ID: 913100, Msg: "Found User-Agent associated with security scanner", Severity: "CRITICAL", Target: "REQUEST_HEADERS:User-Agent", Paranoia: 1}, "GET",
		[]string{"/wp-login.php", "/xmlrpc.php", "/wp-admin/setup-config.php", "/phpmyadmin/index.php"}},
	{WafRule{ID: 942100, Msg: "SQL Injection Attack Detected via libinjection", Severity: "CRITICAL", Target: "ARGS:id", Paranoia: 1}, "GET",
		[]string{"/index.php?id=1' OR '1'='1", "/item?id=1 UNION SELECT username,password FROM users"}},
	{WafRule{ID: 941100, Msg: "XSS Attack Detected via libinjection", Severity: "CRITICAL", Target: "ARGS:q", Paranoia: 1}, "GET",
		[]string{"/search?q=<script>alert(1)</script>", "/search?q=<img src=x onerror=alert(1)>"}},
	{WafRule{ID: 932160, Msg: "Remote Command Execution: Unix Shell Code Found", Severity: "CRITICAL", Target: "ARGS:cmd", Paranoia: 1}, "POST",
		[]string{"/cgi-bin/luci", "/admin/exec.php"}},
	{WafRule{ID: 920440, Msg: "URL file extension is restricted by policy", Severity: "CRITICAL", Target: "REQUEST_BASENAME", Paranoia: 1}, "GET",
		[]string{"/backup.sql.bak", "/wp-config.php.bak", "/db.old"}},
	{WafRule{ID: 920350, Msg: "Host header is a numeric IP address", Severity: "WARNING", Target: "REQUEST_HEADERS:Host", Paranoia: 1}, "GET",
		[]string{"/", "/robots.txt"}},
	{WafRule{ID: 942430, Msg: "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)", Severity: "WARNING", Target: "ARGS:filter", Paranoia: 2}, "GET",
		[]string{"/api/search?filter=a;b;c;d", "/files?filter=(x|y)"}},
}

// demoWafData: der gefundene Wert, nur wo das Panel ihn speichert (wafDataAllowed).
func demoWafData(r WafRule, path string) string {
	switch r.Target {
	case "REQUEST_FILENAME":
		return path
	case "REQUEST_BASENAME":
		return filepath.Base(path)
	case "REQUEST_HEADERS:User-Agent":
		return "sqlmap/1.8.11#stable (https://sqlmap.org)"
	}
	return ""
}

var demoWafScore = map[string]int{"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}

// seedDemoWaf: Regelwerk im Demo-Verzeichnis, WAF-Modus für einige Hosts, eine Ausnahme pro Host und
// eine zentrale, eigene Netze und Treffer der letzten 14 Tage aus 203.0.113.0/24.
func seedDemoWaf(s *demoSeed) error {
	// Ohne die Dateien der Profile meldet der Status „Im Regelwerk fehlt“.
	for _, p := range wafProfiles {
		file := wafPluginFile(s.app.wafDir(), p.ID, "config")
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte("# Demo\n"), 0o640); err != nil {
			return err
		}
	}

	modes := []struct {
		domain, mode string
		profiles     []string
	}{
		{"cloud.example.com", wafModeBlock, []string{"nextcloud"}},
		{"vault.example.com", wafModeBlock, nil},
		{"wiki.example.com", wafModeDetect, []string{"dokuwiki"}},
		{"status.example.com", wafModeOff, nil},
		{"home.example.com", wafModeOff, nil},
		{"media.example.com", wafModeOff, nil},
	}
	mode := map[int64]string{}
	for _, h := range demoHosts {
		mode[s.hostIDs[h.domain]] = wafModeDetect // neue Hosts starten mit „Nur erkennen“
	}
	for _, m := range modes {
		id := s.hostIDs[m.domain]
		body := map[string]any{"mode": m.mode}
		if m.profiles != nil {
			body["profiles"] = m.profiles
		}
		if _, err := s.call("PUT", "/api/hosts/"+strconv.FormatInt(id, 10)+"/waf", body); err != nil {
			return err
		}
		mode[id] = m.mode
	}

	cloud := strconv.FormatInt(s.hostIDs["cloud.example.com"], 10)
	if _, err := s.post("/api/hosts/"+cloud+"/waf/exceptions", map[string]any{
		"rule_id": 941100, "path_prefix": "/apps/text", "target": "ARGS:content", "note": "Editor sendet HTML"}); err != nil {
		return err
	}
	if _, err := s.post("/api/waf/settings/exceptions", map[string]any{
		"rule_id": 920350, "path_prefix": "/healthz", "note": "Überwachung ruft per IP-Adresse auf"}); err != nil {
		return err
	}
	if _, err := s.call("PUT", "/api/waf/settings", map[string]any{"bypass_cidrs": []string{"192.0.2.0/24"}}); err != nil {
		return err
	}

	// Treffer: einige laute Angreifer und viele einzelne, nur auf Hosts mit WAF.
	var targets []struct {
		id     int64
		domain string
		weight int
	}
	for _, h := range demoHosts {
		if id := s.hostIDs[h.domain]; mode[id] != wafModeOff {
			targets = append(targets, struct {
				id     int64
				domain string
				weight int
			}{id, h.domain, h.weight})
		}
	}
	total := 0
	for _, t := range targets {
		total += t.weight
	}
	countries := []string{"CN", "RU", "US", "NL", "BR", "VN", "IN", "DE", "SG", "KR"}
	type attacker struct{ ip, country string }
	loud := []attacker{{"203.0.113.66", "CN"}, {"203.0.113.17", "RU"}, {"203.0.113.201", "NL"}}

	var events []WafEvent
	r := s.rnd
	start := s.now.Add(-14 * 24 * time.Hour)
	for t := start; t.Before(s.now); t = t.Add(time.Hour) {
		n := r.Intn(4)
		if r.Intn(30) == 0 {
			n += 10 + r.Intn(15) // ein Scanner auf einen Schlag
		}
		for i := 0; i < n; i++ {
			ts := t.Add(time.Duration(r.Int63n(int64(time.Hour))))
			if ts.After(s.now) {
				continue
			}
			pick := r.Intn(total)
			host := targets[0]
			for _, h := range targets {
				if pick < h.weight {
					host = h
					break
				}
				pick -= h.weight
			}
			a := attacker{fmt.Sprintf("203.0.113.%d", 1+r.Intn(254)), countries[r.Intn(len(countries))]}
			if r.Intn(3) == 0 {
				a = loud[r.Intn(len(loud))]
			}
			attack := demoWafAttacks[r.Intn(len(demoWafAttacks))]
			path := attack.paths[r.Intn(len(attack.paths))]
			rules := []WafRule{attack.rule}
			// Scanner treffen oft zwei Regeln auf einmal.
			if attack.rule.ID != 913100 && r.Intn(4) == 0 {
				rules = append(rules, demoWafAttacks[2].rule)
			}
			score, minLevel := 0, 4
			for k := range rules {
				rules[k].Data = demoWafData(rules[k], path)
				score += demoWafScore[rules[k].Severity]
				minLevel = min(minLevel, rules[k].Paranoia)
			}
			blocking := 0
			for _, rule := range rules {
				if rule.Paranoia <= 1 {
					blocking += demoWafScore[rule.Severity]
				}
			}
			action := wafActionDetected
			if mode[host.id] == wafModeBlock && blocking >= 5 {
				action = wafActionBlocked
			}
			events = append(events, WafEvent{TS: ts.UnixMilli(), HostID: host.id, Host: host.domain, Method: attack.method, Path: path,
				IP: a.ip, Country: a.country, Score: blocking, Action: action, Rules: rules, DetectionScore: score, MinParanoia: minLevel, BlockParanoia: 1})
		}
	}
	// Das Protokoll sortiert nach id: in zeitlicher Reihenfolge einfügen wie beim Einlesen des Logs.
	sort.Slice(events, func(i, j int) bool { return events[i].TS < events[j].TS })
	tx, err := s.app.db.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO waf_events(ts,host_id,host,method,path,ip,country,score,action,rules,rule_ids,detection_score,min_paranoia,block_paranoia)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, ev := range events {
		raw, _ := json.Marshal(ev.Rules)
		ids := ","
		for _, rule := range ev.Rules {
			ids += strconv.Itoa(rule.ID) + ","
		}
		if _, err := stmt.Exec(ev.TS, ev.HostID, ev.Host, ev.Method, ev.Path, ev.IP, ev.Country, ev.Score, ev.Action,
			string(raw), ids, ev.DetectionScore, ev.MinParanoia, ev.BlockParanoia); err != nil {
			return err
		}
	}
	return tx.Commit()
}
