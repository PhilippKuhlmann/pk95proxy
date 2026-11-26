package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Logzeilen, wie Caddy sie mit coraza-caddy schreibt (Format aus einem echten Lauf).
func wafLine(ts float64, msg string, extra ...string) string {
	m := map[string]any{"level": "error", "ts": ts, "logger": "http.handlers.waf", "msg": msg}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func wafRuleLine(ts float64, tx, ip, uri, id, msg, data, severity string, denied bool) string {
	prefix := "Coraza: Warning. "
	if denied {
		prefix = "Coraza: Access denied (phase 2). "
	}
	return wafLine(ts, fmt.Sprintf(`[client %q] %s%s [file "@owasp_crs/X.conf"] [line "1"] [id %q] [rev ""] [msg %q] [data %q] [severity %q] [ver "OWASP_CRS/4.25.0"] [maturity "0"] [accuracy "0"] [tag "OWASP_CRS"] [hostname "10.0.0.1"] [uri %q] [unique_id %q]`,
		ip, prefix, msg, id, msg, data, severity, uri, tx))
}

func wafSummaryLine(ts float64, tx, ip, uri, summary string) string {
	return wafRuleLine(ts, tx, ip, uri, "98999", "PK95 summary", summary, "notice", false)
}

// Ein geblockter SQLi-Versuch: Regel, Anomalie-Auswertung, Blockmeldung von coraza-caddy, Zusammenfassung.
func blockedTx(ts float64, tx, ip, host string) []string {
	uri := "/login?user=admin%27%20or%201=1--&token=geheim"
	return []string{
		wafRuleLine(ts, tx, ip, uri, "942100", "SQL Injection Attack Detected via libinjection", "Matched Data: s&1c found within ARGS:user: admin' or 1=1--", "critical", false),
		wafRuleLine(ts, tx, ip, uri, "942100", "SQL Injection Attack Detected via libinjection", "Matched Data: s&1c found within ARGS:user: admin' or 1=1--", "critical", false),
		wafRuleLine(ts, tx, ip, uri, "949110", "Inbound Anomaly Score Exceeded (Total Score: 5)", "", "unknown", true),
		wafLine(ts, "WAF rule violation detected", "hostname", host, "uri", uri, "client_ip", ip, "unique_id", tx),
		wafSummaryLine(ts, tx, ip, uri, "pk95|5|5|"+host+":443|POST"),
	}
}

func detectedTx(ts float64, tx, ip, host string) []string {
	uri := "/search?q=%3Cscript%3E"
	return []string{
		wafRuleLine(ts, tx, ip, uri, "941100", "XSS Attack Detected via libinjection", "Matched Data: XSS data found within ARGS:q: <script>", "critical", false),
		wafRuleLine(ts, tx, ip, uri, "920350", "Host header is a numeric IP address", "Matched Data: 10.0.0.1 found within REQUEST_HEADERS:Host: 10.0.0.1", "warning", false),
		wafSummaryLine(ts, tx, ip, uri, "pk95|8|5|"+host+"|GET"),
	}
}

func TestWafParser(t *testing.T) {
	p := newWafParser(func(name string) (int64, string) {
		if name == "app.example.de" {
			return 7, name
		}
		return 0, name
	}, nil)
	now := time.Now()
	var evs []WafEvent
	feed := func(lines []string) {
		for _, l := range lines {
			if ev := p.line([]byte(l), now); ev != nil {
				evs = append(evs, *ev)
			}
		}
	}
	feed(blockedTx(1764150000.5, "tx1", "203.0.113.9", "app.example.de"))
	feed(detectedTx(1764150001, "tx2", "198.51.100.4", "unbekannt.example.de"))
	// Fremde Logger und kaputte Zeilen stören nicht.
	feed([]string{`{"logger":"http.log.access","msg":"x"}`, `kein json`, wafLine(1, "reusing existing WAF instance from pool")})
	if len(evs) != 2 {
		t.Fatalf("%d Einträge: %+v", len(evs), evs)
	}
	b := evs[0]
	if b.Action != wafActionBlocked || b.Score != 5 || b.Method != "POST" || b.Host != "app.example.de" || b.HostID != 7 ||
		b.IP != "203.0.113.9" || b.Path != "/login" || b.TS != 1764150000500 {
		t.Errorf("geblockt: %+v", b)
	}
	// Eine Regel je ID, ohne Auswertungs- und Zusammenfassungsregeln, Stelle ohne Wert.
	if len(b.Rules) != 1 || b.Rules[0].ID != 942100 || b.Rules[0].Target != "ARGS:user" || b.Rules[0].Severity != "CRITICAL" {
		t.Errorf("Regeln: %+v", b.Rules)
	}
	raw, _ := json.Marshal(b)
	for _, secret := range []string{"admin'", "1=1", "geheim", "token"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%q gespeichert: %s", secret, raw)
		}
	}
	d := evs[1]
	if d.Action != wafActionDetected || d.Score != 8 || d.HostID != 0 || d.Host != "unbekannt.example.de" || len(d.Rules) != 2 ||
		d.Rules[1].Target != "REQUEST_HEADERS:Host" {
		t.Errorf("erkannt: %+v", d)
	}
	// Ohne Zusammenfassung (Verbindung abgebrochen): nach einer Weile trotzdem ein Eintrag.
	feed([]string{wafRuleLine(1764150002, "tx3", "203.0.113.10", "/x", "930100", "Path Traversal Attack", "Matched Data: /../ found within REQUEST_URI_RAW: /../", "critical", false)})
	if got := p.expire(now); len(got) != 0 {
		t.Errorf("zu früh: %+v", got)
	}
	got := p.expire(now.Add(wafPendingAge))
	if len(got) != 1 || got[0].Rules[0].ID != 930100 || got[0].Action != wafActionDetected || len(p.pending) != 0 {
		t.Errorf("abgelaufen: %+v", got)
	}
}

func insertWafTestEvents(t *testing.T, a *App, evs []WafEvent) {
	t.Helper()
	if err := a.db.insertWafEvents(context.Background(), evs, 1, 1); err != nil {
		t.Fatal(err)
	}
}

func TestWafEventsAndSummaryAPI(t *testing.T) {
	a, _, _ := wafApp(t)
	now := time.Now()
	ev := func(ago time.Duration, host string, hostID int64, ip, action string, rules ...int) WafEvent {
		e := WafEvent{TS: now.Add(-ago).UnixMilli(), Host: host, HostID: hostID, Method: "GET", Path: "/p/" + host, IP: ip, Country: "NL", Score: 5, Action: action}
		for _, r := range rules {
			e.Rules = append(e.Rules, WafRule{ID: r, Msg: fmt.Sprintf("Regel %d", r), Severity: "CRITICAL", Target: "ARGS:x"})
		}
		return e
	}
	insertWafTestEvents(t, a, []WafEvent{
		ev(50*time.Hour, "b.example.de", 2, "203.0.113.3", wafActionDetected, 920350),
		ev(3*time.Minute, "a.example.de", 1, "203.0.113.1", wafActionBlocked, 942100, 941100),
		ev(2*time.Minute, "a.example.de", 1, "203.0.113.1", wafActionBlocked, 942100),
		ev(time.Minute, "b.example.de", 2, "203.0.113.2", wafActionDetected, 930100),
	})
	events := func(query string) (int, []WafEvent) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleWafEvents(rec, httptest.NewRequest("GET", "/api/waf/events?"+query, nil), "admin")
		var out []WafEvent
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, all := events(""); code != 200 || len(all) != 4 || all[0].Host != "b.example.de" || all[0].Rules[0].ID != 930100 {
		t.Fatalf("alle: %d %+v", code, all)
	}
	for q, want := range map[string]int{
		"host=a.example.de": 2, "host_id=2": 2, "action=blocked": 2, "action=detected": 2, "rule=942100": 2, "rule=941100": 1,
		"ip=203.0.113.2": 1, "country=nl": 4, "q=Regel%20930100": 1, "q=/p/b": 2, "limit=1": 1,
		fmt.Sprintf("from=%d", now.Add(-24*time.Hour).UnixMilli()): 3,
	} {
		if code, got := events(q); code != 200 || len(got) != want {
			t.Errorf("%s: %d, %d Einträge statt %d", q, code, len(got), want)
		}
	}
	_, all := events("")
	if _, older := events(fmt.Sprintf("before=%d", all[1].ID)); len(older) != 2 {
		t.Errorf("before: %d", len(older))
	}
	for _, q := range []string{"action=detect", "rule=abc", "from=-1"} {
		rec := httptest.NewRecorder()
		a.handleWafEvents(rec, httptest.NewRequest("GET", "/api/waf/events?"+q, nil), "admin")
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), `"fields"`) {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Body)
		}
	}

	summary := func(query string) (int, WafSummary) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleWafSummary(rec, httptest.NewRequest("GET", "/api/waf/summary?"+query, nil), "admin")
		var s WafSummary
		_ = json.Unmarshal(rec.Body.Bytes(), &s)
		return rec.Code, s
	}
	code, s := summary("days=1")
	if code != 200 || s.Total != (wafCounts{Detected: 1, Blocked: 2}) || len(s.Series) != 1 || len(s.Days) != 1 {
		t.Fatalf("heute: %d %+v", code, s)
	}
	if s.Hosts[0].Host != "a.example.de" || s.Hosts[0].Blocked != 2 || s.Rules[0].ID != 942100 || s.Rules[0].Blocked != 2 || s.IPs[0].IP != "203.0.113.1" {
		t.Errorf("Ranglisten: %+v", s)
	}
	// from/to wie Core es schickt: innerhalb eines Tages ohne Reihe, über Tage mit.
	_, s = summary(fmt.Sprintf("from=%d&to=%d", now.Add(-time.Hour).UnixMilli(), now.UnixMilli()+1))
	if s.Total.Blocked != 2 || s.Series != nil {
		t.Errorf("Stunde: %+v", s)
	}
	_, s = summary(fmt.Sprintf("from=%d&to=%d", now.Add(-72*time.Hour).UnixMilli(), now.UnixMilli()+1))
	if s.Total.Detected != 2 || len(s.Series) < 3 {
		t.Errorf("drei Tage: %+v", s)
	}
	_, s = summary("days=7&host_id=2")
	if s.Total.Detected != 2 || len(s.Series) != 7 || len(s.Hosts) != 1 {
		t.Errorf("Host: %+v", s)
	}
	for _, q := range []string{"days=2", fmt.Sprintf("from=%d", now.UnixMilli()), "days=1&from=1&to=2"} {
		if code, _ := summary(q); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
}

func TestWafNoisyOncePerDay(t *testing.T) {
	a, _, events := wafApp(t)
	h, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	batch := func(n int) []WafEvent {
		var out []WafEvent
		for i := 0; i < n; i++ {
			out = append(out, WafEvent{TS: now.UnixMilli(), Host: "app.example.de", HostID: h.ID, IP: "203.0.113.5", Action: wafActionDetected,
				Rules: []WafRule{{ID: 942100, Msg: "SQLi"}}})
		}
		insertWafTestEvents(t, a, out)
		return out
	}
	count := func() (n int, last notifyMessage) {
		for _, e := range *events {
			if e.Type == "waf.noisy" {
				n, last = n+1, e
			}
		}
		return n, last
	}
	a.wafNoisy(batch(150), now)
	a.wafNoisy(batch(49), now)
	if n, _ := count(); n != 0 {
		t.Fatal("zu früh gemeldet")
	}
	a.wafNoisy(batch(1), now)
	a.wafNoisy(batch(10), now)
	n, noisy := count()
	if n != 1 || noisy.Severity != "warning" || noisy.Data["detected"] != 200 || noisy.Data["host_id"] != h.ID {
		t.Fatalf("%d Meldungen: %+v", n, noisy)
	}
	// Nach einem Neustart am selben Tag nicht noch einmal.
	a.wafStats = wafStatsState{}
	a.wafNoisy(batch(1), now)
	if n, _ := count(); n != 1 {
		t.Error("nach Neustart erneut gemeldet")
	}
}

func TestGuardWafBlocks(t *testing.T) {
	d := testDetector()
	ev := func(ip, action string, ts int64) WafEvent {
		return WafEvent{TS: ts, IP: ip, Host: "app.example.de", Path: "/login", Action: action, Rules: []WafRule{{ID: 942100}}}
	}
	var got []banDecision
	for i := 0; i < 50; i++ {
		if dec := d.feedWaf(ev("203.0.113.50", wafActionDetected, int64(1000+i))); dec != nil {
			got = append(got, *dec)
		}
	}
	if len(got) != 0 {
		t.Fatalf("detect gesperrt: %+v", got)
	}
	for i := 0; i < 20 && len(got) == 0; i++ {
		if dec := d.feedWaf(ev("203.0.113.51", wafActionBlocked, int64(1000+i))); dec != nil {
			got = append(got, *dec)
		}
	}
	if len(got) != 1 || got[0].Reason != banReasonWaf || got[0].Detail != "10 WAF-Blocks, zuletzt 942100 /login" {
		t.Errorf("%+v", got)
	}
	// Intern nie, abgeschaltet nie.
	for i := 0; i < 20; i++ {
		if d.feedWaf(ev("198.51.100.7", wafActionBlocked, int64(1000+i))) != nil {
			t.Fatal("interne Adresse gesperrt")
		}
	}
	cfg := defaultGuardConfig()
	cfg.WafBlocks = 0
	off := newDetector(cfg, nil, nil, nil)
	for i := 0; i < 20; i++ {
		if off.feedWaf(ev("203.0.113.52", wafActionBlocked, int64(1000+i))) != nil {
			t.Fatal("waf_blocks 0")
		}
	}
	if defaultGuardConfig().WafBlocks != 10 {
		t.Error("Vorgabe")
	}
}

// Einlesen aus der Datei bis in die Datenbank und in die IP-Sperre.
func TestWafIngestFile(t *testing.T) {
	a, _, _ := wafApp(t)
	if _, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.cfg.WafLog = filepath.Join(t.TempDir(), "waf.log")
	var lines []string
	now := float64(time.Now().UnixMilli()) / 1000
	for i := 0; i < 12; i++ {
		lines = append(lines, blockedTx(now, fmt.Sprintf("b%d", i), "203.0.113.60", "app.example.de")...)
	}
	lines = append(lines, detectedTx(now, "d1", "203.0.113.61", "app.example.de")...)
	if err := os.WriteFile(a.cfg.WafLog, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_ = a.tailWafOnce(ctx)
	var n, blocked int
	_ = a.db.sql.QueryRow(`SELECT COUNT(*), SUM(action='blocked') FROM waf_events WHERE host_id=1`).Scan(&n, &blocked)
	if n != 13 || blocked != 12 {
		t.Errorf("%d Einträge, %d geblockt", n, blocked)
	}
	bans, err := a.db.activeBans(time.Now(), 0)
	if err != nil || len(bans) != 1 || bans[0].IP != "203.0.113.60" || bans[0].Reason != banReasonWaf {
		t.Errorf("Sperren: %+v %v", bans, err)
	}
	// Der Lesezeiger steht am Ende: Ein zweiter Lauf liest nichts doppelt.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel2()
	_ = a.tailWafOnce(ctx2)
	_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&n)
	if n != 13 {
		t.Errorf("doppelt gelesen: %d", n)
	}
}
