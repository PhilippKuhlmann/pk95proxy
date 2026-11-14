package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIsPageView(t *testing.T) {
	for _, c := range []struct {
		method string
		status int
		ct     string
		path   string
		want   bool
	}{
		{"GET", 200, "text/html; charset=utf-8", "/", true},
		{"GET", 200, "Text/HTML", "/doku/seite", true},
		{"GET", 201, "text/html", "/", true},
		{"GET", 200, "application/json", "/livewire/update", false},
		{"GET", 200, "application/json", "/", false},
		{"GET", 200, "text/javascript", "/build/app.js", false},
		{"GET", 200, "", "/", false},
		{"POST", 200, "text/html", "/login", false},
		{"HEAD", 200, "text/html", "/", false},
		{"GET", 404, "text/html", "/fehlt", false},
		{"GET", 302, "text/html", "/", false},
		{"GET", 304, "text/html", "/", true},
		// 304 ohne Content-Type: Der Pfad entscheidet.
		{"GET", 304, "", "/doku/seite", true},
		{"GET", 304, "", "/assets/logo.png", false},
		{"GET", 304, "", "/app.css", false},
	} {
		if got := isPageView(c.method, c.status, c.ct, c.path); got != c.want {
			t.Errorf("%s %d %q %s: %v", c.method, c.status, c.ct, c.path, got)
		}
	}
}

func TestParseLogLinePage(t *testing.T) {
	line := func(method, uri string, status int, ct string) RequestRow {
		t.Helper()
		resp := ""
		if ct != "" {
			resp = fmt.Sprintf(`,"resp_headers":{"Content-Type":[%q]}`, ct)
		}
		r, ok := parseLogLine([]byte(fmt.Sprintf(`{"ts":1700000000.5,"status":%d,"request":{"client_ip":"198.51.100.7","proto":"HTTP/2.0","method":%q,"host":"a.de","uri":%q,"headers":{}}%s}`, status, method, uri, resp)), nil)
		if !ok {
			t.Fatal("Zeile nicht gelesen")
		}
		return r
	}
	if !line("GET", "/start?x=1", 200, "text/html; charset=UTF-8").IsPage {
		t.Error("HTML-Seite nicht erkannt")
	}
	if line("GET", "/livewire/update", 200, "application/json").IsPage {
		t.Error("JSON zählt als Seite")
	}
	if line("GET", "/", 200, "").IsPage {
		t.Error("ohne Content-Type zählt als Seite")
	}
	if !line("GET", "/start", 304, "").IsPage {
		t.Error("304 auf eine Seite nicht erkannt")
	}
}

// Die Schätzung in SQL muss pageByPath entsprechen.
func TestPagePathSQLMatchesGo(t *testing.T) {
	a := testApp(t)
	paths := []string{"/", "/doku", "/doku/seite/", "/Doku/Seite", "/app.js", "/a/b.c/d", "/a/b.c/d.e", "/.env", "/robots.txt",
		"/api", "/API", "/api/", "/api/v1/x", "/apiary", "/livewire/update", "/livewire-xyz", "/build/app.js", "/build",
		"/builder", "/assets/x", "/static/y", "/_next/data", "/xnext/data", "/_nextjs", "/favicon.ico", "/favicon", "/favicons/x",
		"/p%2e", "/ä/ö"}
	var rows []RequestRow
	for i, p := range paths {
		rows = append(rows, RequestRow{TS: int64(i + 1), Host: "a.de", Method: "GET", Path: p, Status: 200, IP: "1.1.1.1"})
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	r, err := a.db.sql.Query(`SELECT path, ` + estimatedPageSQL + ` FROM requests ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	n := 0
	for r.Next() {
		var p string
		var got bool
		if err := r.Scan(&p, &got); err != nil {
			t.Fatal(err)
		}
		if want := pageByPath(p); got != want {
			t.Errorf("%s: SQL %v, Go %v", p, got, want)
		}
		n++
	}
	if n != len(paths) {
		t.Fatalf("%d Pfade geprüft", n)
	}
}

func TestDayBoundsDST(t *testing.T) {
	berlin := mustZone(t, "Europe/Berlin")
	hours := func(b []int64) []int {
		var h []int
		for i := 1; i < len(b); i++ {
			h = append(h, int(time.Duration(b[i]-b[i-1])*time.Millisecond/time.Hour))
		}
		return h
	}
	// Winterzeit: 25.10.2026 hat 25 Stunden.
	b := dayBounds(time.Date(2026, 10, 26, 12, 0, 0, 0, berlin), 3, berlin)
	if got := fmt.Sprint(hours(b)); got != "[24 25 24]" {
		t.Errorf("Winterzeit: %s", got)
	}
	// Sommerzeit: 28.03.2027 hat 23 Stunden.
	b = dayBounds(time.Date(2027, 3, 29, 0, 0, 0, 0, berlin), 3, berlin)
	if got := fmt.Sprint(hours(b)); got != "[24 23 24]" {
		t.Errorf("Sommerzeit: %s", got)
	}
	for _, ts := range b {
		if l := time.UnixMilli(ts).In(berlin); l.Hour() != 0 || l.Minute() != 0 {
			t.Errorf("Grenze nicht um Mitternacht: %s", l)
		}
	}
	if now := time.Date(2027, 3, 29, 0, 0, 0, 0, berlin); b[2] != now.UnixMilli() || b[3] <= now.UnixMilli() {
		t.Error("heute fehlt oder ist nicht der letzte Tag")
	}
}

func TestHostsDaily(t *testing.T) {
	a := testApp(t)
	berlin := mustZone(t, "Europe/Berlin")
	at := func(d, h, m int) int64 { return time.Date(2026, 10, d, h, m, 0, 0, berlin).UnixMilli() }
	// Erfassung seit 25.10. 12:00: Davor wird geschätzt.
	since := at(25, 12, 0)
	if err := setSetting(a.db.sql, "page_tracking_since", strconv.FormatInt(since, 10)); err != nil {
		t.Fatal(err)
	}
	row := func(ts int64, host, path, ip, client string, page, bot bool) RequestRow {
		return RequestRow{TS: ts, Host: host, Method: "GET", Path: path, Status: 200, IP: ip, Client: client, IsPage: page, IsBot: bot}
	}
	rows := []RequestRow{
		// 24.10., geschätzt: zwei Seiten, ein Asset, eine API; drei Adressen.
		row(at(24, 10, 0), "a.de", "/doku", "1.1.1.1", "Chrome", false, false),
		row(at(24, 11, 0), "a.de", "/doku/seite", "1.1.1.1", "Chrome", false, false),
		row(at(24, 11, 1), "a.de", "/build/app.js", "2.2.2.2", "Chrome", false, false),
		row(at(24, 11, 2), "a.de", "/api/x", "3.3.3.3", "Chrome", false, false),
		// 25.10. 00:30 Sommerzeit, in UTC noch der 24.: geschätzt, gehört zum 25.
		row(at(25, 0, 30), "a.de", "/", "1.1.1.1", "Chrome", false, false),
		// 25.10. nach Beginn der Erfassung: is_page zählt.
		row(at(25, 13, 0), "a.de", "/", "4.4.4.4", "Chrome", true, false),
		row(at(25, 13, 1), "a.de", "/livewire/update", "5.5.5.5", "Chrome", false, false),
		row(at(25, 14, 0), "a.de", "/", "6.6.6.6", "Uptime-Monitor", true, false),
		row(at(25, 15, 0), "a.de", "/", "7.7.7.7", "Googlebot", true, true),
		// 25.10. 23:30 Winterzeit: in UTC 22:30 am 25., aber nach 24 Stunden – gehört noch zum 25.
		row(at(25, 23, 30), "a.de", "/", "4.4.4.4", "Chrome", true, false),
		// 26.10.: erfasst.
		row(at(26, 0, 30), "a.de", "/", "4.4.4.4", "Chrome", true, false),
		row(at(26, 1, 0), "a.de", "/x.css", "8.8.8.8", "Chrome", false, false),
		row(at(26, 9, 0), "b.de", "/", "9.9.9.9", "Chrome", true, false),
		// Außerhalb des Zeitraums.
		row(at(23, 23, 59), "a.de", "/", "1.1.1.1", "Chrome", true, false),
	}
	rows[4].Status = 304
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, berlin)
	build := func(f StatsFilter, days int) *DailyReport {
		t.Helper()
		rep, err := a.buildHostsDaily(context.Background(), f, days, now, berlin)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	rep := build(StatsFilter{}, 3)
	if fmt.Sprint(rep.Days) != "[2026-10-24 2026-10-25 2026-10-26]" || rep.Since != "2026-10-25" {
		t.Fatalf("Tage %v, seit %q", rep.Days, rep.Since)
	}
	if rep.From != at(24, 0, 0) || rep.To != at(27, 0, 0) {
		t.Errorf("Zeitraum %d–%d", rep.From, rep.To)
	}
	if len(rep.Hosts) != 2 || rep.Hosts[0].Host != "a.de" || rep.Hosts[1].Host != "b.de" {
		t.Fatalf("Hosts: %+v", rep.Hosts)
	}
	ad := rep.Hosts[0]
	want := []DailyPoint{
		{"2026-10-24", DailyCounts{Pages: 2, Visitors: 3, Requests: 4}, true},
		// geschätzt: 00:30 zählt als Seite; Besucher über alle Zugriffe (1, 4, 5, 6, 7).
		{"2026-10-25", DailyCounts{Pages: 5, Visitors: 5, Requests: 6}, true},
		// erfasst: eine Seite, Besucher nur über Seiten.
		{"2026-10-26", DailyCounts{Pages: 1, Visitors: 1, Requests: 2}, false},
	}
	for i, w := range want {
		if ad.Series[i] != w {
			t.Errorf("a.de Tag %d: %+v, erwartet %+v", i, ad.Series[i], w)
		}
	}
	// Besucher gesamt: 1, 2, 3 (geschätzt), 4, 5, 6, 7 (25.: geschätzt, alle) → 7.
	if ad.Total != (DailyCounts{Pages: 8, Visitors: 7, Requests: 12}) {
		t.Errorf("a.de gesamt: %+v", ad.Total)
	}
	bd := rep.Hosts[1]
	if bd.Total != (DailyCounts{Pages: 1, Visitors: 1, Requests: 1}) || bd.Series[0] != (DailyPoint{Date: "2026-10-24", Estimated: true}) {
		t.Errorf("b.de: %+v", bd)
	}

	// Bots und Uptime-Monitor ausblenden, nur a.de.
	rep = build(StatsFilter{Host: "a.de", HideBots: true, ExcludeClients: joinClients([]string{"Uptime-Monitor"})}, 3)
	if len(rep.Hosts) != 1 || rep.Hosts[0].Series[1].Pages != 3 || rep.Hosts[0].Series[1].Requests != 4 {
		t.Errorf("gefiltert: %+v", rep.Hosts)
	}

	// Ohne Zugriffe: alle Tage vorhanden, keine Hosts.
	empty := build(StatsFilter{Host: "leer.de"}, 30)
	if len(empty.Days) != 30 || empty.Hosts == nil || len(empty.Hosts) != 0 {
		t.Errorf("leer: %d Tage, %+v", len(empty.Days), empty.Hosts)
	}
}

func TestHostsDailyAPI(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	if err := a.db.insertRequests(context.Background(), []RequestRow{
		{TS: now.UnixMilli() - 1000, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "1.1.1.1", Client: "Chrome", IsPage: true},
		{TS: now.UnixMilli() - 900, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "2.2.2.2", Client: "Uptime-Monitor", IsPage: true},
	}, 1, 1); err != nil {
		t.Fatal(err)
	}
	get := func(query string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleHostsDaily(rec, httptest.NewRequest("GET", "/api/hosts/daily?"+query, nil), "admin")
		var m map[string]any
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, m
	}
	code, m := get("")
	if code != 200 || len(m["days"].([]any)) != 7 {
		t.Fatalf("%d %v", code, m)
	}
	for _, k := range []string{"from", "to", "since_page_tracking", "computed_at", "hosts"} {
		if _, ok := m[k]; !ok {
			t.Errorf("Feld %s fehlt", k)
		}
	}
	h := m["hosts"].([]any)[0].(map[string]any)
	if h["host"] != "a.de" || h["total"].(map[string]any)["pages"].(float64) != 2 {
		t.Errorf("Host: %v", h)
	}
	last := h["series"].([]any)[6].(map[string]any)
	for _, k := range []string{"date", "pages", "visitors", "requests", "estimated"} {
		if _, ok := last[k]; !ok {
			t.Errorf("Tag: Feld %s fehlt", k)
		}
	}
	if last["date"] != now.Format(time.DateOnly) || last["estimated"] != false {
		t.Errorf("heute: %v", last)
	}
	_, m = get("days=30&exclude_client=Uptime-Monitor")
	h = m["hosts"].([]any)[0].(map[string]any)
	if len(m["days"].([]any)) != 30 || h["total"].(map[string]any)["pages"].(float64) != 1 {
		t.Errorf("30 Tage ohne Monitor: %v", h["total"])
	}
	if code, _ := get("days=14"); code != 400 {
		t.Errorf("days=14: %d", code)
	}
}

func TestMigrationAddsPageColumn(t *testing.T) {
	for _, withRows := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "old.db")
		raw, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		stmt := `CREATE TABLE requests(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, proto TEXT NOT NULL, status INTEGER NOT NULL, bytes INTEGER NOT NULL, bytes_in INTEGER NOT NULL DEFAULT 0, duration_ms REAL NOT NULL, ip TEXT NOT NULL, country TEXT NOT NULL, client TEXT NOT NULL, is_bot INTEGER NOT NULL, ua TEXT NOT NULL, referer TEXT NOT NULL);`
		if withRows {
			stmt += `INSERT INTO requests(ts,host,method,path,proto,status,bytes,duration_ms,ip,country,client,is_bot,ua,referer) VALUES(1000,'a.de','GET','/','h',200,5,1,'1.1.1.1','','',0,'',''),(5000,'a.de','GET','/','h',200,5,1,'1.1.1.1','','',0,'','');`
		}
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		db, err := OpenDB(path)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.sql.QueryRow(`SELECT COUNT(*) FROM requests WHERE is_page = 0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		since, err := getSetting(db.sql, "page_tracking_since")
		if withRows && (n != 2 || since != "5001") {
			t.Errorf("mit Zeilen: %d %q %v", n, since, err)
		}
		if !withRows && since != "" {
			t.Errorf("ohne Zeilen: %q", since)
		}
		db.Close()
	}
	// Eine neue Datenbank erfasst von Anfang an.
	a := testApp(t)
	if since, _ := getSetting(a.db.sql, "page_tracking_since"); since != "" {
		t.Errorf("neue Datenbank: %q", since)
	}
	if !strings.Contains(estimatedPageSQL, "method = 'GET'") {
		t.Error("Schätzung ohne Methode")
	}
}
