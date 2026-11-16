package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"
)

func TestHostType(t *testing.T) {
	domains := []string{"a.de", "*.w.de"}
	for host, want := range map[string]string{
		"a.de": hostTypeConfigured, "x.w.de": hostTypeConfigured, "w.de": hostTypeUnknown, "x.y.w.de": hostTypeUnknown,
		"b.de": hostTypeUnknown, "203.0.113.147": hostTypeIP, "2001:db8::1": hostTypeIP, "": hostTypeNone,
	} {
		if got := hostType(host, domains); got != want {
			t.Errorf("%q: %s, erwartet %s", host, got, want)
		}
	}
}

func TestHostVisitors(t *testing.T) {
	a := testApp(t)
	berlin := mustZone(t, "Europe/Berlin")
	at := func(d, h, m int) int64 { return time.Date(2026, 10, d, h, m, 0, 0, berlin).UnixMilli() }
	if _, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"a.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Erfassung seit 25.10. 12:00: Davor wird geschätzt. Der 25.10. hat 25 Stunden (Winterzeit).
	if err := setSetting(a.db.sql, "page_tracking_since", strconv.FormatInt(at(25, 12, 0), 10)); err != nil {
		t.Fatal(err)
	}
	row := func(ts int64, host, path, ip, client string, page bool) RequestRow {
		return RequestRow{TS: ts, Host: host, Method: "GET", Path: path, Status: 200, IP: ip, Client: client, IsPage: page}
	}
	rows := []RequestRow{
		// Vortag, Folgetag und anderer Host zählen nicht.
		row(at(24, 23, 59), "a.de", "/", "1.1.1.1", "Chrome", true),
		row(at(26, 0, 0), "a.de", "/", "4.4.4.4", "Chrome", true),
		row(at(25, 13, 0), "b.de", "/", "4.4.4.4", "Chrome", true),
		// Genau Mitternacht, vor der Erfassung: geschätzt, "/" ist eine Seite, "/x.js" nicht.
		row(at(25, 0, 0), "a.de", "/", "1.1.1.1", "Chrome", false),
		row(at(25, 0, 31), "a.de", "/x.js", "1.1.1.1", "Chrome", false),
		// Erfasst.
		row(at(25, 13, 0), "a.de", "/", "4.4.4.4", "Chrome", true),
		row(at(25, 13, 1), "a.de", "/livewire/update", "4.4.4.4", "Chrome", false),
		row(at(25, 13, 2), "a.de", "/app.css", "4.4.4.4", "curl", false),
		row(at(25, 14, 0), "a.de", "/", "6.6.6.6", "Uptime-Monitor", true),
		row(at(25, 15, 0), "a.de", "/", "7.7.7.7", "Googlebot", true),
		row(at(25, 16, 0), "a.de", "/build/app.js", "5.5.5.5", "Chrome", false),
		// 23:30 liegt mehr als 24 Stunden nach Mitternacht und gehört noch zum 25.
		row(at(25, 23, 30), "a.de", "/doku", "4.4.4.4", "Chrome", true),
	}
	rows[9].IsBot = true
	rows[11].Referer = "https://suche.example/"
	for i := range rows {
		if rows[i].IP == "4.4.4.4" {
			rows[i].Country = "DE"
		}
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	build := func(vq visitorsQuery) *VisitorsReport {
		t.Helper()
		rep, err := a.buildHostVisitors(context.Background(), vq, time.Date(2026, 11, 1, 0, 0, 0, 0, berlin), berlin)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	ips := func(rep *VisitorsReport) string {
		var s []string
		for _, v := range rep.Visitors {
			s = append(s, fmt.Sprintf("%s:%d/%d", v.IP, v.Pages, v.Requests))
		}
		return fmt.Sprint(s)
	}

	rep := build(visitorsQuery{host: "a.de", date: "2026-10-25", pagesOnly: true})
	if rep.From != at(25, 0, 0) || rep.To != at(26, 0, 0) || rep.To-rep.From != 25*3600*1000 {
		t.Errorf("Zeitraum %d–%d", rep.From, rep.To)
	}
	if !rep.Estimated || rep.HostType != hostTypeConfigured || !rep.PagesOnly {
		t.Errorf("Kopf: %+v", rep)
	}
	if got := ips(rep); got != "[4.4.4.4:2/4 1.1.1.1:1/2 6.6.6.6:1/1 7.7.7.7:1/1]" {
		t.Errorf("Besucher: %s", got)
	}
	if rep.TotalVisitors != 4 || rep.VisitorsTruncated {
		t.Errorf("gesamt %d, gekürzt %v", rep.TotalVisitors, rep.VisitorsTruncated)
	}
	v := rep.Visitors[0]
	if v.Country != "DE" || fmt.Sprint(v.Clients) != "[Chrome curl]" || v.IsBot || v.PathsTruncated {
		t.Errorf("4.4.4.4: %+v", v)
	}
	// Nur Seitenaufrufe, chronologisch; first und last gehören zu ihnen.
	if len(v.Paths) != 2 || v.Paths[0].Path != "/" || v.Paths[1].Path != "/doku" || v.Paths[1].Referer != "https://suche.example/" ||
		v.First != at(25, 13, 0) || v.Last != at(25, 23, 30) {
		t.Errorf("4.4.4.4 Pfade: %+v", v)
	}
	if p := v.Paths[0]; p.Method != "GET" || p.Status != 200 || p.Client != "Chrome" || p.TS != at(25, 13, 0) {
		t.Errorf("Pfad: %+v", p)
	}
	// Geschätzt: nur "/" um Mitternacht, nicht das Skript.
	if v := rep.Visitors[1]; len(v.Paths) != 1 || v.Paths[0].Path != "/" || v.First != at(25, 0, 0) {
		t.Errorf("1.1.1.1: %+v", v)
	}
	if !rep.Visitors[3].IsBot {
		t.Error("Googlebot nicht als Bot")
	}

	// Filter: Bots und Uptime-Monitor ausblenden.
	rep = build(visitorsQuery{host: "a.de", date: "2026-10-25", pagesOnly: true,
		f: StatsFilter{HideBots: true, ExcludeClients: joinClients([]string{"Uptime-Monitor"})}})
	if got := ips(rep); got != "[4.4.4.4:2/4 1.1.1.1:1/2]" {
		t.Errorf("gefiltert: %s", got)
	}
	// Nur ein Client: Auch requests zählt nur dessen Zugriffe.
	rep = build(visitorsQuery{host: "a.de", date: "2026-10-25", pagesOnly: false, f: StatsFilter{Client: "curl"}})
	if got := ips(rep); got != "[4.4.4.4:0/1]" {
		t.Errorf("curl: %s", got)
	}

	// Alle Zugriffe: auch Adressen ohne Seite, Pfade samt Assets.
	rep = build(visitorsQuery{host: "a.de", date: "2026-10-25", pagesOnly: false})
	if got := ips(rep); got != "[4.4.4.4:2/4 1.1.1.1:1/2 6.6.6.6:1/1 7.7.7.7:1/1 5.5.5.5:0/1]" {
		t.Errorf("alle: %s", got)
	}
	if v := rep.Visitors[0]; len(v.Paths) != 4 || v.Paths[2].Path != "/app.css" || v.Last != at(25, 23, 30) {
		t.Errorf("alle, 4.4.4.4: %+v", v.Paths)
	}

	// Erfasster Tag: nicht geschätzt. Leerer Tag: leere Liste, nicht null.
	if rep := build(visitorsQuery{host: "a.de", date: "2026-10-26", pagesOnly: true}); rep.Estimated || ips(rep) != "[4.4.4.4:1/1]" {
		t.Errorf("26.10.: %v %s", rep.Estimated, ips(rep))
	}
	if rep := build(visitorsQuery{host: "a.de", date: "2026-10-20", pagesOnly: true}); rep.Visitors == nil || len(rep.Visitors) != 0 {
		t.Errorf("leer: %+v", rep.Visitors)
	}
}

func TestHostVisitorsTruncation(t *testing.T) {
	a := testApp(t)
	day := time.Date(2026, 11, 14, 0, 0, 0, 0, time.Local)
	var rows []RequestRow
	// Eine Adresse mit 105 Seiten, dazu 205 mit je einer.
	for i := 0; i < maxVisitorPaths+5; i++ {
		rows = append(rows, RequestRow{TS: day.Add(time.Duration(i) * time.Minute).UnixMilli(), Host: "a.de", Method: "GET",
			Path: "/s" + strconv.Itoa(i), Status: 200, IP: "9.9.9.9", IsPage: true})
	}
	for i := 0; i < maxVisitors+5; i++ {
		rows = append(rows, RequestRow{TS: day.Add(3 * time.Hour).UnixMilli(), Host: "a.de", Method: "GET", Path: "/",
			Status: 200, IP: fmt.Sprintf("10.0.%d.%d", i/250, i%250), IsPage: true})
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	rep, err := a.buildHostVisitors(context.Background(), visitorsQuery{host: "a.de", date: "2026-11-14", pagesOnly: true}, time.Now(), time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Visitors) != maxVisitors || rep.TotalVisitors != maxVisitors+6 || !rep.VisitorsTruncated {
		t.Fatalf("%d Besucher, gesamt %d, gekürzt %v", len(rep.Visitors), rep.TotalVisitors, rep.VisitorsTruncated)
	}
	v := rep.Visitors[0]
	if v.IP != "9.9.9.9" || v.Pages != maxVisitorPaths+5 || len(v.Paths) != maxVisitorPaths || !v.PathsTruncated {
		t.Fatalf("9.9.9.9: %s %d Seiten, %d Pfade, gekürzt %v", v.IP, v.Pages, len(v.Paths), v.PathsTruncated)
	}
	// Die ersten 100 chronologisch; last nennt trotzdem den letzten Aufruf.
	if v.Paths[0].Path != "/s0" || v.Paths[99].Path != "/s99" || v.Last != rows[maxVisitorPaths+4].TS {
		t.Errorf("Pfade %s … %s, last %d", v.Paths[0].Path, v.Paths[99].Path, v.Last)
	}
	if w := rep.Visitors[1]; w.PathsTruncated || len(w.Paths) != 1 {
		t.Errorf("zweiter: %+v", w)
	}
}

func TestHostVisitorsAPI(t *testing.T) {
	a, _ := coreApp(t)
	now := time.Now()
	if err := a.db.insertRequests(context.Background(), []RequestRow{
		{TS: now.UnixMilli() - 1000, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "1.1.1.1", Client: "Chrome", IsPage: true},
		{TS: now.UnixMilli() - 900, Host: "203.0.113.147", Method: "GET", Path: "/", Status: 404, IP: "2.2.2.2", Client: "curl"},
		{TS: now.UnixMilli() - 800, Host: "", Method: "GET", Path: "/", Status: 404, IP: "3.3.3.3", Client: "curl"},
	}, 1, 1); err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	today := now.Format(time.DateOnly)
	get := func(query string) (int, map[string]any) {
		t.Helper()
		w := call(h, "GET", "/api/hosts/visitors?"+query, testCoreToken, "")
		var m map[string]any
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, m
	}
	code, m := get("host=a.de&date=" + today)
	if code != 200 {
		t.Fatalf("%d", code)
	}
	for _, k := range []string{"host", "host_type", "date", "from", "to", "estimated", "pages_only", "computed_at", "visitors", "total_visitors", "visitors_truncated"} {
		if _, ok := m[k]; !ok {
			t.Errorf("Feld %s fehlt", k)
		}
	}
	vs := m["visitors"].([]any)
	if len(vs) != 1 {
		t.Fatalf("Besucher: %v", vs)
	}
	v := vs[0].(map[string]any)
	for _, k := range []string{"ip", "country", "clients", "is_bot", "pages", "requests", "first", "last", "paths", "paths_truncated"} {
		if _, ok := v[k]; !ok {
			t.Errorf("Besucher: Feld %s fehlt", k)
		}
	}
	p := v["paths"].([]any)[0].(map[string]any)
	for _, k := range []string{"ts", "method", "path", "status", "client", "referer"} {
		if _, ok := p[k]; !ok {
			t.Errorf("Pfad: Feld %s fehlt", k)
		}
	}
	// Direkt auf die IP, ohne Seitenaufruf: erst mit pages_only=0 sichtbar.
	if _, m := get("host=203.0.113.147&date=" + today); m["host_type"] != "ip" || len(m["visitors"].([]any)) != 0 {
		t.Errorf("IP: %v", m)
	}
	if _, m := get("host=203.0.113.147&pages_only=0&date=" + today); len(m["visitors"].([]any)) != 1 {
		t.Errorf("IP alle: %v", m)
	}
	// host= leer heißt ohne Host-Header, nicht alle Hosts.
	if _, m := get("host=&pages_only=0&date=" + today); m["host_type"] != "none" || len(m["visitors"].([]any)) != 1 ||
		m["visitors"].([]any)[0].(map[string]any)["ip"] != "3.3.3.3" {
		t.Errorf("ohne Host: %v", m)
	}
	for _, q := range []string{"date=" + today, "host=a.de", "host=a.de&date=14.11.2026", "host=a.de&date=" + today + "&pages_only=2"} {
		if code, _ := get(q); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
	if w := call(h, "GET", "/api/hosts/visitors?host=a.de&date="+today, "", ""); w.Code != 401 {
		t.Errorf("ohne Token: %d", w.Code)
	}

	// Auch /api/hosts/daily nennt die Art des Hosts.
	w := call(h, "GET", "/api/hosts/daily", testCoreToken, "")
	var d DailyReport
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	types := map[string]string{}
	for _, x := range d.Hosts {
		types[x.Host] = x.HostType
	}
	if types["a.de"] != "unknown" || types["203.0.113.147"] != "ip" || types[""] != "none" {
		t.Errorf("daily: %v", types)
	}
}

// /api/requests mit from (inklusiv) und to (exklusiv), wie Core es für „Host + IP + Tag“ aufruft.
func TestRequestsTimeRange(t *testing.T) {
	a, _ := coreApp(t)
	berlin := mustZone(t, "Europe/Berlin")
	from, to, err := dayRange("2026-10-25", berlin) // 25 Stunden
	if err != nil {
		t.Fatal(err)
	}
	row := func(ts int64, host, ip string) RequestRow {
		return RequestRow{TS: ts, Host: host, Method: "GET", Path: "/", Status: 200, IP: ip, Client: "Chrome"}
	}
	rows := []RequestRow{
		row(from-1, "a.de", "1.1.1.1"), // Vortag
		row(from, "a.de", "1.1.1.1"),   // genau Mitternacht: dabei
		row(from+3600_000, "a.de", "2.2.2.2"),
		row(from+3600_000, "b.de", "1.1.1.1"),
		row(to-1, "a.de", "1.1.1.1"), // letzte Millisekunde: dabei
		row(to, "a.de", "1.1.1.1"),   // nächste Mitternacht: nicht dabei
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	get := func(query string) (int, []RequestRow) {
		t.Helper()
		w := call(h, "GET", "/api/requests?"+query, testCoreToken, "")
		var out []RequestRow
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, out
	}
	ts := func(rs []RequestRow) []int64 {
		var s []int64
		for _, r := range rs {
			s = append(s, r.TS-from)
		}
		return s
	}
	day := fmt.Sprintf("from=%d&to=%d", from, to)
	if code, rs := get(day); code != 200 || fmt.Sprint(ts(rs)) != fmt.Sprint([]int64{to - 1 - from, 3600_000, 3600_000, 0}) {
		t.Errorf("Tag: %d %v", code, ts(rs))
	}
	// Host + IP + Tag.
	_, rs := get(day + "&host=a.de&ip=1.1.1.1")
	if fmt.Sprint(ts(rs)) != fmt.Sprint([]int64{to - 1 - from, 0}) {
		t.Errorf("Host + IP: %v", ts(rs))
	}
	// Weiterblättern mit limit und before bleibt im Zeitraum.
	_, page1 := get(day + "&host=a.de&limit=2")
	if len(page1) != 2 {
		t.Fatalf("Seite 1: %v", ts(page1))
	}
	_, page2 := get(fmt.Sprintf("%s&host=a.de&limit=2&before=%d", day, page1[1].ID))
	if fmt.Sprint(ts(page2)) != "[0]" {
		t.Errorf("Seite 2: %v", ts(page2))
	}
	_, rs = get(fmt.Sprintf("%s&after=%d", day, page1[1].ID))
	if len(rs) != 2 {
		t.Errorf("after: %v", ts(rs))
	}
	// Nur eine Grenze: offen auf der anderen Seite.
	if _, rs := get(fmt.Sprintf("from=%d", to)); len(rs) != 1 {
		t.Errorf("nur from: %v", ts(rs))
	}
	if _, rs := get(fmt.Sprintf("to=%d", from)); len(rs) != 1 {
		t.Errorf("nur to: %v", ts(rs))
	}
	for _, q := range []string{"from=abc", "to=1.5", "from=-1", "to=0", fmt.Sprintf("from=%d&to=%d", to, from), fmt.Sprintf("from=%d&to=%d", from, from)} {
		if code, _ := get(q); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
}
