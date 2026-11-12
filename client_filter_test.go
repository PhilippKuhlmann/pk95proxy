package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// clientRows legt 31 Zugriffe an: Uptime-Monitor, Chrome und curl (nur auf b.de) je zehnmal im
// Wechsel, dazu einen Bot, dessen Name ein Komma enthält.
func clientRows(t *testing.T, a *App) {
	t.Helper()
	now := time.Now().UnixMilli()
	var rows []RequestRow
	for i := 0; i < 30; i++ {
		r := RequestRow{TS: now - int64(31-i)*1000, Host: "a.de", Method: "GET", Path: fmt.Sprintf("/%d", i), Status: 200, Bytes: 1, IP: "1.1.1.1"}
		switch i % 3 {
		case 0:
			r.Client = "Uptime-Monitor"
		case 1:
			r.Client = "Chrome"
		case 2:
			r.Client, r.Host = "curl", "b.de"
		}
		rows = append(rows, r)
	}
	rows = append(rows, RequestRow{TS: now - 500, Host: "a.de", Method: "GET", Path: "/30", Status: 200, IP: "2.2.2.2", Client: "Bot, mit Komma", IsBot: true})
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
}

func TestParseClientFilter(t *testing.T) {
	// Wiederholt und exakt: keine Kommatrennung, kein Trimmen; Duplikate und leere Werte entfallen.
	q, _ := url.ParseQuery("client=Chrome&exclude_client=a,b&exclude_client=+Uptime-Monitor&exclude_client=a,b&exclude_client=&exclude_client=Dash")
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	if client != "Chrome" || !reflect.DeepEqual(exclude, []string{" Uptime-Monitor", "Dash", "a,b"}) {
		t.Errorf("client %q, exclude %q", client, exclude)
	}
	if got := splitClients(joinClients(exclude)); !reflect.DeepEqual(got, exclude) {
		t.Errorf("Hin und zurück: %q", got)
	}
	if splitClients("") != nil {
		t.Error("leere Liste")
	}
	many := url.Values{}
	for i := 0; i <= maxClientFilter; i++ {
		many.Add("exclude_client", fmt.Sprint("c", i))
	}
	if _, _, err := parseClientFilter(many); err == nil {
		t.Error("zu viele Clients müssen abgelehnt werden")
	}
	if _, _, err := parseClientFilter(url.Values{"exclude_client": {"a\x00b"}}); err == nil {
		t.Error("NUL im Namen muss abgelehnt werden")
	}
}

func TestRequestsClientFilterPaginates(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	ctx := context.Background()

	// Seitenweise rückwärts mit before: jede Seite voll, keine Zeile doppelt oder ausgelassen.
	var got []int
	var before int64
	for page := 0; page < 20; page++ {
		rows, err := a.listRequests(ctx, RequestFilter{ExcludeClients: []string{"Uptime-Monitor"}, Before: before, Limit: 4})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		if len(rows) < 4 && len(got)+len(rows) != 21 {
			t.Fatalf("Seite %d nur %d Zeilen", page, len(rows))
		}
		for _, r := range rows {
			if r.Client == "Uptime-Monitor" {
				t.Fatalf("ausgeblendeter Client in Seite %d", page)
			}
			var n int
			fmt.Sscanf(r.Path, "/%d", &n)
			got = append(got, n)
		}
		before = rows[len(rows)-1].ID
	}
	if len(got) != 21 {
		t.Fatalf("%d Zeilen statt 21", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i] >= got[i-1] {
			t.Fatalf("Reihenfolge: %v", got)
		}
	}

	// after liefert nur neuere Zeilen, ebenfalls gefiltert.
	all, _ := a.listRequests(ctx, RequestFilter{Limit: 100})
	mid := all[15].ID
	newer, err := a.listRequests(ctx, RequestFilter{Client: "Chrome", After: mid, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range newer {
		if r.Client != "Chrome" || r.ID <= mid {
			t.Errorf("after: %+v", r)
		}
	}
	if len(newer) != 5 {
		t.Errorf("after: %d Zeilen statt 5", len(newer))
	}
}

func TestRequestsClientFilterAPI(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	get := func(q url.Values) map[string]int {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleRequests(rec, httptest.NewRequest("GET", "/api/requests?"+q.Encode(), nil), "admin")
		if rec.Code != 200 {
			t.Fatalf("%v: %d %s", q, rec.Code, rec.Body)
		}
		var rows []RequestRow
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, r := range rows {
			m[r.Client]++
		}
		return m
	}
	if got := get(url.Values{"exclude_client": {"Uptime-Monitor", "curl"}}); !reflect.DeepEqual(got, map[string]int{"Chrome": 10, "Bot, mit Komma": 1}) {
		t.Errorf("wiederholt: %v", got)
	}
	// Ein Name mit Komma wird als Ganzes verglichen, nicht geteilt.
	if got := get(url.Values{"exclude_client": {"Bot, mit Komma"}}); got["Bot, mit Komma"] != 0 || got["Chrome"] != 10 {
		t.Errorf("Name mit Komma: %v", got)
	}
	if got := get(url.Values{"exclude_client": {"Uptime-Monitor,curl"}}); got["Uptime-Monitor"] != 10 || got["curl"] != 10 {
		t.Errorf("kommagetrennt darf nicht teilen: %v", got)
	}
	if got := get(url.Values{"client": {"Bot, mit Komma"}}); !reflect.DeepEqual(got, map[string]int{"Bot, mit Komma": 1}) {
		t.Errorf("client mit Komma: %v", got)
	}
	if got := get(url.Values{"client": {"curl"}, "host": {"b.de"}, "status": {"2xx"}}); !reflect.DeepEqual(got, map[string]int{"curl": 10}) {
		t.Errorf("client mit host und status: %v", got)
	}
	if got := get(url.Values{"client": {"Chrome"}, "host": {"b.de"}}); len(got) != 0 {
		t.Errorf("client und host kombiniert: %v", got)
	}
	if got := get(url.Values{"exclude_client": {"Uptime-Monitor"}, "hide_bots": {"1"}, "host": {"a.de"}}); !reflect.DeepEqual(got, map[string]int{"Chrome": 10}) {
		t.Errorf("mit hide_bots: %v", got)
	}
	// Exakt: Groß- und Kleinschreibung zählt.
	if got := get(url.Values{"client": {"chrome"}}); len(got) != 0 {
		t.Errorf("client=chrome: %v", got)
	}
	many := url.Values{}
	for i := 0; i <= maxClientFilter; i++ {
		many.Add("exclude_client", fmt.Sprint("n", i))
	}
	rec := httptest.NewRecorder()
	a.handleRequests(rec, httptest.NewRequest("GET", "/api/requests?"+many.Encode(), nil), "admin")
	if rec.Code != 400 {
		t.Errorf("zu viele Clients: %d", rec.Code)
	}
}

func TestStatsClientFilter(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	ctx := context.Background()
	all, err := a.computeStats(ctx, StatsFilter{Range: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	// Eigener Cache-Eintrag je Filter: das erste Ergebnis darf das zweite nicht überdecken.
	without, err := a.computeStats(ctx, StatsFilter{Range: "24h", ExcludeClients: joinClients([]string{"Uptime-Monitor"})})
	if err != nil {
		t.Fatal(err)
	}
	only, err := a.computeStats(ctx, StatsFilter{Range: "24h", Client: "curl"})
	if err != nil {
		t.Fatal(err)
	}
	if all.Requests != 31 || without.Requests != 21 || only.Requests != 10 {
		t.Errorf("Anfragen: alle %d, ohne Monitor %d, nur curl %d", all.Requests, without.Requests, only.Requests)
	}
	for _, c := range without.Clients {
		if c.Key == "Uptime-Monitor" {
			t.Error("ausgeblendeter Client in der Rangliste")
		}
	}
	var series int64
	for _, b := range without.Series {
		series += b.Requests
	}
	if series != 21 {
		t.Errorf("Zeitverlauf ohne Monitor: %d", series)
	}

	rec := httptest.NewRecorder()
	a.handleStats(rec, httptest.NewRequest("GET", "/api/stats?range=24h&exclude_client=Uptime-Monitor&exclude_client=Chrome", nil), "admin")
	var s Stats
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.Requests != 11 {
		t.Errorf("API: %d %v %s", s.Requests, err, rec.Body)
	}
}

func TestRequestClientsList(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	get := func(query string) (int, []ClientCount) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleRequestClients(rec, httptest.NewRequest("GET", "/api/requests/clients?"+query, nil), "admin")
		var l []ClientCount
		if rec.Code == 200 {
			if !strings.HasPrefix(rec.Body.String(), "[") {
				t.Fatalf("kein Array: %s", rec.Body)
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, l
	}
	// Ohne range gilt 24h; absteigend nach Anzahl, bei Gleichstand nach Name.
	code, l := get("")
	want := []ClientCount{{"Chrome", 10, false}, {"Uptime-Monitor", 10, false}, {"curl", 10, false}, {"Bot, mit Komma", 1, true}}
	if code != 200 || !reflect.DeepEqual(l, want) {
		t.Errorf("Liste: %d %+v", code, l)
	}
	// Client-Filter gelten nicht, sonst ließen sich ausgeblendete Clients nicht wieder auswählen.
	if _, l := get("range=24h&exclude_client=Chrome"); len(l) != 4 {
		t.Errorf("mit exclude_client: %+v", l)
	}
	if _, l := get("range=7d&host=b.de"); !reflect.DeepEqual(l, []ClientCount{{"curl", 10, false}}) {
		t.Errorf("host: %+v", l)
	}
	if _, l := get("hide_bots=1"); len(l) != 3 {
		t.Errorf("hide_bots: %+v", l)
	}
	if code, _ := get("range=1y"); code != 400 {
		t.Errorf("unbekannter Zeitraum: %d", code)
	}
	if code, l := get("range=1h&host=leer.de"); code != 200 || l == nil || len(l) != 0 {
		t.Errorf("leere Liste: %d %+v", code, l)
	}
}

func TestRequestClientsListLimit(t *testing.T) {
	a := testApp(t)
	now := time.Now().UnixMilli()
	var rows []RequestRow
	for i := 0; i < maxClientList+20; i++ {
		for j := 0; j <= i%3; j++ {
			rows = append(rows, RequestRow{TS: now - 1000, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "1.1.1.1", Client: fmt.Sprint("c", i)})
		}
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	l, err := a.listClients(context.Background(), StatsFilter{Range: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != maxClientList || l[0].Count != 3 || l[len(l)-1].Count != 1 {
		t.Errorf("%d Einträge, erster %+v, letzter %+v", len(l), l[0], l[len(l)-1])
	}
}

// Der Client-Filter in der Zugriffsliste nutzt den Index, die Statistik bleibt beim Zeitindex.
func TestClientFilterQueryPlans(t *testing.T) {
	a := testApp(t)
	plan := func(q string, args ...any) string {
		t.Helper()
		rows, err := a.db.sql.Query("EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			out = append(out, detail)
		}
		return strings.Join(out, "; ")
	}
	if p := plan(`SELECT id FROM requests WHERE client = ? AND id < ? ORDER BY id DESC LIMIT 100`, "x", 5); !strings.Contains(p, "idx_requests_client") || strings.Contains(p, "TEMP B-TREE") {
		t.Errorf("Zugriffsliste: %s", p)
	}
	where, args := statsWhere(StatsFilter{Client: "x", ExcludeClients: "y"}, 0, 1)
	if p := plan(`SELECT COUNT(*) FROM requests`+where, args...); !strings.Contains(p, "idx_requests_ts") {
		t.Errorf("Statistik: %s", p)
	}
}
