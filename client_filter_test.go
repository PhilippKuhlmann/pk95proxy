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

// clientRows legt 30 Zugriffe an: Uptime-Monitor, Chrome und curl im Wechsel, curl nur auf b.de.
func clientRows(t *testing.T, a *App) {
	t.Helper()
	now := time.Now().UnixMilli()
	var rows []RequestRow
	for i := 0; i < 30; i++ {
		r := RequestRow{TS: now - int64(30-i)*1000, Host: "a.de", Method: "GET", Path: fmt.Sprintf("/%d", i), Status: 200, Bytes: 1, IP: "1.1.1.1"}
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
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
}

func TestParseClientFilter(t *testing.T) {
	q, _ := url.ParseQuery("client=+Chrome+&exclude_client=curl,+Uptime-Monitor&exclude_client=curl&exclude_client=&exclude_client=Dash")
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	if client != "Chrome" || !reflect.DeepEqual(exclude, []string{"Dash", "Uptime-Monitor", "curl"}) {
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
}

func TestRequestsClientFilterPaginates(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	ctx := context.Background()

	// Seitenweise rückwärts mit before: jede Seite voll, keine Zeile doppelt oder ausgelassen.
	var got []string
	var before int64
	for page := 0; page < 20; page++ {
		rows, err := a.listRequests(ctx, RequestFilter{ExcludeClients: []string{"Uptime-Monitor"}, Before: before, Limit: 4})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		if len(rows) < 4 && len(got)+len(rows) != 20 {
			t.Fatalf("Seite %d nur %d Zeilen", page, len(rows))
		}
		for _, r := range rows {
			if r.Client == "Uptime-Monitor" {
				t.Fatalf("ausgeblendeter Client in Seite %d", page)
			}
			got = append(got, r.Path)
		}
		before = rows[len(rows)-1].ID
	}
	if len(got) != 20 {
		t.Fatalf("%d Zeilen statt 20", len(got))
	}
	for i := 1; i < len(got); i++ {
		var prev, cur int
		fmt.Sscanf(got[i-1], "/%d", &prev)
		fmt.Sscanf(got[i], "/%d", &cur)
		if cur >= prev {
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
	get := func(query string) []RequestRow {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleRequests(rec, httptest.NewRequest("GET", "/api/requests?"+query, nil), "admin")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", query, rec.Code, rec.Body)
		}
		var rows []RequestRow
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	count := func(rows []RequestRow) map[string]int {
		m := map[string]int{}
		for _, r := range rows {
			m[r.Client]++
		}
		return m
	}
	if got := count(get("exclude_client=Uptime-Monitor,curl")); !reflect.DeepEqual(got, map[string]int{"Chrome": 10}) {
		t.Errorf("kommagetrennt: %v", got)
	}
	if got := count(get("exclude_client=Uptime-Monitor&exclude_client=Chrome")); !reflect.DeepEqual(got, map[string]int{"curl": 10}) {
		t.Errorf("wiederholt: %v", got)
	}
	if got := count(get("client=curl&host=b.de")); !reflect.DeepEqual(got, map[string]int{"curl": 10}) {
		t.Errorf("client: %v", got)
	}
	if got := get("client=Chrome&host=b.de"); len(got) != 0 {
		t.Errorf("client und host kombiniert: %d Zeilen", len(got))
	}
	// Groß- und Kleinschreibung zählt, wie in der Spalte client.
	if got := get("client=chrome"); len(got) != 0 {
		t.Errorf("client=chrome: %d Zeilen", len(got))
	}
	rec := httptest.NewRecorder()
	a.handleRequests(rec, httptest.NewRequest("GET", "/api/requests?exclude_client="+clientNames(maxClientFilter+1), nil), "admin")
	if rec.Code != 400 {
		t.Errorf("zu viele Clients: %d", rec.Code)
	}
}

func clientNames(n int) string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprint("n", i)
	}
	return strings.Join(names, ",")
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
	if all.Requests != 30 || without.Requests != 20 || only.Requests != 10 {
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
	if series != 20 {
		t.Errorf("Zeitverlauf ohne Monitor: %d", series)
	}

	rec := httptest.NewRecorder()
	a.handleStats(rec, httptest.NewRequest("GET", "/api/stats?range=24h&exclude_client=Uptime-Monitor,Chrome", nil), "admin")
	var s Stats
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.Requests != 10 {
		t.Errorf("API: %d %v %s", s.Requests, err, rec.Body)
	}
}

func TestRequestClientsList(t *testing.T) {
	a := testApp(t)
	clientRows(t, a)
	get := func(query string) (int, ClientList) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleRequestClients(rec, httptest.NewRequest("GET", "/api/requests/clients?"+query, nil), "admin")
		var l ClientList
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, l
	}
	_, l := get("range=24h")
	want := []ClientCount{{"Chrome", 10}, {"Uptime-Monitor", 10}, {"curl", 10}}
	if !reflect.DeepEqual(l.Clients, want) || l.Range != "24h" || l.From >= l.To {
		t.Errorf("Liste: %+v", l)
	}
	// Client-Filter gelten nicht, sonst ließen sich ausgeblendete Clients nicht wieder auswählen.
	if _, l := get("range=24h&exclude_client=Chrome"); len(l.Clients) != 3 {
		t.Errorf("mit exclude_client: %+v", l.Clients)
	}
	if _, l := get("host=b.de"); !reflect.DeepEqual(l.Clients, []ClientCount{{"curl", 10}}) || l.Range != "24h" {
		t.Errorf("host: %+v", l)
	}
	if code, _ := get("range=1y"); code != 400 {
		t.Errorf("unbekannter Zeitraum: %d", code)
	}
	if code, l := get("range=1h&host=leer.de"); code != 200 || l.Clients == nil || len(l.Clients) != 0 {
		t.Errorf("leere Liste: %d %+v", code, l)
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
