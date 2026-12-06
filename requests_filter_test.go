package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// proto, path und referer in /api/requests: exakter Vergleich mit den Schlüsseln aus /api/stats.
func TestRequestsExactFilters(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	ts := now.Add(-time.Hour).UnixMilli()
	row := func(i int, host, path, proto, ref string) RequestRow {
		return RequestRow{TS: ts + int64(i), Host: host, Method: "GET", Path: path, Proto: proto, Status: 200,
			IP: "192.0.2.1", Client: "Chrome", Referer: ref}
	}
	var rows []RequestRow
	for i := 0; i < 6; i++ {
		rows = append(rows, row(i, "a.example.de", "/shop", "HTTP/2.0", "https://ref.example.de/seite?x=1"))
	}
	for i := 0; i < 4; i++ {
		rows = append(rows, row(10+i, "b.example.de", "/shop/kasse", "HTTP/3.0", "https://ref.example.de/"))
	}
	for i := 0; i < 3; i++ {
		rows = append(rows, row(20+i, "a.example.de", "/", "HTTP/1.1", ""))
	}
	insertRows(t, a, rows)

	get := func(q url.Values) []RequestRow {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleRequests(rec, httptest.NewRequest("GET", "/api/requests?"+q.Encode(), nil), "admin")
		if rec.Code != 200 {
			t.Fatalf("%v: %d %s", q, rec.Code, rec.Body)
		}
		var out []RequestRow
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range []struct {
		q    url.Values
		want int
	}{
		{url.Values{}, 13},
		{url.Values{"proto": {"HTTP/3.0"}}, 4},
		{url.Values{"proto": {"http/3.0"}}, 0}, // exakt, auch in der Schreibweise
		{url.Values{"path": {"/shop"}}, 6},     // nicht /shop/kasse
		{url.Values{"path": {"/shop/kasse"}}, 4},
		{url.Values{"q": {"/shop"}}, 10}, // q bleibt die Teilstring-Suche
		{url.Values{"path": {"/shop?x=1"}}, 0},
		{url.Values{"referer": {"https://ref.example.de/seite?x=1"}}, 6}, // voller Referer wie gespeichert
		{url.Values{"referer": {"ref.example.de"}}, 0},
		{url.Values{"referer": {"https://ref.example.de/"}}, 4},
		{url.Values{"path": {"/shop"}, "host": {"a.example.de"}, "from": {"1"}}, 6},
		{url.Values{"path": {"/shop"}, "host": {"b.example.de"}}, 0},
		{url.Values{"proto": {"HTTP/2.0"}, "path": {"/shop"}, "referer": {"https://ref.example.de/seite?x=1"}}, 6},
		{url.Values{"proto": {""}, "path": {""}, "referer": {""}}, 13}, // leer heißt kein Filter
		{url.Values{"proto": {"HTTP/9"}}, 0},                           // unbekannt: leere Liste, kein Fehler
	} {
		got := get(c.q)
		if len(got) != c.want {
			t.Errorf("%v: %d Zeilen statt %d", c.q, len(got), c.want)
		}
		for _, r := range got {
			if p := c.q.Get("path"); p != "" && r.Path != p {
				t.Errorf("%v: Pfad %q", c.q, r.Path)
			}
		}
	}

	// Jeder Schlüssel der Ranglisten in /api/stats findet genau so viele Zugriffe, wie dort gezählt.
	s, err := a.buildStatsRaw(context.Background(), StatsFilter{Range: "24h"}, ranges["24h"], now)
	if err != nil {
		t.Fatal(err)
	}
	for param, items := range map[string][]TopItem{"proto": s.Protos, "path": s.Paths, "referer": s.Referers} {
		if len(items) == 0 {
			t.Fatalf("%s: keine Rangliste", param)
		}
		for _, it := range items {
			if got := len(get(url.Values{param: {it.Key}})); int64(got) != it.Count {
				t.Errorf("%s=%q: %d Zugriffe, Rangliste %d", param, it.Key, got, it.Count)
			}
		}
	}
}

// Mit path, referer oder proto nutzt die Abfrage deren Index und sortiert nicht, auch mit Host und
// Zeitraum. So bleibt sie bei Millionen Zeilen schnell, auch für Werte ohne Treffer.
func TestRequestsExactFilterPlan(t *testing.T) {
	a := testApp(t)
	for _, c := range []struct {
		f    RequestFilter
		want string
	}{
		{RequestFilter{Path: "/x", Host: "a.example.de", From: 1, To: 2}, "idx_requests_path"},
		{RequestFilter{Referer: "https://ref.example.de/", Host: "a.example.de", From: 1}, "idx_requests_referer"},
		{RequestFilter{Proto: "HTTP/3.0"}, "idx_requests_proto"},
	} {
		c.f.Limit = 100
		q, args, err := requestsQuery(c.f)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := a.db.sql.Query(`EXPLAIN QUERY PLAN `+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(detail + "; ")
		}
		rows.Close()
		if p := plan.String(); !strings.Contains(p, c.want) || strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("%+v: Plan %q", c.f, p)
		}
	}
}
