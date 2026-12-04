//go:build statsbench

package main

// Messung /api/stats mit ~2 Mio. synthetischen Zugriffen über 30 Tage (CI-Job stats-bench):
//
//	go test -tags statsbench -run StatsBench -count=1 -v .
//
// Gemessen wird kalt (ohne Cache) roh und verdichtet; die Ziele sind 7d/30d unter 1 s und 24h
// unter 0,5 s, auch mit Host-Filter und hide_bots.

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"
)

func benchRows(r *rand.Rand, zipfIP, zipfPath *rand.Zipf, from, span int64, n int) []RequestRow {
	hosts := []string{"a.example.de", "a.example.de", "a.example.de", "b.example.de", "b.example.de", "c.example.de"}
	clients := []string{"Chrome", "Chrome", "Firefox", "Safari", "Googlebot", "bingbot", "curl"}
	countries := []string{"DE", "DE", "DE", "AT", "CH", "US", "FR", "NL", "CN", ""}
	protos := []string{"HTTP/1.1", "HTTP/2.0", "HTTP/2.0", "HTTP/3.0"}
	statuses := []int{200, 200, 200, 200, 200, 204, 301, 304, 304, 404, 403, 500}
	nets := []string{"192.0.2", "198.51.100", "203.0.113"}
	rows := make([]RequestRow, n)
	for i := range rows {
		client := clients[r.Intn(len(clients))]
		ip := zipfIP.Uint64()
		ref := ""
		if r.Intn(4) == 0 {
			ref = "https://ref" + strconv.Itoa(r.Intn(200)) + ".example.de/"
		}
		rows[i] = RequestRow{
			TS:         from + r.Int63n(span),
			Host:       hosts[r.Intn(len(hosts))],
			Method:     "GET",
			Path:       "/p/" + strconv.FormatUint(zipfPath.Uint64(), 10),
			Proto:      protos[r.Intn(len(protos))],
			Status:     statuses[r.Intn(len(statuses))],
			Bytes:      int64(r.Intn(200_000)),
			BytesIn:    int64(r.Intn(3_000)),
			DurationMS: float64(r.Intn(400_000)) / 1000,
			// Synthetische Adressen, nicht alle davon gültig; für die Zählung genügt das.
			IP:      fmt.Sprintf("%s.%d.%d", nets[ip%3], ip/3%256, ip/768),
			Country: countries[r.Intn(len(countries))],
			Client:  client,
			IsBot:   client == "Googlebot" || client == "bingbot",
			UA:      "Mozilla/5.0 (synthetisch)",
			Referer: ref,
			IsPage:  r.Intn(10) < 3,
		}
	}
	return rows
}

func TestStatsBench(t *testing.T) {
	total := 2_000_000
	if v, err := strconv.Atoi(os.Getenv("STATS_BENCH_ROWS")); err == nil && v > 0 {
		total = v
	}
	a := testApp(t)
	ctx := context.Background()
	now := time.Now()
	from := now.Add(-31 * 24 * time.Hour).UnixMilli()
	span := now.Add(-time.Second).UnixMilli() - from
	r := rand.New(rand.NewSource(42))
	zipfIP := rand.NewZipf(r, 1.2, 4, 60_000)
	zipfPath := rand.NewZipf(r, 1.1, 2, 20_000)

	start := time.Now()
	for done := 0; done < total; done += 50_000 {
		insertRows(t, a, benchRows(r, zipfIP, zipfPath, from, span, min(50_000, total-done)))
	}
	t.Logf("%d Zeilen eingefügt in %s", total, time.Since(start).Round(time.Millisecond))

	filters := []StatsFilter{{}, {Host: "b.example.de"}, {HideBots: true}, {Host: "a.example.de", HideBots: true}}
	measure := func(label string, fs []StatsFilter, fn func(StatsFilter) (*Stats, error), limits map[string]time.Duration) {
		for _, rg := range []string{"24h", "7d", "30d"} {
			for _, f := range fs {
				f.Range = rg
				t0 := time.Now()
				s, err := fn(f)
				d := time.Since(t0)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%-10s %-4s host=%-14q hide_bots=%-5v %8s  (%d Zugriffe, %d Besucher)", label, rg, f.Host, f.HideBots, d.Round(time.Millisecond), s.Requests, s.Visitors)
				if lim, ok := limits[rg]; ok && d > lim {
					t.Errorf("%s %s %+v: %s über dem Ziel %s", label, rg, f, d.Round(time.Millisecond), lim)
				}
			}
		}
	}
	measureDaily := func(label string, fs []StatsFilter) {
		for _, days := range []int{7, 30} {
			for _, f := range fs {
				f.Range = strconv.Itoa(days)
				t0 := time.Now()
				rep, err := a.buildHostsDaily(ctx, f, days, now, time.Local)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%-10s daily %2d host=%-14q hide_bots=%-5v %8s  (%d Hosts)", label, days, f.Host, f.HideBots, time.Since(t0).Round(time.Millisecond), len(rep.Hosts))
			}
		}
	}
	// Belegter Platz der Datenbank (ohne freie Seiten), nach einem Checkpoint.
	dbBytes := func() int64 {
		if _, err := a.db.sql.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			t.Fatal(err)
		}
		var pages, free, size int64
		a.db.sql.QueryRow(`PRAGMA page_count`).Scan(&pages)
		a.db.sql.QueryRow(`PRAGMA freelist_count`).Scan(&free)
		a.db.sql.QueryRow(`PRAGMA page_size`).Scan(&size)
		return (pages - free) * size
	}

	// Rohdaten nur ohne Filter, das genügt zum Vergleich und hält den CI-Job kurz.
	measure("roh", filters[:1], func(f StatsFilter) (*Stats, error) { return a.buildStatsRaw(ctx, f, ranges[f.Range], now) }, nil)
	measureDaily("roh", filters[:1])
	rawSize := dbBytes()

	start = time.Now()
	rollupAll(t, a, now)
	var q, h, d int
	if err := a.db.sql.QueryRow(`SELECT (SELECT COUNT(*) FROM stats_q), (SELECT COUNT(*) FROM stats_h), (SELECT COUNT(*) FROM stats_d)`).Scan(&q, &h, &d); err != nil {
		t.Fatal(err)
	}
	t.Logf("Verdichtung in %s (stats_q %d, stats_h %d, stats_d %d Zeilen)", time.Since(start).Round(time.Millisecond), q, h, d)
	grown := dbBytes() - rawSize
	days := float64(span) / float64(rollupDay)
	t.Logf("Datenbank: Rohdaten %.0f MB, Verdichtung +%.1f MB (%.0f %%), %.2f MB je Tag, %.0f MB bei 30 Tagen",
		float64(rawSize)/1e6, float64(grown)/1e6, 100*float64(grown)/float64(rawSize), float64(grown)/1e6/days, 30*float64(grown)/1e6/days)

	targets := map[string]time.Duration{"24h": 500 * time.Millisecond, "7d": time.Second, "30d": time.Second}
	measure("verdichtet", filters, func(f StatsFilter) (*Stats, error) {
		s, err := a.buildStatsRollup(ctx, f, ranges[f.Range], now)
		if err == nil && s == nil {
			err = fmt.Errorf("Verdichtung nicht genutzt")
		}
		return s, err
	}, targets)
	measureDaily("verdichtet", filters)

	// Besucher über 30 Tage mit Host-Filter: COUNT DISTINCT nur über Stunden- gegen Tageszeilen.
	bounds, _ := statsBounds(now, ranges["30d"], time.Local)
	p, ok := a.planRollup(StatsFilter{Range: "30d", Host: "a.example.de"}, bounds[0], bounds[len(bounds)-1])
	if !ok {
		t.Fatal("kein Plan")
	}
	var n int64
	t0 := time.Now()
	if err := a.db.sql.QueryRow(`SELECT COUNT(DISTINCT key) FROM stats_h WHERE dim = 'ip' AND h >= ? AND h < ? AND host = ?`, p.r0, p.r1, "a.example.de").Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("COUNT DISTINCT 30d host, nur Stundenzeilen: %s (%d)", time.Since(t0).Round(time.Millisecond), n)
	src, args := p.src("ip", "key")
	t0 = time.Now()
	if err := a.db.sql.QueryRow(`SELECT COUNT(DISTINCT key) FROM (`+src+`)`, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("COUNT DISTINCT 30d host, Tages- und Randstunden: %s (%d)", time.Since(t0).Round(time.Millisecond), n)

	// So lange dauert es, die jüngste verdichtete Stunde neu zu rechnen (jede Stunde im Betrieb).
	covFrom, covTo := a.db.rollupCoverage(a.db.sql)
	start = time.Now()
	if err := a.db.rollupHour(ctx, covTo-rollupHour, covFrom, covTo); err != nil {
		t.Fatal(err)
	}
	t.Logf("eine Stunde verdichten: %s", time.Since(start).Round(time.Millisecond))
}
