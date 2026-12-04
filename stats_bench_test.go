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

	measure := func(label string, fn func(StatsFilter) (*Stats, error), limits map[string]time.Duration) {
		for _, rg := range []string{"24h", "7d", "30d"} {
			for _, f := range []StatsFilter{{}, {Host: "b.example.de"}, {HideBots: true}, {Host: "a.example.de", HideBots: true}} {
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
	measure("roh", func(f StatsFilter) (*Stats, error) { return a.buildStatsRaw(ctx, f, ranges[f.Range], now) }, nil)

	start = time.Now()
	rollupAll(t, a, now)
	var q, h int
	if err := a.db.sql.QueryRow(`SELECT (SELECT COUNT(*) FROM stats_q), (SELECT COUNT(*) FROM stats_h)`).Scan(&q, &h); err != nil {
		t.Fatal(err)
	}
	t.Logf("Verdichtung in %s (stats_q %d, stats_h %d Zeilen)", time.Since(start).Round(time.Millisecond), q, h)

	targets := map[string]time.Duration{"24h": 500 * time.Millisecond, "7d": time.Second, "30d": time.Second}
	measure("verdichtet", func(f StatsFilter) (*Stats, error) {
		s, err := a.buildStatsRollup(ctx, f, ranges[f.Range], now)
		if err == nil && s == nil {
			err = fmt.Errorf("Verdichtung nicht genutzt")
		}
		return s, err
	}, targets)

	// So lange dauert es, die jüngste verdichtete Stunde neu zu rechnen (jede Stunde im Betrieb).
	covFrom, covTo := a.db.rollupCoverage(a.db.sql)
	start = time.Now()
	if err := a.db.rollupHour(ctx, covTo-rollupHour, covFrom, covTo); err != nil {
		t.Fatal(err)
	}
	t.Logf("eine Stunde verdichten: %s", time.Since(start).Round(time.Millisecond))
}
