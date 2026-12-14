package main

import (
	"context"
	"math"
	"os"
	"testing"
	"time"
)

// Rohzeilen für 2 Tage, ältere Tage verdichtet: Die Statistik über 30 Tage zählt so viele Zugriffe,
// wie der Generator in der Zeit liefert, und beides geht schnell genug für jeden Start.
func TestDemoBackfillMatchesGenerator(t *testing.T) {
	a := testApp(t)
	a.demo = true
	ctx := context.Background()
	now := time.Now()
	g := newDemoTraffic(now, time.Local)

	start := time.Now()
	if err := seedDemoTraffic(ctx, a, g, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("Rohzeilen: %v", time.Since(start))
	if err := backfillDemoStats(ctx, a, g, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("ältere Tage: %v", time.Since(start))
	for more := true; more; {
		var err error
		if more, err = a.rollupStep(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	// Die stündliche Wartung lässt die verdichteten älteren Tage stehen.
	a.prune(ctx)
	took := time.Since(start)
	if took > 45*time.Second {
		t.Errorf("Start der Demo-Daten dauert %v", took)
	}
	t.Logf("Demo-Daten in %v", took)

	var raw int64
	_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM requests WHERE ts < ?`, now.Add(-demoRawDays*24*time.Hour-2*time.Hour).UnixMilli()).Scan(&raw)
	if raw != 0 {
		t.Errorf("%d Rohzeilen älter als 2 Tage", raw)
	}

	st, err := a.computeStats(ctx, StatsFilter{Range: "30d"})
	if err != nil {
		t.Fatal(err)
	}
	var want int64
	for m := unixMinute(time.UnixMilli(st.From)); m < unixMinute(now); m++ {
		want += int64(g.minuteCount(m))
	}
	if diff := math.Abs(float64(st.Requests-want)) / float64(want); diff > 0.03 {
		t.Errorf("30 Tage: %d Zugriffe, Generator %d (%.1f %%)", st.Requests, want, diff*100)
	}
	if st.Visitors == 0 {
		t.Error("keine Besucher")
	}
	var waf int64
	_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&waf)
	if waf < 30*40 {
		t.Errorf("nur %d WAF-Treffer in 30 Tagen", waf)
	}
}

// Jede Minute neue Zeilen im access.log, die das Einlesen wie Caddys Log übernimmt.
func TestDemoLiveMinute(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	now := time.Now()
	g := newDemoTraffic(now, time.Local)
	a.geo = &Geo{cache: map[string]string{}, fixed: demoCountries()}
	m := unixMinute(now)
	if err := writeDemoMinute(ctx, a, g, m); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(a.cfg.AccessLog); err != nil || fi.Size() == 0 {
		t.Fatalf("access.log: %v", err)
	}
	// tailOnce folgt dem Log, bis der Kontext endet.
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := a.tailOnce(tctx); err != nil {
		t.Fatal(err)
	}
	var n, countries int
	_ = a.db.sql.QueryRow(`SELECT COUNT(*), COUNT(DISTINCT country) FROM requests`).Scan(&n, &countries)
	if n != g.minuteCount(m) || n == 0 {
		t.Errorf("eingelesen %d, Generator %d", n, g.minuteCount(m))
	}
	if countries == 0 {
		t.Error("ohne Länder eingelesen")
	}
}
