package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// rollupRows erzeugt gleichmäßig verteilte, reproduzierbare Zugriffe in [from, to).
func rollupRows(seed int64, from, to time.Time, n int) []RequestRow {
	r := rand.New(rand.NewSource(seed))
	hosts := []string{"a.example.de", "b.example.de", "c.example.de"}
	clients := []string{"Chrome", "Firefox", "Safari", "Googlebot", "curl"}
	countries := []string{"DE", "AT", "CH", "US", "FR", ""}
	protos := []string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"}
	statuses := []int{200, 200, 200, 204, 301, 304, 404, 403, 500, 502}
	span := to.Sub(from).Milliseconds()
	rows := make([]RequestRow, n)
	for i := range rows {
		client := clients[r.Intn(len(clients))]
		ref := ""
		if r.Intn(3) == 0 {
			ref = fmt.Sprintf("https://ref%d.example.de/", r.Intn(7))
		}
		dur := r.ExpFloat64() * 40
		if r.Intn(20) == 0 {
			dur = 0
		}
		rows[i] = RequestRow{
			TS:         from.UnixMilli() + r.Int63n(span),
			Host:       hosts[r.Intn(len(hosts))],
			Method:     "GET",
			Path:       fmt.Sprintf("/p/%d", r.Intn(60)),
			Proto:      protos[r.Intn(len(protos))],
			Status:     statuses[r.Intn(len(statuses))],
			Bytes:      int64(r.Intn(50_000)),
			BytesIn:    int64(r.Intn(2_000)),
			DurationMS: math.Round(dur*1000) / 1000,
			IP:         fmt.Sprintf("192.0.2.%d", r.Intn(200)),
			Country:    countries[r.Intn(len(countries))],
			Client:     client,
			IsBot:      client == "Googlebot",
			Referer:    ref,
			IsPage:     r.Intn(3) == 0,
		}
		if r.Intn(4) == 0 {
			rows[i].IP = fmt.Sprintf("203.0.113.%d", r.Intn(250))
		}
	}
	return rows
}

func setLocal(t *testing.T, name string) {
	t.Helper()
	old := time.Local
	time.Local = mustZone(t, name)
	t.Cleanup(func() { time.Local = old })
}

func rollupAll(t testing.TB, a *App, now time.Time) {
	t.Helper()
	for i := 0; ; i++ {
		more, err := a.rollupStep(context.Background(), now)
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			return
		}
		if i > 10_000 {
			t.Fatal("Verdichtung endet nicht")
		}
	}
}

var rollupFilters = []StatsFilter{
	{},
	{Host: "b.example.de"},
	{HideBots: true},
	{Host: "a.example.de", HideBots: true},
	{Host: "fehlt.example.de"},
}

// compareRollup prüft, dass die verdichtete Rechnung dasselbe liefert wie die Rohdaten. p95 darf
// um die Stufenbreite des Histogramms (2 %) darüber liegen.
func compareRollup(t *testing.T, a *App, now time.Time, rangeNames ...string) {
	t.Helper()
	ctx := context.Background()
	for _, rg := range rangeNames {
		for _, f := range rollupFilters {
			f.Range = rg
			spec := ranges[rg]
			raw, err := a.buildStatsRaw(ctx, f, spec, now)
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.buildStatsRollup(ctx, f, spec, now)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Fatalf("%s %+v: Verdichtung nicht genutzt", rg, f)
			}
			if d := got.P95MS - raw.P95MS; d < 0 || d > 0.0201*raw.P95MS+0.0006 {
				t.Errorf("%s %+v: p95 %v statt %v", rg, f, got.P95MS, raw.P95MS)
			}
			if math.Abs(got.AvgMS-raw.AvgMS) > 1e-9*math.Max(1, raw.AvgMS) {
				t.Errorf("%s %+v: avg %v statt %v", rg, f, got.AvgMS, raw.AvgMS)
			}
			g, r := *got, *raw
			g.P95MS, r.P95MS, g.AvgMS, r.AvgMS = 0, 0, 0, 0
			if !reflect.DeepEqual(g, r) {
				t.Errorf("%s %+v: Abweichung\n verdichtet %+v\n roh        %+v", rg, f, g, r)
			}
		}
	}
}

func insertRows(t testing.TB, a *App, rows []RequestRow) {
	t.Helper()
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
}

// Über 35 Tage mit Ende der Sommerzeit: Zeitreihe, Summen, Besucher und Ranglisten gleich den
// Rohdaten, für jeden Zeitraum und Filter, auch mitten in der Nachverdichtung.
func TestStatsRollupMatchesRaw(t *testing.T) {
	setLocal(t, "Europe/Berlin")
	a := testApp(t)
	now := time.Date(2026, 11, 5, 14, 37, 12, 0, time.Local)
	insertRows(t, a, rollupRows(1, now.Add(-35*24*time.Hour), now.Add(-time.Minute), 30_000))

	// Erster Durchgang: neue Stunden und nur rollupBatch ältere; der Rest kommt aus den Rohdaten.
	more, err := a.rollupStep(context.Background(), now)
	if err != nil || !more {
		t.Fatalf("erster Durchgang: more=%v err=%v", more, err)
	}
	compareRollup(t, a, now, "24h", "7d", "30d")

	rollupAll(t, a, now)
	from, to := a.db.rollupCoverage(a.db.sql)
	if to != floorHour(now.Add(-rollupLag).UnixMilli()) || from > now.Add(-35*24*time.Hour).UnixMilli() {
		t.Fatalf("Abdeckung %s – %s", time.UnixMilli(from), time.UnixMilli(to))
	}
	compareRollup(t, a, now, "24h", "7d", "30d")

	// Eine Stunde später, mit neuen Zugriffen: Die neuen Stunden kommen dazu.
	later := now.Add(time.Hour + 7*time.Minute)
	insertRows(t, a, rollupRows(2, now.Add(-time.Minute), later.Add(-time.Second), 2_000))
	rollupAll(t, a, later)
	compareRollup(t, a, later, "24h", "7d", "30d")
	compareDaily(t, a, later)

	// buildStats nimmt ohne Client-Filter die Verdichtung.
	s, err := a.buildStats(context.Background(), StatsFilter{Range: "7d"}, ranges["7d"], later)
	if err != nil || s.Requests == 0 {
		t.Fatalf("buildStats: %v", err)
	}
}

// Frühjahr: die Stunde 2–3 Uhr fehlt, ein Tag hat 23 Stunden.
func TestStatsRollupSpringForward(t *testing.T) {
	setLocal(t, "Europe/Berlin")
	a := testApp(t)
	now := time.Date(2026, 4, 2, 9, 3, 0, 0, time.Local)
	insertRows(t, a, rollupRows(3, now.Add(-31*24*time.Hour), now, 8_000))
	rollupAll(t, a, now)
	compareRollup(t, a, now, "24h", "7d", "30d")
}

// Zeitzone mit Viertelstunden-Versatz: Abschnitte beginnen um :15 UTC.
func TestStatsRollupQuarterOffsetZone(t *testing.T) {
	setLocal(t, "Asia/Kathmandu")
	a := testApp(t)
	now := time.Date(2026, 6, 10, 18, 52, 0, 0, time.Local)
	insertRows(t, a, rollupRows(4, now.Add(-31*24*time.Hour), now, 8_000))
	rollupAll(t, a, now)
	compareRollup(t, a, now, "24h", "7d", "30d")
}

// Nach einem Neustart setzt die Verdichtung an der gespeicherten Abdeckung fort und schließt die
// Lücke der Ausfallzeit.
func TestStatsRollupResumesAfterRestart(t *testing.T) {
	setLocal(t, "Europe/Berlin")
	a := testApp(t)
	now := time.Date(2026, 9, 20, 11, 20, 0, 0, time.Local)
	insertRows(t, a, rollupRows(5, now.Add(-10*24*time.Hour), now, 6_000))
	rollupAll(t, a, now)
	from1, to1 := a.db.rollupCoverage(a.db.sql)

	// Neu öffnen wie nach einem Neustart, fünf Stunden später, mit Zugriffen aus der Zwischenzeit.
	path := a.cfg.DataDir + "/t.db"
	a.db.Close()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a = &App{cfg: a.cfg, db: db, cache: newStatsCache()}
	later := now.Add(5 * time.Hour)
	if f, to := a.db.rollupCoverage(a.db.sql); f != from1 || to != to1 {
		t.Fatalf("Abdeckung nach Neustart %d–%d statt %d–%d", f, to, from1, to1)
	}
	insertRows(t, a, rollupRows(6, now, later, 1_500))
	rollupAll(t, a, later)
	from3, to3 := a.db.rollupCoverage(a.db.sql)
	if to3 != floorHour(later.Add(-rollupLag).UnixMilli()) {
		t.Fatalf("Lücke nicht geschlossen: bis %s", time.UnixMilli(to3))
	}
	if from3 != from1 {
		t.Errorf("Anfang verschoben: %d statt %d", from3, from1)
	}
	compareRollup(t, a, later, "24h", "7d", "30d")
}

// Nach dem Löschen alter Zugriffe (mitten in einer Stunde) fallen die verdichteten Stunden ohne
// Rohdaten weg, die angebrochene wird wieder roh gerechnet.
func TestStatsRollupPrune(t *testing.T) {
	setLocal(t, "Europe/Berlin")
	a := testApp(t)
	now := time.Date(2026, 8, 14, 22, 41, 0, 0, time.Local)
	insertRows(t, a, rollupRows(7, now.Add(-30*24*time.Hour), now, 8_000))
	rollupAll(t, a, now)

	cut := now.Add(-12*24*time.Hour - 25*time.Minute).UnixMilli()
	if _, err := a.db.sql.Exec(`DELETE FROM requests WHERE ts < ?`, cut); err != nil {
		t.Fatal(err)
	}
	a.pruneRollups(context.Background())
	var minTS int64
	if err := a.db.sql.QueryRow(`SELECT MIN(ts) FROM requests`).Scan(&minTS); err != nil {
		t.Fatal(err)
	}
	from, _ := a.db.rollupCoverage(a.db.sql)
	if from != ceilHour(minTS) {
		t.Fatalf("Abdeckung beginnt %s, älteste Zeile %s", time.UnixMilli(from), time.UnixMilli(minTS))
	}
	var old int
	if err := a.db.sql.QueryRow(`SELECT (SELECT COUNT(*) FROM stats_q WHERE q < ?) + (SELECT COUNT(*) FROM stats_h WHERE h < ?)`, from, from).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 0 {
		t.Errorf("%d verdichtete Zeilen vor der Abdeckung", old)
	}
	compareRollup(t, a, now, "24h", "7d", "30d")

	// Alles gelöscht: Abdeckung leer, Abfrage fällt auf die Rohdaten zurück.
	if _, err := a.db.sql.Exec(`DELETE FROM requests`); err != nil {
		t.Fatal(err)
	}
	a.pruneRollups(context.Background())
	if f, to := a.db.rollupCoverage(a.db.sql); f != to {
		t.Errorf("Abdeckung %d–%d nach Löschen aller Zugriffe", f, to)
	}
	if s, _ := a.buildStatsRollup(context.Background(), StatsFilter{Range: "7d"}, ranges["7d"], now); s != nil {
		t.Error("Verdichtung ohne Abdeckung genutzt")
	}
}

// Client-Filter und Abschnitte unter einer Viertelstunde rechnen roh.
func TestStatsRollupFallsBackToRaw(t *testing.T) {
	setLocal(t, "Europe/Berlin")
	a := testApp(t)
	now := time.Date(2026, 8, 14, 22, 0, 30, 0, time.Local)
	insertRows(t, a, rollupRows(8, now.Add(-3*24*time.Hour), now, 3_000))
	rollupAll(t, a, now)
	ctx := context.Background()
	for _, f := range []StatsFilter{
		{Range: "7d", Client: "Chrome"},
		{Range: "7d", ExcludeClients: joinClients([]string{"curl"})},
		{Range: "1h"},
	} {
		if s, err := a.buildStatsRollup(ctx, f, ranges[f.Range], now); s != nil || err != nil {
			t.Errorf("%+v: Verdichtung genutzt (err %v)", f, err)
		}
	}
}

// Die Kappung auf rollupTopCap Pfade je Stunde hält die häufigsten.
func TestStatsRollupPathCap(t *testing.T) {
	setLocal(t, "UTC")
	a := testApp(t)
	h := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	var rows []RequestRow
	for i := 0; i < rollupTopCap+50; i++ {
		rows = append(rows, RequestRow{TS: h.UnixMilli() + int64(i), Host: "a.example.de", Method: "GET", Path: fmt.Sprintf("/selten/%04d", i), Status: 200, IP: "192.0.2.1"})
	}
	for i := 0; i < 30; i++ {
		rows = append(rows, RequestRow{TS: h.UnixMilli() + 1000 + int64(i), Host: "a.example.de", Method: "GET", Path: "/oft", Status: 200, IP: "192.0.2.1"})
	}
	// Die Stunde mit dem neuesten Zugriff bleibt roh, deshalb einer zwei Stunden später.
	rows = append(rows, RequestRow{TS: h.Add(2 * time.Hour).UnixMilli(), Host: "a.example.de", Method: "GET", Path: "/später", Status: 200, IP: "192.0.2.1"})
	insertRows(t, a, rows)
	rollupAll(t, a, h.Add(3*time.Hour))
	var n, oft int
	if err := a.db.sql.QueryRow(`SELECT COUNT(*), COALESCE(SUM(key = '/oft'),0) FROM stats_h WHERE dim = 'path' AND h = ?`, h.UnixMilli()).Scan(&n, &oft); err != nil {
		t.Fatal(err)
	}
	if n != rollupTopCap || oft != 1 {
		t.Errorf("%d Pfade, /oft %d", n, oft)
	}
}

func TestLatBuckets(t *testing.T) {
	if latValue(latBucket(0)) != 0 {
		t.Error("0 ms nicht exakt")
	}
	for _, ms := range []float64{0.001, 0.1, 0.1001, 1, 3.7, 42, 999.9, 30_000} {
		// Bis 0,1 ms eine Stufe, darüber höchstens 2 % zu hoch.
		v := latValue(latBucket(ms))
		if v < ms-0.0005 || v > max(ms*1.0201+0.0006, latBase) {
			t.Errorf("%v ms → %v", ms, v)
		}
	}
}

// compareDaily vergleicht /api/hosts/daily verdichtet mit roh (Abdeckung kurz geleert).
func compareDaily(t *testing.T, a *App, now time.Time) {
	t.Helper()
	ctx := context.Background()
	for _, days := range []int{7, 30} {
		for _, f := range rollupFilters {
			f.Range = fmt.Sprint(days)
			got, err := a.buildHostsDaily(ctx, f, days, now, time.Local)
			if err != nil {
				t.Fatal(err)
			}
			from, to := a.db.rollupCoverage(a.db.sql)
			if err := a.withTx(ctx, func(tx *sql.Tx) error { return setRollupCoverage(tx, 0, 0) }); err != nil {
				t.Fatal(err)
			}
			raw, err := a.buildHostsDaily(ctx, f, days, now, time.Local)
			if err2 := a.withTx(ctx, func(tx *sql.Tx) error { return setRollupCoverage(tx, from, to) }); err2 != nil {
				t.Fatal(err2)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, raw) {
				t.Errorf("daily %d %+v: Abweichung\n verdichtet %+v\n roh        %+v", days, f, got, raw)
			}
		}
	}
}
