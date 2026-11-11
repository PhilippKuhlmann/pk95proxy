package main

import (
	"context"
	"testing"
	"time"
	_ "time/tzdata" // Zeitzonen auch ohne tzdata im System (CI)
)

func mustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// checkWallClock prüft: richtige Anzahl, aufsteigend, „jetzt“ im letzten Abschnitt und jede
// Grenze auf einer vollen Stunde der Ortszeit, die ein Vielfaches des Abschnitts ist.
func checkWallClock(t *testing.T, now time.Time, spec rangeSpec, loc *time.Location) []int64 {
	t.Helper()
	b, group := statsBounds(now, spec, loc)
	if want := int(spec.Window/spec.Bucket) + 1; len(b) != want {
		t.Fatalf("%d Grenzen statt %d", len(b), want)
	}
	if group != int64(15*time.Minute/time.Millisecond) {
		t.Errorf("Gruppierung %d", group)
	}
	stepH := int(spec.Bucket / time.Hour)
	for i, ts := range b {
		l := time.UnixMilli(ts).In(loc)
		if l.Minute() != 0 || l.Second() != 0 || l.Hour()%stepH != 0 {
			t.Errorf("Grenze %d liegt auf %s", i, l)
		}
		if ts%group != 0 {
			t.Errorf("Grenze %d nicht im Viertelstundenraster", i)
		}
		if i > 0 && ts <= b[i-1] {
			t.Errorf("Grenze %d nicht aufsteigend", i)
		}
	}
	if n := now.UnixMilli(); n < b[len(b)-2] || n >= b[len(b)-1] {
		t.Errorf("jetzt liegt nicht im letzten Abschnitt")
	}
	return b
}

func TestStatsBoundsFollowLocalMidnight(t *testing.T) {
	berlin := mustZone(t, "Europe/Berlin")

	// Normaler Tag: Abschnitte 15–18 Uhr Ortszeit, nicht 16–19 Uhr wie bei UTC.
	now := time.Date(2026, 11, 10, 17, 5, 0, 0, berlin)
	b := checkWallClock(t, now, ranges["7d"], berlin)
	if got := time.UnixMilli(b[len(b)-2]).In(berlin); got.Hour() != 15 || got.Day() != 10 {
		t.Errorf("aktueller Abschnitt beginnt %s", got)
	}
	b = checkWallClock(t, now, ranges["30d"], berlin)
	if got := time.UnixMilli(b[len(b)-2]).In(berlin); got.Hour() != 12 {
		t.Errorf("30 Tage: aktueller Abschnitt beginnt %s", got)
	}

	// Sommerzeit (28.03.2027, 2 → 3 Uhr): Der Abschnitt 0–3 Uhr dauert 2 Stunden.
	now = time.Date(2027, 3, 28, 10, 0, 0, 0, berlin)
	b = checkWallClock(t, now, ranges["7d"], berlin)
	short := 0
	for i := 1; i < len(b); i++ {
		if d := time.Duration(b[i]-b[i-1]) * time.Millisecond; d == 2*time.Hour {
			short++
		} else if d != 3*time.Hour {
			t.Errorf("Abschnitt %d dauert %s", i, d)
		}
	}
	if short != 1 {
		t.Errorf("%d verkürzte Abschnitte statt 1", short)
	}

	// Winterzeit (25.10.2026, 3 → 2 Uhr): 0–3 Uhr dauert 4 Stunden, 0–12 Uhr 13.
	now = time.Date(2026, 10, 26, 9, 0, 0, 0, berlin)
	for name, long := range map[string]time.Duration{"7d": 4 * time.Hour, "30d": 13 * time.Hour} {
		spec := ranges[name]
		b = checkWallClock(t, now, spec, berlin)
		found := 0
		for i := 1; i < len(b); i++ {
			if d := time.Duration(b[i]-b[i-1]) * time.Millisecond; d == long {
				found++
			} else if d != spec.Bucket {
				t.Errorf("%s: Abschnitt %d dauert %s", name, i, d)
			}
		}
		if found != 1 {
			t.Errorf("%s: %d verlängerte Abschnitte statt 1", name, found)
		}
	}

	// Versatz +5:45: Grenzen trotzdem auf lokaler Mitternacht und im Viertelstundenraster.
	kathmandu := mustZone(t, "Asia/Kathmandu")
	checkWallClock(t, time.Date(2026, 11, 10, 1, 0, 0, 0, kathmandu), ranges["30d"], kathmandu)

	// Kurze Zeiträume bleiben unverändert am Unix-Epoch ausgerichtet.
	for _, name := range []string{"1h", "24h"} {
		spec := ranges[name]
		b, group := statsBounds(now, spec, berlin)
		step := spec.Bucket.Milliseconds()
		to := (now.UnixMilli()/step + 1) * step
		if group != step || b[len(b)-1] != to || b[0] != to-spec.Window.Milliseconds() || len(b) != int(spec.Window/spec.Bucket)+1 {
			t.Errorf("%s verändert: %d…%d (%d)", name, b[0], b[len(b)-1], group)
		}
	}
}

func TestStatsSeriesSplitsAtLocalMidnight(t *testing.T) {
	berlin := mustZone(t, "Europe/Berlin")
	old := time.Local
	time.Local = berlin
	defer func() { time.Local = old }()

	a := testApp(t)
	y, m, d := time.Now().In(berlin).Date()
	midnight := time.Date(y, m, d-1, 0, 0, 0, 0, berlin)
	rows := []RequestRow{
		{TS: midnight.Add(-30 * time.Minute).UnixMilli(), Host: "a.de", Method: "GET", Path: "/vorher", Status: 200, Bytes: 1, IP: "1.1.1.1", Client: "Chrome"},
		{TS: midnight.Add(30 * time.Minute).UnixMilli(), Host: "a.de", Method: "GET", Path: "/nachher", Status: 200, Bytes: 2, IP: "1.1.1.1", Client: "Chrome"},
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"7d", "30d"} {
		s, err := a.computeStats(context.Background(), StatsFilter{Range: r})
		if err != nil {
			t.Fatal(err)
		}
		var before, after *Bucket
		for i := range s.Series {
			b := &s.Series[i]
			if b.End == midnight.UnixMilli() {
				before = b
			}
			if b.TS == midnight.UnixMilli() {
				after = b
			}
			if i > 0 && b.TS != s.Series[i-1].End {
				t.Errorf("%s: Lücke vor Abschnitt %d", r, i)
			}
		}
		if before == nil || after == nil || before.Bytes != 1 || after.Bytes != 2 || s.Requests != 2 {
			t.Errorf("%s: Mitternacht trennt nicht: vorher %+v nachher %+v", r, before, after)
		}
		if s.From != s.Series[0].TS || s.To != s.Series[len(s.Series)-1].End {
			t.Errorf("%s: from/to passen nicht zu den Abschnitten", r)
		}
	}
}
