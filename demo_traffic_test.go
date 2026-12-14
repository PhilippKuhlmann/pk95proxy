package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Montag, 14.12.2026, in MEZ (fest, damit der Test keine Zeitzonen-Datenbank braucht).
var demoTestLoc = time.FixedZone("MEZ", 3600)

func demoTestMonday(t *testing.T) time.Time {
	day := time.Date(2026, 12, 14, 0, 0, 0, 0, demoTestLoc)
	if day.Weekday() != time.Monday {
		t.Fatalf("%v ist kein Montag", day)
	}
	return day
}

func demoMinutes(from, to time.Time) (int64, int64) { return from.Unix() / 60, to.Unix() / 60 }

func TestDemoTrafficDeterministic(t *testing.T) {
	day := demoTestMonday(t)
	g1 := newDemoTraffic(day.Add(18*time.Hour), demoTestLoc)
	g2 := newDemoTraffic(day.Add(18*time.Hour), demoTestLoc)
	from, to := demoMinutes(day.Add(9*time.Hour), day.Add(11*time.Hour))
	for m := from; m < to; m++ {
		a, b := g1.minuteRows(m), g2.minuteRows(m)
		if !slices.Equal(a, b) || !slices.Equal(a, g1.minuteRows(m)) {
			t.Fatalf("Minute %d: Zeilen nicht stabil", m)
		}
		if len(a) != g1.minuteCount(m) || len(a) == 0 {
			t.Fatalf("Minute %d: %d Zeilen, minuteCount %d", m, len(a), g1.minuteCount(m))
		}
		for i, r := range a {
			if r.TS < m*60_000 || r.TS >= (m+1)*60_000 || (i > 0 && r.TS < a[i-1].TS) {
				t.Fatalf("Minute %d: ts %d außerhalb oder unsortiert", m, r.TS)
			}
			if c, bot := classifyUA(r.UA); c != r.Client || bot != r.IsBot {
				t.Fatalf("Client %q/%v passt nicht zu classifyUA(%q)", r.Client, r.IsBot, r.UA)
			}
		}
	}
}

func TestDemoTrafficLogLineRoundTrip(t *testing.T) {
	day := demoTestMonday(t)
	// Ausfall um 09:56–10:00 liegt im geprüften Bereich.
	g := newDemoTraffic(day.Add(16*time.Hour), demoTestLoc)
	geo := &Geo{cache: map[string]string{}, fixed: demoCountries()}
	from, to := demoMinutes(day.Add(8*time.Hour), day.Add(12*time.Hour))
	n, pages := 0, 0
	for m := from; m < to; m++ {
		for _, r := range g.minuteRows(m) {
			got, ok := parseLogLine(demoLogLine(r), geo)
			if !ok {
				t.Fatalf("Zeile nicht lesbar: %s", demoLogLine(r))
			}
			got.ID = r.ID
			if got != r {
				t.Fatalf("Round-Trip:\n got %+v\nwant %+v\nline %s", got, r, demoLogLine(r))
			}
			n++
			if r.IsPage {
				pages++
			}
		}
	}
	if n == 0 || pages == 0 || pages > n/2 {
		t.Fatalf("%d Zeilen, %d Seitenaufrufe", n, pages)
	}
}

func TestDemoTrafficHourlyVolume(t *testing.T) {
	day := demoTestMonday(t)
	g := newDemoTraffic(day, demoTestLoc)
	total := 0
	for h := range 24 {
		from, to := demoMinutes(day.Add(time.Duration(h)*time.Hour), day.Add(time.Duration(h+1)*time.Hour))
		sum := 0
		for m := from; m < to; m++ {
			sum += g.minuteCount(m)
		}
		want := demoRate[h] * 3600
		if float64(sum) < want*0.8 || float64(sum) > want*1.2 {
			t.Errorf("Stunde %d: %d Anfragen, erwartet %.0f ±20%%", h, sum, want)
		}
		total += sum
	}
	// Samstag: deutlich ruhiger, aber nicht leer.
	sat := day.AddDate(0, 0, 5)
	if sat.Weekday() != time.Saturday {
		t.Fatal("kein Samstag")
	}
	weekend := 0
	from, to := demoMinutes(sat, sat.AddDate(0, 0, 1))
	for m := from; m < to; m++ {
		weekend += g.minuteCount(m)
	}
	t.Logf("Anfragen: Werktag %d, Samstag %d", total, weekend)
	if weekend < total/3 || weekend > total*3/4 {
		t.Errorf("Wochenende %d passt nicht zum Werktag %d", weekend, total)
	}
}

func TestDemoTrafficAddresses(t *testing.T) {
	allowed := []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
	}
	check := func(ip string) {
		t.Helper()
		a, err := netip.ParseAddr(ip)
		if err != nil {
			t.Fatalf("keine IP: %q", ip)
		}
		for _, p := range allowed {
			if p.Contains(a) {
				return
			}
		}
		t.Fatalf("IP %s außerhalb der Beispielnetze", ip)
	}
	countries := demoCountries()
	for ip, c := range countries {
		check(ip)
		if c == "" {
			t.Fatalf("%s ohne Land", ip)
		}
	}
	day := demoTestMonday(t)
	g := newDemoTraffic(day.Add(30*time.Hour), demoTestLoc)
	seenProfiles := map[string]bool{}
	from, to := demoMinutes(day, day.AddDate(0, 0, 1))
	for m := from; m < to; m++ {
		for _, r := range g.minuteRows(m) {
			check(r.IP)
			if c, ok := countries[r.IP]; !ok || c != r.Country {
				t.Fatalf("%s: Land %q, demoCountries %q", r.IP, r.Country, c)
			}
			if r.Host != "" && r.Host != demoPublicIP && !strings.HasSuffix(r.Host, ".muster.example") {
				t.Fatalf("fremder Host %q", r.Host)
			}
			if r.Referer != "" && !strings.HasSuffix(strings.TrimSuffix(r.Referer, "/"), ".muster.example") && r.Referer != "https://outlook.office.com/" {
				t.Fatalf("fremder Referer %q", r.Referer)
			}
			seenProfiles[r.Client] = true
		}
	}
	for _, c := range []string{"Chrome", "Firefox", "Edge", "Safari", "Mozilla", "git", "Bitwarden_Mobile", "Uptime-Monitor", "Googlebot", "Nuclei", "curl"} {
		if !seenProfiles[c] {
			t.Errorf("Client %q kommt an einem Werktag nicht vor", c)
		}
	}
	for _, e := range g.wafEvents(day.UnixMilli(), day.AddDate(0, 0, 7).UnixMilli()) {
		check(e.IP)
		if countries[e.IP] != e.Country {
			t.Fatalf("WAF %s: Land %q", e.IP, e.Country)
		}
	}
}

func TestDemoTrafficOutage(t *testing.T) {
	day := demoTestMonday(t)
	start := day.Add(16 * time.Hour)
	g := newDemoTraffic(start, demoTestLoc)
	outFrom, outTo := start.UnixMilli()-demoOutageStart, start.UnixMilli()-demoOutageEnd
	from, to := demoMinutes(start.Add(-7*time.Hour), start.Add(-5*time.Hour))
	inside, outside := 0, 0
	for m := from; m < to; m++ {
		for _, r := range g.minuteRows(m) {
			if r.Host != "paperless.muster.example" {
				continue
			}
			if r.TS >= outFrom && r.TS < outTo {
				inside++
				if r.Status != 502 || r.Bytes != 2140 || r.IsPage || r.DurationMS < 0.4 || r.DurationMS > 2.5 {
					t.Fatalf("im Ausfall: %+v", r)
				}
			} else {
				outside++
				if r.Status >= 500 {
					t.Fatalf("außerhalb des Ausfalls: %+v", r)
				}
			}
		}
	}
	if inside < 5 || outside < 100 {
		t.Fatalf("Paperless: %d Anfragen im Ausfall, %d außerhalb", inside, outside)
	}
}

func TestDemoTrafficWaf(t *testing.T) {
	day := demoTestMonday(t)
	g := newDemoTraffic(day, demoTestLoc)
	for d := range 7 {
		from := day.AddDate(0, 0, d).UnixMilli() + 123
		to := day.AddDate(0, 0, d+1).UnixMilli() + 123
		evs := g.wafEvents(from, to)
		if len(evs) < 40 || len(evs) > 115 {
			t.Errorf("Tag %d: %d WAF-Treffer", d, len(evs))
		}
		if d == 0 {
			t.Logf("WAF-Treffer am Montag: %d", len(evs))
		}
		for i, e := range evs {
			if e.TS < from || e.TS >= to || (i > 0 && e.TS < evs[i-1].TS) {
				t.Fatalf("ts %d außerhalb [%d,%d) oder unsortiert", e.TS, from, to)
			}
			h, ok := demoWafHosts[e.HostID]
			if !ok || h.domain != e.Host || len(e.Rules) == 0 || strings.Contains(e.Path, "?") {
				t.Fatalf("Treffer unvollständig: %+v", e)
			}
			if e.Action == wafActionBlocked && (h.mode != "block" || e.Score < 5) {
				t.Fatalf("Block auf Host im Modus %s: %+v", h.mode, e)
			}
			for _, r := range e.Rules {
				if r.Data != "" && !wafDataAllowed(r.Target) {
					t.Fatalf("data aus %s", r.Target)
				}
			}
		}
	}
	if evs := g.wafEvents(5, 5); evs != nil {
		t.Fatal("leeres Intervall liefert Treffer")
	}
}

func TestDemoTrafficSpeed(t *testing.T) {
	day := demoTestMonday(t)
	g := newDemoTraffic(day, demoTestLoc)
	demoTab()
	begin := time.Now()
	from, to := demoMinutes(day, day.AddDate(0, 0, 2))
	n := 0
	for m := from; m < to; m++ {
		n += len(g.minuteRows(m))
	}
	took := time.Since(begin)
	t.Logf("2 Tage: %d Zeilen in %v", n, took)
	if took > 2*time.Second {
		t.Fatalf("zu langsam: %v", took)
	}
}
