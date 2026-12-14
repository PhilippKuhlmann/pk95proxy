package main

import (
	"context"
	"database/sql"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDemoSeedMusterGmbH: Der Demo-Modus zeigt die Daten aus dem Demo von PK95 Core (Muster GmbH).
func TestDemoSeedMusterGmbH(t *testing.T) {
	dir := t.TempDir()
	app := newDemoApp(dir, "127.0.0.1:0")
	defer app.db.Close()
	start := time.Now()
	if err := seedDemo(app, time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Logf("seedDemo: %v", time.Since(start))

	hosts, err := app.db.ListHosts(app.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != len(demoHosts) {
		t.Fatalf("%d Hosts, erwartet %d", len(hosts), len(demoHosts))
	}
	byID := map[int64]Host{}
	for _, h := range hosts {
		byID[h.ID] = h
	}
	for _, d := range demoHosts {
		h := byID[d.id]
		if len(h.Domains) != 1 || h.Domains[0] != d.domain || h.Kind != d.kind || h.Enabled == d.disabled || h.AccessListID != d.accessList {
			t.Errorf("Host %d: %+v, erwartet %+v", d.id, h, d)
		}
		if age := time.Since(time.Unix(h.CreatedAt, 0)); age < time.Duration(d.createdDays)*24*time.Hour {
			t.Errorf("Host %d ist erst %v alt, erwartet %d Tage", d.id, age, d.createdDays)
		}
	}
	if h := byID[7]; !h.UpstreamHostHeader || h.UpstreamHost != "192.168.10.60" || h.UpstreamPort != 8123 {
		t.Errorf("home: %+v", h)
	}
	if h := byID[8]; h.RedirectURL != "https://nextcloud.muster.example" || h.RedirectCode != 301 {
		t.Errorf("cloud: %+v", h)
	}

	var lists []string
	rows, err := app.db.sql.Query(`SELECT id||':'||name FROM access_lists ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		lists = append(lists, s)
	}
	rows.Close()
	if got := strings.Join(lists, ","); got != "1:Intern,2:IT-Admins,3:Buchhaltung" {
		t.Errorf("Zugriffslisten: %s", got)
	}

	report, err := app.healthReport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Hosts) != 9 {
		t.Errorf("%d Reverse Proxys in der Erreichbarkeit, erwartet 9", len(report.Hosts))
	}
	near := func(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 0.006 }
	for _, h := range report.Hosts {
		switch h.HostID {
		case 5:
			if !near(h.Uptime24h, 99.72) || !near(h.Uptime7d, 99.96) || !near(h.Uptime30d, 99.99) || !h.Up {
				t.Errorf("paperless: 24h %v, 7d %v, 30d %v, up %v", *h.Uptime24h, *h.Uptime7d, *h.Uptime30d, h.Up)
			}
		case 3:
			if !near(h.Uptime7d, 99.88) || !near(h.Uptime30d, 99.97) {
				t.Errorf("git: 7d %v, 30d %v", *h.Uptime7d, *h.Uptime30d)
			}
		case 11:
			if h.Known || h.Uptime24h != nil {
				t.Errorf("crm ist ausgeschaltet und ohne Prüfungen: %+v", h)
			}
		}
	}
	if len(report.Events) != 8 || report.Events[0].ID != 18 || report.Events[0].HostID != 5 || !report.Events[0].Up {
		t.Errorf("Ereignisse: %+v", report.Events)
	}
	if r := demoProbe(byID[1], time.Now()); !r.OK || r.LatencyMS < 38 || r.LatencyMS > 38*1.4 {
		t.Errorf("demoProbe nextcloud: %+v", r)
	}

	count := func(query string) int {
		var n int
		if err := app.db.sql.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for query, want := range map[string]int{
		`SELECT COUNT(*) FROM streams`:                                   4,
		`SELECT COUNT(*) FROM ip_bans`:                                   8,
		`SELECT COUNT(*) FROM acme_certs`:                                2,
		`SELECT COUNT(*) FROM custom_certs`:                              1,
		`SELECT COUNT(*) FROM waf_exclusions WHERE id IN (1,2,11,21,31)`: 5,
		`SELECT COUNT(*) FROM waf_hosts WHERE mode='block'`:              4,
	} {
		if n := count(query); n != want {
			t.Errorf("%s: %d, erwartet %d", query, n, want)
		}
	}

	// Keine Beispieldaten mehr aus example.com, weder in der Datenbank noch in den Dateien.
	tables, err := app.db.sql.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		_ = tables.Scan(&n)
		names = append(names, n)
	}
	tables.Close()
	for _, table := range names {
		rows, err := app.db.sql.Query(`SELECT * FROM "` + table + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		vals := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			_ = rows.Scan(ptrs...)
			for i, v := range vals {
				if strings.Contains(string(v), "example.com") {
					t.Errorf("%s.%s enthält example.com: %.120s", table, cols[i], v)
				}
			}
		}
		rows.Close()
	}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".db") || strings.Contains(path, ".db-") {
			return nil
		}
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), "example.com") {
			t.Errorf("%s enthält example.com", path)
		}
		return nil
	})
}
