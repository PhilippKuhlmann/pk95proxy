package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Der Scanner vom 16.11.: WordPress-Benutzersuche auf einer Anwendung, die jede unbekannte Adresse
// mit 302 zur Anmeldung schickt, dazu jedes Mal die Anmeldeseite mit 200.
var dmsWordPressProbe = []string{
	"/wp-json/wp/v2/users", "/wp-json/buddypress/v1/members", "/wp-json/profilepress/v1/users", "/wp-sitemap-users-1.xml",
	"/author-sitemap.xml", "/index.php/wp-json/wp/v2/users", "/wp-json/wp/v2/users/1", "/wp-json/wp/v2/users/2",
	"/wp-json/wp/v2/users/3", "/wp-json/oembed/1.0/embed", "/wp-sitemap.xml", "/wp-json/wp/v2/pages",
	"/wp-json/wp/v2/posts", "/wp-json/wc/v3/customers", "/wp-json/um/v1/users", "/wp-json/lp/v1/users",
	"/wp-json/tutor/v1/students", "/wp-json/learnpress/v1/users", "/wp-json/mp/v1/members", "/wp-json/pmpro/v1/members",
	"/wp-json/wpforo/v1/users", "/wp-json/bp/v1/members", "/wp-json/rcp/v1/members", "/wp-json/memberpress/v1/members",
	"/wp-json/peepso/v1/users", "/wp-json/wp/v2/comments",
	"/", "/index.php", "/feed/", "/rss/", "/feed", "/rss",
}

func dmsRows(ip string, start int64) []RequestRow {
	var rows []RequestRow
	ts := start
	for _, p := range dmsWordPressProbe {
		ts += 1800
		r := guardRow(ip, "app.example.de", p, 302, ts)
		r.Client = "Chrome"
		login := guardRow(ip, "app.example.de", "/accounts/login/", 200, ts+200)
		login.IsPage, login.Client = true, "Chrome"
		rows = append(rows, r, login)
	}
	return rows
}

func TestGuardScanFamilies(t *testing.T) {
	for path, want := range map[string]string{
		"/wp-json/wp/v2/users": "wordpress", "/index.php/wp-json/wp/v2/users": "wordpress", "/wp-json": "wordpress",
		"/wp-sitemap-users-1.xml": "wordpress", "/author-sitemap.xml": "wordpress", "/wp-login.php": "wordpress",
		"/xmlrpc.php": "wordpress", "/wp-admin/": "wordpress", "/phpmyadmin/": "phpmyadmin", "/pma/": "phpmyadmin",
		"/cgi-bin/nut/upsstats.cgi": "cgi", "/info.php": "php-probe", "/owa/auth/logon.aspx": "exchange",
		"/accounts/login/": "", "/wp-jsonx": "", "/feed/": "", "/": "",
	} {
		if got := scanFamily(path); got != want {
			t.Errorf("%s: %q, erwartet %q", path, got, want)
		}
	}
}

func TestGuardBansDMSScanner(t *testing.T) {
	if n := len(dmsWordPressProbe); n != 32 {
		t.Fatalf("Muster: %d Pfade", n)
	}
	// Mit allen Regeln: Die WordPress-Pfade mit 302 sperren schon nach dreien.
	d := testDetector()
	got := feedAll(d, dmsRows("103.110.49.172", 1000)...)
	if len(got) != 1 || got[0].Reason != banReasonScan || got[0].Key != "103.110.49.172" {
		t.Fatalf("Scanner nicht gesperrt: %+v", got)
	}
	if !strings.HasPrefix(got[0].Detail, "3 Scan-Pfade") {
		t.Errorf("Detail: %s", got[0].Detail)
	}

	// Ohne Scan-Regel greift die Wiederholung: 30× dieselbe Anmeldeseite.
	cfg := defaultGuardConfig()
	cfg.ScanHits = 0
	d = newDetector(cfg, map[string]bool{"app.example.de": true}, nil, nil)
	got = feedAll(d, dmsRows("103.110.49.172", 1000)...)
	if len(got) != 1 || got[0].Reason != banReasonRepeat {
		t.Fatalf("Wiederholung nicht erkannt: %+v", got)
	}
	// 30 Anmeldeseiten im Abstand von 1,8 s: 29 × 1,8 s = 52 s.
	if got[0].Detail != "30× /accounts/login/ in 52 s" {
		t.Errorf("Detail: %q", got[0].Detail)
	}
}

func TestGuardRealWordPressRedirects(t *testing.T) {
	d := testDetector()
	// Die Verwaltung (intern, nie gesperrt) zeigt: Dieser Host liefert WordPress aus.
	feedAll(d, guardRow("198.51.100.7", "app.example.de", "/wp-json/", 200, 1000))
	// Ein Besucher ohne Anmeldung landet über 302 bei der Anmeldung.
	var got []banDecision
	for i, p := range []string{"/wp-admin/", "/wp-admin/edit.php", "/wp-admin/profile.php", "/wp-admin/options.php", "/wp-json/wp/v2/users/me"} {
		got = append(got, feedAll(d, guardRow("203.0.113.20", "app.example.de", p, 302, int64(2000+i)))...)
	}
	if len(got) != 0 {
		t.Fatalf("Echtes WordPress: Weiterleitungen gesperrt: %+v", got)
	}
	// Auf einem anderen Host ohne WordPress sind dieselben Weiterleitungen ein Scan.
	for i, p := range []string{"/wp-admin/", "/wp-admin/edit.php", "/wp-admin/profile.php"} {
		got = append(got, feedAll(d, guardRow("203.0.113.21", "other.example.de", p, 302, int64(2000+i)))...)
	}
	if len(got) != 1 || got[0].Key != "203.0.113.21" {
		t.Fatalf("Andere Hosts: %+v", got)
	}
	// Auf dem echten WordPress zählen fehlende Pfade wie bisher.
	got = feedAll(d,
		guardRow("203.0.113.22", "app.example.de", "/wp-content/plugins/x/readme.txt", 404, 3000),
		guardRow("203.0.113.22", "app.example.de", "/wp-content/plugins/y/readme.txt", 404, 3001),
		guardRow("203.0.113.22", "app.example.de", "/wp-content/plugins/z/readme.txt", 404, 3002))
	if len(got) != 1 {
		t.Errorf("404 auf echtem WordPress nicht gezählt: %+v", got)
	}
	// Gelernt wird je Anwendung: phpMyAdmin-Weiterleitungen zählen dort weiter.
	got = feedAll(d,
		guardRow("203.0.113.23", "app.example.de", "/phpmyadmin/", 302, 4000),
		guardRow("203.0.113.23", "app.example.de", "/pma/", 302, 4001),
		guardRow("203.0.113.23", "app.example.de", "/phpmyadmin/index.php", 302, 4002))
	if len(got) != 1 {
		t.Errorf("phpMyAdmin auf WordPress-Host: %+v", got)
	}
}

func TestGuardRepeatSparesNormalUse(t *testing.T) {
	page := func(ip, path string, ts int64) RequestRow {
		r := guardRow(ip, "app.example.de", path, 200, ts)
		r.IsPage = true
		return r
	}
	d := testDetector()
	var got []banDecision
	// Ein paar Mal neu laden.
	for i := 0; i < 8; i++ {
		got = append(got, feedAll(d, page("203.0.113.30", "/rechnungen", int64(1000+i*3000)))...)
	}
	// Uptime-Monitor alle 60 s, zwei Stunden lang.
	for i := 0; i < 120; i++ {
		r := page("203.0.113.31", "/", int64(1000+i*60_000))
		r.Client = "Uptime-Monitor"
		got = append(got, feedAll(d, r)...)
	}
	// Livewire alle 2 s und ein JSON-Poll alle 10 s, zehn Minuten lang, auf einer offenen Seite.
	got = append(got, feedAll(d, page("203.0.113.32", "/dashboard", 1000))...)
	for i := 0; i < 300; i++ {
		r := guardRow("203.0.113.32", "app.example.de", "/livewire/update", 200, int64(1000+i*2000))
		r.Method = "POST"
		got = append(got, feedAll(d, r)...)
		if i%5 == 0 {
			got = append(got, feedAll(d, guardRow("203.0.113.32", "app.example.de", "/api/notifications", 200, int64(1001+i*2000)))...)
		}
	}
	// Token-Erneuerung per POST alle 10 s: kein Anmeldeformular.
	for i := 0; i < 60; i++ {
		r := guardRow("203.0.113.33", "app.example.de", "/oauth/token", 200, int64(1000+i*10_000))
		r.Method = "POST"
		got = append(got, feedAll(d, r)...)
	}
	// Viel Arbeit in einer Anwendung: 35× die Liste, dazwischen 20 andere Seiten.
	for i := 0; i < 35; i++ {
		got = append(got, feedAll(d, page("203.0.113.34", "/documents/", int64(1000+i*10_000)))...)
		if i < 20 {
			got = append(got, feedAll(d, page("203.0.113.34", fmt.Sprintf("/documents/%d/", i), int64(5000+i*10_000)))...)
		}
	}
	if len(got) != 0 {
		t.Errorf("Normale Nutzung gesperrt: %+v", got)
	}
}

func TestGuardRepeatLoginPost(t *testing.T) {
	// Falsche Passwörter mit Status 200 (die bekannte Lücke der Regel Anmeldefehler).
	d := testDetector()
	var got []banDecision
	for i := 0; i < 40 && len(got) == 0; i++ {
		r := guardRow("203.0.113.35", "app.example.de", "/user/login", 200, int64(1000+i*1000))
		r.Method = "POST"
		got = feedAll(d, r)
	}
	if len(got) != 1 || got[0].Reason != banReasonRepeat || got[0].Detail != "30× /user/login in 29 s" {
		t.Errorf("Passwort-Raten mit 200: %+v", got)
	}
	// Abgeschaltet: keine Sperre.
	cfg := defaultGuardConfig()
	cfg.RepeatHits = 0
	d = newDetector(cfg, nil, nil, nil)
	for i := 0; i < 100; i++ {
		r := guardRow("203.0.113.36", "app.example.de", "/user/login", 200, int64(1000+i*1000))
		r.Method = "POST"
		if got := feedAll(d, r); len(got) != 0 {
			t.Fatalf("repeat_hits 0: %+v", got)
		}
	}
}

func TestShortDuration(t *testing.T) {
	for ms, want := range map[int64]string{0: "0 s", 45_000: "45 s", 119_000: "119 s", 120_000: "2 min", 599_000: "10 min"} {
		if got := shortDuration(ms); got != want {
			t.Errorf("%d: %s", ms, got)
		}
	}
}

func TestGuardServedFamiliesFromDB(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	rows := []RequestRow{
		{TS: now.Add(-48 * time.Hour).UnixMilli(), Host: "blog.example.de", Method: "GET", Path: "/wp-json/wp/v2/posts", Status: 200, IP: "198.51.100.7"},
		{TS: now.Add(-time.Hour).UnixMilli(), Host: "dms.example.de", Method: "GET", Path: "/wp-json/wp/v2/users", Status: 302, IP: "203.0.113.9"},
		{TS: now.Add(-time.Hour).UnixMilli(), Host: "nas.example.de", Method: "GET", Path: "/cgi-bin/nut/upsstats.cgi", Status: 200, IP: "198.51.100.7"},
		{TS: now.Add(-time.Hour).UnixMilli(), Host: "app.example.de", Method: "GET", Path: "/index.php", Status: 200, IP: "198.51.100.7"},
		// Zu alt.
		{TS: now.Add(-10 * 24 * time.Hour).UnixMilli(), Host: "alt.example.de", Method: "GET", Path: "/wp-login.php", Status: 200, IP: "198.51.100.7"},
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	s, err := a.db.loadServedFamilies(context.Background(), now.Add(-servedLookback).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if !s["blog.example.de"]["wordpress"] || !s["nas.example.de"]["cgi"] || s["dms.example.de"] != nil || s["app.example.de"] != nil || s["alt.example.de"] != nil {
		t.Errorf("gelernt: %v", s)
	}
}

// Der Probelauf über gespeicherte Zugriffe braucht is_page für die Wiederholung.
func TestGuardPreviewFindsRepeat(t *testing.T) {
	a := testApp(t)
	if _, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := a.db.insertRequests(context.Background(), dmsRows("103.110.49.172", now.Add(-time.Hour).UnixMilli()), 1, 1); err != nil {
		t.Fatal(err)
	}
	cfg := defaultGuardConfig()
	cfg.ScanHits = 0
	got, err := a.guardPreview(context.Background(), cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Reason != banReasonRepeat {
		t.Errorf("Probelauf: %+v", got)
	}
	cfg.ScanHits = 3
	if got, _ := a.guardPreview(context.Background(), cfg, now); len(got) != 1 || got[0].Reason != banReasonScan {
		t.Errorf("Probelauf mit Scan-Regel: %+v", got)
	}
}

func TestGuardConfigRepeatCompat(t *testing.T) {
	a := testApp(t)
	// Gespeichert von einer Version vor 1.6.0: repeat_hits fehlt und bekommt die Vorgabe.
	if err := setSetting(a.db.sql, "guard_config", `{"enabled":true,"window_minutes":10,"scan_hits":3,"not_found":30,"auth_fails":30,"unknown_hosts":5,"ban_hours":24,"exempt":[],"notify":false}`); err != nil {
		t.Fatal(err)
	}
	c, err := a.db.loadGuardConfig(a.db.sql)
	if err != nil || c.RepeatHits != 30 {
		t.Fatalf("Vorgabe: %d %v", c.RepeatHits, err)
	}
	put := func(body string) (int, GuardConfig) {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/api/security/guard", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		a.handlePutGuard(rec, r, "admin")
		var out GuardConfig
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := put(`{"enabled":true,"window_minutes":10,"scan_hits":3,"not_found":30,"auth_fails":30,"unknown_hosts":5,"repeat_hits":50,"ban_hours":24,"exempt":[]}`); code != 200 || out.RepeatHits != 50 {
		t.Fatalf("Speichern: %d %+v", code, out)
	}
	// Eine Oberfläche ohne das Feld lässt den Wert stehen.
	if code, out := put(`{"enabled":true,"window_minutes":10,"scan_hits":3,"not_found":30,"auth_fails":30,"unknown_hosts":5,"ban_hours":24,"exempt":[]}`); code != 200 || out.RepeatHits != 50 {
		t.Errorf("ohne repeat_hits: %d %+v", code, out)
	}
	if code, _ := put(`{"repeat_hits":0}`); code != 200 {
		t.Errorf("ausschalten: %d", code)
	}
	if c, _ := a.db.loadGuardConfig(a.db.sql); c.RepeatHits != 0 {
		t.Errorf("aus: %d", c.RepeatHits)
	}
	if code, _ := put(`{"repeat_hits":5}`); code != 400 {
		t.Errorf("zu klein: %d", code)
	}
}
