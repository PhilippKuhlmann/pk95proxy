package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestValidateHost(t *testing.T) {
	base := func() HostInput {
		return HostInput{Domains: []string{"App.Example.de"}, Scheme: "http", UpstreamHost: "10.0.0.5", UpstreamPort: 80}
	}
	in := base()
	if err := in.Validate(); err != nil {
		t.Fatalf("gültiger Host abgelehnt: %v", err)
	}
	if in.Domains[0] != "app.example.de" {
		t.Errorf("Domain nicht normalisiert: %q", in.Domains[0])
	}
	bad := map[string]func(*HostInput){
		"keine Domain":    func(h *HostInput) { h.Domains = nil },
		"Wildcard":        func(h *HostInput) { h.Domains = []string{"*.example.de"} },
		"IP als Domain":   func(h *HostInput) { h.Domains = []string{"1.2.3.4"} },
		"JSON-Injektion":  func(h *HostInput) { h.Domains = []string{`a.de","evil.de`} },
		"Schema":          func(h *HostInput) { h.Scheme = "ftp" },
		"Ziel mit Schema": func(h *HostInput) { h.UpstreamHost = "http://10.0.0.5" },
		"Port":            func(h *HostInput) { h.UpstreamPort = 70000 },
		"Admin-API":       func(h *HostInput) { h.UpstreamHost = "127.0.0.1"; h.UpstreamPort = 2019 },
	}
	for name, mutate := range bad {
		in := base()
		mutate(&in)
		if err := in.Validate(); err == nil {
			t.Errorf("%s: Fehler erwartet", name)
		}
	}
}

func TestDomainConflict(t *testing.T) {
	hosts := []Host{{ID: 1, Domains: []string{"a.de"}}}
	if err := checkDomainConflicts(hosts, 1, []string{"a.de"}); err != nil {
		t.Errorf("eigene Domain darf bleiben: %v", err)
	}
	if err := checkDomainConflicts(hosts, 2, []string{"a.de"}); err == nil {
		t.Error("Konflikt erwartet")
	}
}

func TestBuildCaddyConfig(t *testing.T) {
	hosts := []Host{
		{ID: 1, Domains: []string{"a.example.de"}, Scheme: "https", UpstreamHost: "10.0.0.5", UpstreamPort: 8443, SkipVerify: true, HSTS: true, Enabled: true},
		{ID: 2, Domains: []string{"off.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.6", UpstreamPort: 80, Enabled: false},
		{ID: 3, Domains: []string{"nas.internal"}, Scheme: "http", UpstreamHost: "fd00::1", UpstreamPort: 80, Enabled: true},
	}
	raw, err := BuildCaddyConfig(hosts, Settings{ACMEEmail: "x@example.de", TrustedProxies: []string{"10.0.0.0/8"}}, "/tmp/a.log")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{`"a.example.de"`, `"10.0.0.5:8443"`, `"[fd00::1]:80"`, `insecure_skip_verify`, `Strict-Transport-Security`, `client_ip`, `trusted_proxies`, `"x@example.de"`, `X-Forwarded-Scheme`, `X-Real-IP`, `"server_name": "a.example.de"`, `"trusted_proxies_strict": 1`} {
		if !strings.Contains(text, want) {
			t.Errorf("%s fehlt in der Konfiguration", want)
		}
	}
	if strings.Contains(text, "off.example.de") {
		t.Error("deaktivierter Host darf nicht in der Konfiguration stehen")
	}
	var cfg struct {
		Apps struct {
			TLS struct {
				Automation struct {
					Policies []struct {
						Subjects []string `json:"subjects"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	subjects := cfg.Apps.TLS.Automation.Policies[0].Subjects
	if len(subjects) != 1 || subjects[0] != "a.example.de" {
		t.Errorf("interne Namen dürfen nicht über ACME laufen: %v", subjects)
	}
}

const sampleLine = `{"level":"info","ts":1762459200.25,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.9","remote_port":"5000","client_ip":"198.51.100.7","proto":"HTTP/2.0","method":"GET","host":"App.Example.de:443","uri":"/login?token=geheim","headers":{"User-Agent":["Mozilla/5.0 Chrome/120.0"],"Referer":["https://x.de/"],"Cookie":["REDACTED"]}},"bytes_read":0,"duration":0.0125,"size":512,"status":200}`

func TestParseLogLine(t *testing.T) {
	r, ok := parseLogLine([]byte(sampleLine), nil)
	if !ok {
		t.Fatal("Zeile nicht erkannt")
	}
	if r.BytesIn != 0 {
		t.Errorf("Upload: %d", r.BytesIn)
	}
	if up, ok := parseLogLine([]byte(strings.Replace(sampleLine, `"bytes_read":0`, `"bytes_read":2048`, 1)), nil); !ok || up.BytesIn != 2048 || up.Bytes != 512 {
		t.Errorf("Upload nicht erkannt: %+v", up)
	}
	if r.Host != "app.example.de" || r.Path != "/login" || r.IP != "198.51.100.7" || r.Status != 200 || r.Bytes != 512 || r.Client != "Chrome" || r.IsBot {
		t.Errorf("falsch geparst: %+v", r)
	}
	if r.TS != 1762459200250 {
		t.Errorf("Zeitstempel: %d", r.TS)
	}
	for _, line := range []string{"", "kein json", `{"logger":"x"}`} {
		if _, ok := parseLogLine([]byte(line), nil); ok {
			t.Errorf("%q hätte verworfen werden müssen", line)
		}
	}
}

func TestTruncateRemovesControlChars(t *testing.T) {
	if got := truncate("a\x00b\nc", 10); strings.ContainsAny(got, "\x00\n") {
		t.Errorf("Steuerzeichen nicht entfernt: %q", got)
	}
	if got := truncate(strings.Repeat("ä", 10), 5); len(got) > 5 || !strings.HasPrefix(got, "ää") {
		t.Errorf("mitten im Zeichen abgeschnitten: %q", got)
	}
}

func TestClassifyUA(t *testing.T) {
	cases := []struct {
		ua, name string
		bot      bool
	}{
		{"Mozilla/5.0 (X11; Linux) AppleWebKit Chrome/120 Safari/537", "Chrome", false},
		{"Mozilla/5.0 (Macintosh) AppleWebKit Version/17 Safari/605", "Safari", false},
		{"Mozilla/5.0 Chrome/120 Safari/537 Edg/120", "Edge", false},
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "Googlebot", true},
		{"python-requests/2.31", "Python", true},
		{"curl/8.5.0", "curl", false},
		{"HomeAssistant/2024.1", "HomeAssistant", false},
		{"", "Unbekannt", false},
	}
	for _, c := range cases {
		name, bot := classifyUA(c.ua)
		if name != c.name || bot != c.bot {
			t.Errorf("%q: %s/%v, erwartet %s/%v", c.ua, name, bot, c.name, c.bot)
		}
	}
}

func testApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	db, err := OpenDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &App{
		cfg:   Config{DataDir: dir, AccessLog: filepath.Join(dir, "access.log")},
		db:    db,
		cache: newStatsCache(),
	}
}

func logLine(ts time.Time, path string, status int) string {
	return fmt.Sprintf(`{"ts":%f,"logger":"http.log.access","duration":0.001,"size":100,"status":%d,"request":{"client_ip":"198.51.100.7","proto":"HTTP/1.1","method":"GET","host":"a.de","uri":%q,"headers":{}}}`+"\n",
		float64(ts.UnixMilli())/1000, status, path)
}

func countRows(t *testing.T, a *App) int {
	t.Helper()
	var n int
	if err := a.db.sql.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func waitRows(t *testing.T, a *App, want int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if countRows(t, a) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("erwartet %d Zeilen, gefunden %d", want, countRows(t, a))
}

// Prüft Teilzeilen, Neustart ohne Doppelzählung und Log-Rotation.
func TestTail(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	f, err := os.OpenFile(a.cfg.AccessLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.runIngest(ctx); close(done) }()

	fmt.Fprint(f, logLine(now, "/1", 200))
	waitRows(t, a, 1)

	// Eine halb geschriebene Zeile darf erst gezählt werden, wenn sie vollständig ist.
	second := logLine(now, "/2", 200)
	fmt.Fprint(f, second[:20])
	time.Sleep(700 * time.Millisecond)
	if n := countRows(t, a); n != 1 {
		t.Fatalf("Teilzeile eingelesen: %d Zeilen", n)
	}
	fmt.Fprint(f, second[20:])
	waitRows(t, a, 2)

	// Neustart darf nichts doppelt einlesen.
	cancel()
	<-done
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { a.runIngest(ctx); close(done) }()
	fmt.Fprint(f, logLine(now, "/3", 200))
	waitRows(t, a, 3)

	// Rotation: Die Datei wird umbenannt, danach beginnt eine neue.
	fmt.Fprint(f, logLine(now, "/4", 200))
	f.Close()
	if err := os.Rename(a.cfg.AccessLog, a.cfg.AccessLog+".1"); err != nil {
		t.Fatal(err)
	}
	f, err = os.OpenFile(a.cfg.AccessLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprint(f, logLine(now, "/5", 200))
	waitRows(t, a, 5)
	time.Sleep(700 * time.Millisecond)
	if n := countRows(t, a); n != 5 {
		t.Fatalf("nach Rotation %d Zeilen statt 5", n)
	}
	cancel()
	<-done
}

func TestStatsAndFilters(t *testing.T) {
	a := testApp(t)
	now := time.Now().UnixMilli()
	rows := []RequestRow{
		{TS: now - 1000, Host: "a.de", Method: "GET", Path: "/x_y", Status: 200, Bytes: 100, BytesIn: 7000, DurationMS: 10, IP: "1.1.1.1", Client: "Chrome"},
		{TS: now - 2000, Host: "a.de", Method: "GET", Path: "/xzy", Status: 404, Bytes: 50, DurationMS: 20, IP: "1.1.1.1", Client: "Chrome"},
		{TS: now - 3000, Host: "b.de", Method: "POST", Path: "/z", Status: 502, Bytes: 10, BytesIn: 500, DurationMS: 30, IP: "2.2.2.2", Client: "Googlebot", IsBot: true},
		{TS: now - 48*3600*1000, Host: "a.de", Method: "GET", Path: "/alt", Status: 200, Bytes: 1, BytesIn: 9, DurationMS: 1, IP: "3.3.3.3", Client: "Chrome"},
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	s, err := a.computeStats(context.Background(), StatsFilter{Range: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	if s.BytesIn != 7500 {
		t.Errorf("Upload gesamt: %d", s.BytesIn)
	}
	var seriesIn int64
	for _, b := range s.Series {
		seriesIn += b.BytesIn
	}
	if seriesIn != 7500 {
		t.Errorf("Upload im Verlauf: %d", seriesIn)
	}
	if s.Requests != 3 || s.Visitors != 2 || s.Bytes != 160 || s.Errors4xx != 1 || s.Errors5xx != 1 || s.Bots != 1 {
		t.Errorf("Summen falsch: %+v", s)
	}
	var sum int64
	for _, b := range s.Series {
		sum += b.Requests
	}
	if sum != 3 {
		t.Errorf("Zeitverlauf summiert %d statt 3", sum)
	}
	if len(s.Series) != 48 {
		t.Errorf("%d Abschnitte statt 48", len(s.Series))
	}
	noBots, err := a.computeStats(context.Background(), StatsFilter{Range: "24h", HideBots: true})
	if err != nil {
		t.Fatal(err)
	}
	if noBots.Requests != 2 {
		t.Errorf("Bot-Filter: %d", noBots.Requests)
	}
	onlyB, err := a.computeStats(context.Background(), StatsFilter{Range: "24h", Host: "b.de"})
	if err != nil {
		t.Fatal(err)
	}
	if onlyB.Requests != 1 {
		t.Errorf("Host-Filter: %d", onlyB.Requests)
	}
	if _, err := a.computeStats(context.Background(), StatsFilter{Range: "1 OR 1=1"}); err == nil {
		t.Error("Unbekannter Zeitraum muss abgelehnt werden")
	}

	check := func(f RequestFilter, want int) {
		t.Helper()
		f.Limit = 100
		got, err := a.listRequests(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != want {
			t.Errorf("%+v: %d Zeilen statt %d", f, len(got), want)
		}
	}
	check(RequestFilter{}, 4)
	check(RequestFilter{Status: "5xx"}, 1)
	check(RequestFilter{Status: "404"}, 1)
	check(RequestFilter{IP: "1.1.1.1"}, 2)
	check(RequestFilter{Query: "x_y"}, 1) // "_" ist kein Platzhalter
	check(RequestFilter{HideBots: true}, 3)
	check(RequestFilter{After: 2}, 2)
	check(RequestFilter{Before: 2}, 1)
	if _, err := a.listRequests(context.Background(), RequestFilter{Status: "abc", Limit: 1}); err == nil {
		t.Error("ungültiger Statusfilter muss abgelehnt werden")
	}
}

func TestStatsTTLBoundsLoad(t *testing.T) {
	if got := statsTTL(time.Minute, time.Second); got != time.Minute {
		t.Errorf("kurze Berechnung: %v", got)
	}
	if got := statsTTL(time.Minute, 30*time.Second); got != 5*time.Minute {
		t.Errorf("lange Berechnung: %v", got)
	}
}

func TestStatsWaitRespectsCancel(t *testing.T) {
	a := testApp(t)
	a.cache.slot <- struct{}{} // Eine andere Berechnung läuft gerade.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := a.computeStats(ctx, StatsFilter{Range: "24h"}); err == nil {
		t.Error("abgebrochene Anfrage muss mit Fehler enden")
	}
}

func probeTarget(t *testing.T, srv *httptest.Server, scheme string) Host {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return Host{ID: 1, Domains: []string{"app.example.de"}, Scheme: scheme, UpstreamHost: host, UpstreamPort: p, Enabled: true}
}

func TestProbeHost(t *testing.T) {
	var gotHost, gotUA string
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotUA = r.Host, r.UserAgent()
		if status == 302 {
			http.Redirect(w, r, "/login", status) // Darf nicht verfolgt werden.
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	h := probeTarget(t, srv, "http")
	for code, ok := range map[int]bool{200: true, 302: true, 401: true, 404: true, 500: false, 503: false} {
		status = code
		r := probeHost(context.Background(), h)
		if r.OK != ok || r.Status != code {
			t.Errorf("HTTP %d: ok=%v status=%d", code, r.OK, r.Status)
		}
	}
	if gotHost != "app.example.de" {
		t.Errorf("Host-Header %q", gotHost)
	}
	if gotUA != healthUserAgent {
		t.Errorf("User-Agent %q", gotUA)
	}
	h.UpstreamHostHeader = true
	status = 200
	probeHost(context.Background(), h)
	if gotHost == "app.example.de" {
		t.Error("Host-Header-Option wird nicht beachtet")
	}

	// Ein geschlossener Port muss als klarer Fehler erscheinen.
	addr := probeTarget(t, srv, "http")
	srv.Close()
	r := probeHost(context.Background(), addr)
	if r.OK || r.Error != "Verbindung abgelehnt" {
		t.Errorf("geschlossener Port: %+v", r)
	}
}

func TestProbeHostTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	h := probeTarget(t, srv, "https")
	if r := probeHost(context.Background(), h); r.OK || r.Error != "Zertifikat des Ziels ungültig" {
		t.Errorf("selbstsigniert ohne Option: %+v", r)
	}
	h.SkipVerify = true
	if r := probeHost(context.Background(), h); !r.OK {
		t.Errorf("selbstsigniert mit Option: %+v", r)
	}
}

func TestNextHealth(t *testing.T) {
	ok := HealthResult{OK: true, Status: 200}
	bad := HealthResult{Error: "Zeitüberschreitung"}
	s, flip := nextHealth(healthState{}, ok, 1)
	if !s.Known || !s.Up || flip {
		t.Fatalf("Erste Prüfung: %+v %v", s, flip)
	}
	s, flip = nextHealth(s, bad, 2)
	if !s.Up || flip || s.Fails != 1 {
		t.Fatalf("Ein Fehlschlag darf kein Ausfall sein: %+v", s)
	}
	s, flip = nextHealth(s, ok, 3)
	if !s.Up || flip || s.Fails != 0 {
		t.Fatalf("Erholung nach Einzelfehler: %+v", s)
	}
	s, _ = nextHealth(s, bad, 4)
	s, flip = nextHealth(s, bad, 5)
	if s.Up || !flip || s.Since != 5 {
		t.Fatalf("Zwei Fehlschläge sind ein Ausfall: %+v", s)
	}
	s, flip = nextHealth(s, bad, 6)
	if s.Up || flip || s.Since != 5 {
		t.Fatalf("Der Ausfall läuft weiter: %+v %v", s, flip)
	}
	s, flip = nextHealth(s, ok, 7)
	if !s.Up || !flip || s.Since != 7 {
		t.Fatalf("Erholung: %+v", s)
	}
}

func TestHealthReport(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	id, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"a.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	ok := HealthResult{OK: true, Status: 200, LatencyMS: 10}
	bad := HealthResult{Error: "Zeitüberschreitung"}
	for i, r := range []HealthResult{ok, ok, bad, bad} {
		if _, err := a.recordHealth(ctx, id, r, now-int64(3-i)*60000); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := a.healthReport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 {
		t.Fatalf("%d Hosts", len(rep.Hosts))
	}
	h := rep.Hosts[0]
	if h.Up || !h.Known || h.Error != "Zeitüberschreitung" {
		t.Errorf("Zustand: %+v", h)
	}
	if h.Uptime24h == nil || *h.Uptime24h != 50 || h.AvgMS == nil || *h.AvgMS != 10 {
		t.Errorf("Uptime: %v Antwortzeit: %v", h.Uptime24h, h.AvgMS)
	}
	if len(h.Timeline) != 48 {
		t.Errorf("%d Abschnitte", len(h.Timeline))
	}
	var total int64
	for _, b := range h.Timeline {
		total += b.Total
	}
	if total != 4 {
		t.Errorf("Zeitband enthält %d Prüfungen", total)
	}
	if len(rep.Events) != 1 || rep.Events[0].Up || rep.Events[0].Domain != "a.de" {
		t.Errorf("Ereignisse: %+v", rep.Events)
	}
	// Prüfungen eines inzwischen deaktivierten Hosts werden verworfen.
	if _, err := a.db.sql.Exec(`UPDATE hosts SET enabled=0 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	s, err := a.recordHealth(ctx, id, ok, now)
	if err != nil || s.Known {
		t.Errorf("deaktivierter Host: %+v %v", s, err)
	}
}

const testToken = "12345:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc-def"

type fakeTelegram struct {
	srv    *httptest.Server
	paths  []string
	texts  []string
	status int
	body   string
}

func newFakeTelegram(t *testing.T) *fakeTelegram {
	t.Helper()
	f := &fakeTelegram{status: 200, body: `{"ok":true,"result":{}}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.paths = append(f.paths, r.URL.Path)
		f.texts = append(f.texts, in.Text)
		w.WriteHeader(f.status)
		fmt.Fprint(w, f.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func notifyApp(t *testing.T) (*App, *fakeTelegram, int64) {
	t.Helper()
	a := testApp(t)
	f := newFakeTelegram(t)
	a.telegramAPI = f.srv.URL
	id, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"a.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return a, f, id
}

func enableTelegram(t *testing.T, a *App) {
	t.Helper()
	cfg := NotifyConfig{Telegram: TelegramConfig{Enabled: true, ChatID: "42", Token: testToken}, Email: EmailConfig{Port: 587, Security: "starttls"}}
	if err := a.saveNotifyConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
}

func fail2(t *testing.T, a *App, id, now int64) {
	t.Helper()
	bad := HealthResult{Error: "Zeitüberschreitung"}
	for _, ts := range []int64{now - 1, now} {
		if _, err := a.recordHealth(context.Background(), id, bad, ts); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNotifierQueueAndRetry(t *testing.T) {
	a, f, id := notifyApp(t)
	ctx := context.Background()
	now := time.Now()

	// Ein Ereignis von vor dem Einschalten wird nicht nachgeliefert.
	fail2(t, a, id, now.Add(-time.Hour).UnixMilli())
	enableTelegram(t, a)
	a.notifyOnce(ctx, now)
	if len(f.texts) != 0 {
		t.Fatalf("Altes Ereignis verschickt: %v", f.texts)
	}

	// Erholung: Erst nach der Wartezeit senden, damit Ereignisse gebündelt werden.
	recovered := now.Add(-time.Second).UnixMilli()
	if _, err := a.recordHealth(ctx, id, HealthResult{OK: true, Status: 200}, recovered); err != nil {
		t.Fatal(err)
	}
	a.notifyOnce(ctx, now)
	if len(f.texts) != 0 {
		t.Fatal("Zu früh verschickt")
	}

	// Telegram nicht erreichbar: Das Ereignis bleibt in der Warteschlange.
	f.status, f.body = 500, `{"ok":false,"description":"kaputt"}`
	later := now.Add(notifyDebounce + time.Second)
	a.notifyOnce(ctx, later)
	if st := a.channelStatus(channelTelegram); st.LastError == "" {
		t.Fatal("Fehler nicht vermerkt")
	}
	// Während der Wartezeit nach einem Fehler wird nicht erneut versucht.
	tries := len(f.texts)
	a.notifyOnce(ctx, later.Add(time.Second))
	if len(f.texts) != tries {
		t.Fatal("Backoff nicht beachtet")
	}

	f.status, f.body = 200, `{"ok":true,"result":{}}`
	f.texts = nil
	a.notifyOnce(ctx, later.Add(notifyBackoffMin+time.Second))
	if len(f.texts) != 1 || !strings.Contains(f.texts[0], "a.de ist wieder erreichbar") || !strings.Contains(f.texts[0], "Ausfall:") {
		t.Fatalf("Nachricht: %q", f.texts)
	}
	if st := a.channelStatus(channelTelegram); st.LastError != "" || st.LastOK == 0 {
		t.Errorf("Status: %+v", st)
	}

	// Kein zweites Mal.
	f.texts = nil
	a.notifyOnce(ctx, later.Add(time.Hour))
	if len(f.texts) != 0 {
		t.Fatalf("Doppelt verschickt: %v", f.texts)
	}
}

func TestComposeMessageGroups(t *testing.T) {
	events := []notifyEvent{
		{Domain: "a.de", TS: 1, Detail: "Zeitüberschreitung"},
		{Domain: "b.de", TS: 2, Detail: "HTTP 503"},
		{Domain: "c.de", TS: 3, Up: true, Lasted: 5 * time.Minute},
	}
	m := composeMessage(events, []string{"a.de", "b.de"})
	if m.Subject != "PK95 Proxy: 2 Ausfälle, 1 Host wieder erreichbar" {
		t.Errorf("Betreff: %q", m.Subject)
	}
	for _, want := range []string{"a.de ist ausgefallen: Zeitüberschreitung", "b.de ist ausgefallen: HTTP 503", "c.de ist wieder erreichbar (Ausfall: 5 Min.)", "Aktuell ausgefallen: a.de, b.de"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("%q fehlt in %q", want, m.Text)
		}
	}
	if m := composeMessage(events[:1], []string{"a.de"}); m.Subject != "PK95 Proxy: a.de ausgefallen" {
		t.Errorf("Einzelbetreff: %q", m.Subject)
	}
}

// Der Token steht in der Telegram-URL und darf in keiner Fehlermeldung auftauchen.
func TestTelegramErrorsHideToken(t *testing.T) {
	a := testApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	a.telegramAPI = srv.URL
	srv.Close()
	err := a.sendTelegram(context.Background(), TelegramConfig{ChatID: "1", Token: testToken}, notifyMessage{Text: "x"})
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	if strings.Contains(err.Error(), "ABCDEFGH") || strings.Contains(err.Error(), "/bot") {
		t.Errorf("Token in Fehlermeldung: %v", err)
	}
}

func TestTelegramErrorMapping(t *testing.T) {
	a, f, _ := notifyApp(t)
	cfg := TelegramConfig{ChatID: "1", Token: testToken}
	f.status, f.body = 401, `{"ok":false,"description":"Unauthorized"}`
	if err := a.sendTelegram(context.Background(), cfg, notifyMessage{Text: "x"}); err == nil || !strings.Contains(err.Error(), "Bot-Token") {
		t.Errorf("401: %v", err)
	}
	f.status, f.body = 400, `{"ok":false,"description":"Bad Request: chat not found"}`
	if err := a.sendTelegram(context.Background(), cfg, notifyMessage{Text: "x"}); err == nil || !strings.Contains(err.Error(), "Chat wurde nicht gefunden") {
		t.Errorf("400: %v", err)
	}
	f.status, f.body = 200, `{"ok":true,"result":[{"message":{"chat":{"id":77,"first_name":"Max"}}},{"message":{"chat":{"id":77,"first_name":"Max"}}},{"edited_message":{}}]}`
	chats, err := a.telegramChats(context.Background(), testToken)
	if err != nil || len(chats) != 1 || chats[0].ID != 77 || chats[0].Title != "Max" {
		t.Errorf("Chats: %+v %v", chats, err)
	}
	if !strings.HasSuffix(f.paths[len(f.paths)-1], "/getUpdates") {
		t.Errorf("Pfad: %s", f.paths[len(f.paths)-1])
	}
}

func TestNotifySecretsAndValidation(t *testing.T) {
	cfg := NotifyConfig{
		Telegram: TelegramConfig{Enabled: true, ChatID: "42", Token: testToken},
		Email:    EmailConfig{Host: "m.de", Port: 587, Security: "starttls", Username: "u", Password: "geheim", From: "a@b.de", To: "c@d.de"},
	}
	raw, _ := json.Marshal(cfg.Public())
	if strings.Contains(string(raw), "geheim") || strings.Contains(string(raw), "ABCDEFGH") {
		t.Errorf("Geheimnis in API-Antwort: %s", raw)
	}
	if !cfg.Public().Telegram.TokenSet || !cfg.Public().Email.PasswordSet {
		t.Error("Merker fehlen")
	}
	kept := mergeNotifyConfig(cfg, NotifyConfig{Telegram: TelegramConfig{ChatID: "42"}, Email: EmailConfig{Username: "u"}})
	if kept.Telegram.Token != testToken || kept.Email.Password != "geheim" {
		t.Errorf("Leere Felder müssen Geheimnisse behalten: %+v", kept)
	}
	cleared := mergeNotifyConfig(cfg, NotifyConfig{Telegram: TelegramConfig{ClearToken: true}, Email: EmailConfig{Username: "u", ClearPassword: true}})
	if cleared.Telegram.Token != "" || cleared.Email.Password != "" {
		t.Errorf("Löschen wirkt nicht: %+v", cleared)
	}
	bad := map[string]NotifyConfig{
		"Token-Format":  {Telegram: TelegramConfig{Token: "kaputt"}, Email: EmailConfig{Port: 25, Security: "tls"}},
		"Chat-ID":       {Telegram: TelegramConfig{ChatID: "abc"}, Email: EmailConfig{Port: 25, Security: "tls"}},
		"ohne Token":    {Telegram: TelegramConfig{Enabled: true, ChatID: "1"}, Email: EmailConfig{Port: 25, Security: "tls"}},
		"Klartext":      {Email: EmailConfig{Port: 25, Security: "none", Username: "u"}},
		"Header":        {Email: EmailConfig{Port: 25, Security: "tls", From: "a@b.de\r\nBcc: x@y.de"}},
		"Empfänger":     {Email: EmailConfig{Port: 25, Security: "tls", To: "kaputt"}},
		"unvollständig": {Email: EmailConfig{Enabled: true, Port: 25, Security: "tls"}},
		"Port":          {Email: EmailConfig{Port: 0, Security: "tls"}},
	}
	for name, c := range bad {
		if c.validate() == nil {
			t.Errorf("%s: Fehler erwartet", name)
		}
	}
}

// fakeSMTP ist ein minimaler Mailserver ohne TLS.
func fakeSMTP(t *testing.T, extensions ...string) (string, int, *string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	received := new(string)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		fmt.Fprint(c, "220 fake\r\n")
		inData := false
		var b strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					*received = b.String()
					fmt.Fprint(c, "250 ok\r\n")
				} else {
					b.WriteString(line)
				}
				continue
			}
			switch strings.ToUpper(strings.Fields(line + " x")[0]) {
			case "EHLO":
				for _, e := range extensions {
					fmt.Fprintf(c, "250-%s\r\n", e)
				}
				fmt.Fprint(c, "250 fake\r\n")
			case "DATA":
				inData = true
				fmt.Fprint(c, "354 go\r\n")
			case "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				return
			default:
				fmt.Fprint(c, "250 ok\r\n")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	p, _ := strconv.Atoi(port)
	return host, p, received
}

func TestSendEmail(t *testing.T) {
	a := testApp(t)
	host, port, got := fakeSMTP(t)
	cfg := EmailConfig{Host: host, Port: port, Security: "none", From: "Proxy <proxy@example.de>", To: "a@example.de, b@example.de"}
	msg := notifyMessage{Subject: "PK95 Proxy: a.de wieder erreichbar – Prüfung", Text: "🟢 a.de ist wieder erreichbar\nZeile für Zeile\n"}
	if err := a.sendEmail(context.Background(), cfg, msg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"From: \"Proxy\" <proxy@example.de>", "To: <a@example.de>, <b@example.de>", "Subject: =?utf-8?q?", "charset=utf-8", "Content-Transfer-Encoding: quoted-printable", "Message-ID: <"} {
		if !strings.Contains(*got, want) {
			t.Errorf("%q fehlt in:\n%s", want, *got)
		}
	}
	// STARTTLS verlangt, aber nicht angeboten: nicht unverschlüsselt weitermachen.
	host2, port2, got2 := fakeSMTP(t)
	cfg2 := cfg
	cfg2.Host, cfg2.Port, cfg2.Security = host2, port2, "starttls"
	err := a.sendEmail(context.Background(), cfg2, msg)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("Herabstufung nicht verhindert: %v", err)
	}
	if *got2 != "" {
		t.Error("Nachricht wurde unverschlüsselt übertragen")
	}
}

func TestDefaultRoute(t *testing.T) {
	cfg := func(s Settings) string {
		if s.InternalRanges == nil {
			s.InternalRanges = []string{"10.0.0.0/8"}
		}
		raw, err := BuildCaddyConfig(nil, s, "/tmp/a.log")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// Ab 1.13 ohne lokale CA: kein Ersatzzertifikat, die Standardaktion gilt nur für Port 80.
	if c := cfg(Settings{DefaultAction: defaultAction404}); !strings.Contains(c, `"status_code": 404`) || strings.Contains(c, "fallback_sni") ||
		strings.Contains(c, `"pki"`) || strings.Contains(c, `"internal"`) || strings.Contains(c, legacyDefaultCertName) {
		t.Errorf("404: %s", c)
	}
	page := cfg(Settings{DefaultAction: defaultActionPage, DefaultHTML: "<style>b{color:red}</style>{env.GEHEIM}"})
	if !strings.Contains(page, `\\{env.GEHEIM\\}`) || !strings.Contains(page, "text/html") {
		t.Errorf("Platzhalter nicht maskiert: %s", page)
	}
	if c := cfg(Settings{DefaultAction: defaultActionRedirect, DefaultRedirect: "https://x.de/"}); !strings.Contains(c, `"Location"`) || !strings.Contains(c, `"status_code": 302`) {
		t.Errorf("Weiterleitung: %s", c)
	}
	drop := cfg(Settings{DefaultAction: defaultActionDrop})
	if !strings.Contains(drop, `"abort": true`) || strings.Contains(drop, "fallback_sni") || strings.Contains(drop, legacyDefaultCertName) {
		t.Errorf("Schließen darf kein Ersatzzertifikat nutzen: %s", drop)
	}
}

func TestSettingsValidation(t *testing.T) {
	ok := func() Settings {
		return Settings{RetentionDays: 30, InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}
	}
	s := ok()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Settings){
		"Aktion":      func(s *Settings) { s.DefaultAction = "foo" },
		"leere Seite": func(s *Settings) { s.DefaultAction = defaultActionPage },
		"zu groß":     func(s *Settings) { s.DefaultHTML = strings.Repeat("x", maxDefaultHTML+1) },
		"Ziel fehlt":  func(s *Settings) { s.DefaultAction = defaultActionRedirect },
		"falsches Schema": func(s *Settings) {
			s.DefaultAction, s.DefaultRedirect = defaultActionRedirect, "javascript:alert(1)"
		},
		"Header-Injektion": func(s *Settings) {
			s.DefaultAction, s.DefaultRedirect = defaultActionRedirect, "https://x.de/a\r\nSet-Cookie: x=1"
		},
	}
	for name, mutate := range bad {
		s := ok()
		mutate(&s)
		if s.Validate() == nil {
			t.Errorf("%s: Fehler erwartet", name)
		}
	}
	a := testApp(t)
	saved := ok()
	saved.DefaultAction, saved.DefaultHTML = defaultActionPage, "<h1>Hallo</h1>"
	if err := a.db.SaveSettings(a.db.sql, saved); err != nil {
		t.Fatal(err)
	}
	got, err := a.db.GetSettings(a.db.sql)
	if err != nil || got.DefaultHTML != "<h1>Hallo</h1>" || got.DefaultAction != defaultActionPage || got.InternalRanges[0] != "10.0.0.0/8" {
		t.Errorf("Speichern: %+v %v", got, err)
	}
	fresh := testApp(t)
	def, err := fresh.db.GetSettings(fresh.db.sql)
	if err != nil || def.DefaultAction != defaultAction404 || len(def.InternalRanges) != 4 {
		t.Errorf("Vorgaben: %+v %v", def, err)
	}
}

func TestCountryFilter(t *testing.T) {
	a := testApp(t)
	now := time.Now().UnixMilli()
	rows := []RequestRow{
		{TS: now, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "1.1.1.1", Country: "DE", Client: "x"},
		{TS: now, Host: "a.de", Method: "GET", Path: "/", Status: 200, IP: "2.2.2.2", Country: "FR", Client: "x"},
	}
	if err := a.db.insertRequests(context.Background(), rows, 1, 1); err != nil {
		t.Fatal(err)
	}
	got, err := a.listRequests(context.Background(), RequestFilter{Country: "FR", Limit: 10})
	if err != nil || len(got) != 1 || got[0].IP != "2.2.2.2" {
		t.Errorf("%+v %v", got, err)
	}
}

func TestWorldMapData(t *testing.T) {
	raw, err := webFS.ReadFile("web/world.json")
	if err != nil {
		t.Fatal(err)
	}
	var world struct {
		World     []float64         `json:"world"`
		Europe    []float64         `json:"europe"`
		Countries map[string]string `json:"countries"`
	}
	if err := json.Unmarshal(raw, &world); err != nil {
		t.Fatal(err)
	}
	if len(world.World) != 4 || len(world.Europe) != 4 {
		t.Errorf("Ausschnitte: %v %v", world.World, world.Europe)
	}
	for _, code := range []string{"DE", "AT", "CH", "US", "CN", "RU", "NL", "FR", "MT", "SG"} {
		if world.Countries[code] == "" {
			t.Errorf("%s fehlt auf der Karte", code)
		}
	}
}

const sampleSimulation = `Reading package lists...
83 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst base-files [13.8+deb13u1] (13.8+deb13u7 Debian:13.7/stable [amd64])
Inst bsdutils [1:2.41-5] (1:2.41.5-0+deb13u1 Debian-Security:13/stable-security, Debian:13.7/stable [amd64])
Inst libssl3t64 [3.5.1-1] (3.5.7-1~deb13u3 Debian-Security:13/stable-security [amd64])
Inst libsystemd0 [257.8-1~deb13u1] (257.13-1~deb13u1 Debian:13.7/stable [amd64]) [systemd:amd64 ]
Inst caddy [2.11.8] (2.11.9 cloudsmith/caddy-stable [amd64])
Inst neuespaket (1.0 Debian:13.7/stable [amd64])
Conf base-files (13.8+deb13u7 Debian:13.7/stable [amd64])
`

func TestParseSimulation(t *testing.T) {
	ups := parseSimulation(sampleSimulation)
	if len(ups) != 6 {
		t.Fatalf("%d Pakete: %+v", len(ups), ups)
	}
	byName := map[string]Upgrade{}
	for _, u := range ups {
		byName[u.Package] = u
	}
	if u := byName["libssl3t64"]; !u.Security || u.From != "3.5.1-1" || u.To != "3.5.7-1~deb13u3" {
		t.Errorf("OpenSSL: %+v", u)
	}
	if !byName["bsdutils"].Security || byName["base-files"].Security || byName["caddy"].Security {
		t.Errorf("Einstufung: %+v", byName)
	}
	if byName["neuespaket"].From != "" {
		t.Errorf("Neues Paket: %+v", byName["neuespaket"])
	}
	count := func(action string) int { return len(selectPackages(action, ups)) }
	if count(actionSecurity) != 2 || count(actionCaddy) != 1 || count(actionAll) != 6 {
		t.Errorf("Auswahl: %d %d %d", count(actionSecurity), count(actionCaddy), count(actionAll))
	}
	evil := []Upgrade{{Package: "-o=evil", Security: true}, {Package: "gut", Security: true}}
	if got := selectPackages(actionSecurity, evil); len(got) != 1 || got[0].Package != "gut" {
		t.Errorf("Ungültige Paketnamen müssen entfallen: %+v", got)
	}
}

// fakeAgent spielt apt und systemd vor und merkt sich alle Befehle.
type fakeAgent struct {
	*agent
	calls    []string
	versions map[string]string
	aptFail  bool
}

func newFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	f := &fakeAgent{versions: map[string]string{"caddy": "2.11.8", "libssl3t64": "3.5.1-1"}}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.agent = &agent{
		dir: dir, project: t.TempDir(), sleep: func(time.Duration) {}, now: time.Now,
		dialCaddy:    func() error { return nil },
		panelAlive:   func() error { return nil },
		latestGo:     func(context.Context) (string, error) { return "go1.99.0", nil },
		builtGo:      func() string { return "go1.27.3" },
		caddyStale:   func(context.Context) bool { return false },
		loadNetworks: func(string, []string) ([]addrRange, []addrRange, error) { return nil, nil, nil },
		run: func(_ context.Context, _ []string, name string, args ...string) (string, error) {
			line := name + " " + strings.Join(args, " ")
			f.calls = append(f.calls, line)
			switch {
			case name == "dpkg-query":
				if v := f.versions[args[len(args)-1]]; v != "" {
					return "ii |" + v, nil
				}
				return "", errors.New("nicht installiert")
			case name == "apt-get" && args[0] == "-s":
				return sampleSimulation, nil
			case name == "apt-get" && strings.Contains(line, "--allow-downgrades"):
				f.versions["caddy"] = "2.11.8"
				return "zurück", nil
			case name == "apt-get" && strings.Contains(line, "install --only-upgrade"), name == "apt-get" && strings.Contains(line, " upgrade "):
				if f.aptFail {
					return "dpkg kaputt", errors.New("exit 100")
				}
				if strings.Contains(line, "caddy") || strings.Contains(line, " upgrade ") {
					f.versions["caddy"] = "2.11.9"
				}
				return "fertig", nil
			case name == "systemctl" && args[0] == "is-active":
				return "active\n", nil
			}
			return "", nil
		},
	}
	return f
}

func (f *fakeAgent) called(sub string) bool {
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func TestAgentSecurityOnlyInstallsSecurity(t *testing.T) {
	f := newFakeAgent(t)
	f.execute(context.Background(), actionSecurity, triggerManual)
	s := f.loadStatus()
	if len(s.Runs) != 1 || !s.Runs[0].OK || len(s.Runs[0].Changes) != 2 {
		t.Fatalf("Lauf: %+v", s.Runs)
	}
	if s.Running != "" {
		t.Error("Status läuft noch")
	}
	var install string
	for _, c := range f.calls {
		if strings.Contains(c, "--only-upgrade") {
			install = c
		}
	}
	if !strings.Contains(install, "libssl3t64") || strings.Contains(install, "caddy") || strings.Contains(install, "base-files") {
		t.Errorf("Befehl: %s", install)
	}
	if !strings.Contains(install, "--force-confold") {
		t.Errorf("Konfigurationen müssen erhalten bleiben: %s", install)
	}
}

func TestAgentCaddyRollback(t *testing.T) {
	f := newFakeAgent(t)
	f.dialCaddy = func() error {
		if f.versions["caddy"] == "2.11.9" {
			return errors.New("Port zu")
		}
		return nil
	}
	f.execute(context.Background(), actionCaddy, triggerManual)
	r := f.loadStatus().Runs[0]
	if r.OK || !r.RolledBack || !strings.Contains(r.Error, "2.11.8") {
		t.Fatalf("Lauf: %+v", r)
	}
	if !f.called("--allow-downgrades install caddy=2.11.8") {
		t.Errorf("Kein Zurückrollen: %v", f.calls)
	}
}

func TestAgentCaddyUpdateOK(t *testing.T) {
	f := newFakeAgent(t)
	f.execute(context.Background(), actionCaddy, triggerManual)
	r := f.loadStatus().Runs[0]
	if !r.OK || r.RolledBack || f.called("--allow-downgrades") {
		t.Fatalf("Lauf: %+v %v", r, f.calls)
	}
}

func TestAgentPolicyAndSchedule(t *testing.T) {
	ctx := context.Background()
	write := func(f *fakeAgent, p AutoPolicy) {
		raw, _ := json.Marshal(p)
		if err := os.WriteFile(filepath.Join(f.requestDir(), "policy.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := newFakeAgent(t)
	write(f, AutoPolicy{OS: "off"})
	f.scheduled(ctx)
	if f.called("--only-upgrade") || f.called(" upgrade --with-new-pkgs") && f.called("-y -o") {
		t.Errorf("Aus heißt aus: %v", f.calls)
	}

	f = newFakeAgent(t)
	f.builtGo = func() string { return "go1.99.0" }
	write(f, AutoPolicy{OS: actionSecurity, Caddy: true, Panel: true})
	f.scheduled(ctx)
	if !f.called("--only-upgrade bsdutils") {
		t.Errorf("Sicherheitsupdates fehlen: %v", f.calls)
	}
	if !f.called("--only-upgrade caddy") {
		t.Errorf("Caddy fehlt: %v", f.calls)
	}
	if runs := f.loadStatus().Runs; len(runs) != 2 || runs[0].Trigger != triggerAuto {
		t.Errorf("Verlauf: %+v", runs)
	}

	// Ungültige oder fehlende Einstellungen fallen auf die sichere Vorgabe zurück.
	f = newFakeAgent(t)
	if err := os.WriteFile(filepath.Join(f.requestDir(), "policy.json"), []byte(`{"os":"; rm -rf /"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := f.loadPolicy(); p != defaultPolicy() {
		t.Errorf("Einstellung: %+v", p)
	}
}

func TestAgentRejectsBadRequests(t *testing.T) {
	ctx := context.Background()
	path := func(f *fakeAgent) string { return filepath.Join(f.requestDir(), "request") }

	f := newFakeAgent(t)
	if err := os.WriteFile(path(f), []byte("; rm -rf /"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.handleRequest(ctx)
	if len(f.calls) != 0 {
		t.Errorf("Unbekannter Auftrag darf nichts ausführen: %v", f.calls)
	}
	if _, err := os.Stat(path(f)); !os.IsNotExist(err) {
		t.Error("Auftrag muss entfernt werden, sonst läuft die Path-Unit endlos")
	}

	// Ein Symlink darf den Root-Dienst nicht zum Lesen fremder Dateien bringen.
	f = newFakeAgent(t)
	secret := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(secret, []byte(actionAll), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, path(f)); err != nil {
		t.Fatal(err)
	}
	f.handleRequest(ctx)
	if len(f.calls) != 0 {
		t.Errorf("Symlink wurde gefolgt: %v", f.calls)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error("Das Ziel des Symlinks darf nicht gelöscht werden")
	}

	f = newFakeAgent(t)
	if err := os.WriteFile(path(f), []byte(actionCheck+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.handleRequest(ctx)
	if s := f.loadStatus(); s.CheckedAt == 0 || len(s.Upgrades) != 6 {
		t.Errorf("Prüfung: %+v", s)
	}
	var panel Component
	for _, c := range f.loadStatus().Components {
		if c.Package == "pk95proxy" {
			panel = c
		}
	}
	if panel.Installed != "go1.27.3" || panel.Available != "go1.99.0" {
		t.Errorf("Panel: %+v", panel)
	}
}

func TestAgentPanelBuildFailureKeepsOldVersion(t *testing.T) {
	f := newFakeAgent(t)
	gomod := filepath.Join(f.project, "go.mod")
	if err := os.WriteFile(gomod, []byte("alt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.project, "go.sum"), []byte("alt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/usr/local/bin/pk95proxy"); err != nil {
		t.Skip("Installiertes Panel fehlt")
	}
	base := f.run
	f.run = func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		if name == "sh" {
			_ = os.WriteFile(gomod, []byte("neu"), 0o644)
			return "Tests fehlgeschlagen", errors.New("exit 1")
		}
		return base(ctx, env, name, args...)
	}
	f.execute(context.Background(), actionPanel, triggerManual)
	r := f.loadStatus().Runs[0]
	if r.OK || !strings.Contains(r.Error, "bisherige Version") {
		t.Fatalf("Lauf: %+v", r)
	}
	if raw, _ := os.ReadFile(gomod); string(raw) != "alt" {
		t.Errorf("go.mod nicht wiederhergestellt: %s", raw)
	}
}

func TestQueryOSV(t *testing.T) {
	a := testApp(t)
	var got struct {
		Queries []struct {
			Package struct{ Ecosystem, Name string } `json:"package"`
			Version string                           `json:"version"`
		} `json:"queries"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GO-1"}]},{}]}`)
	}))
	defer srv.Close()
	a.osvAPI = srv.URL
	vulns, err := a.queryOSV(context.Background(), "go1.27.3", []ModuleVersion{{"golang.org/x/crypto", "v0.58.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GO-1" || vulns[0].Module != "stdlib" {
		t.Errorf("%+v", vulns)
	}
	if got.Queries[0].Package.Name != "stdlib" || got.Queries[0].Version != "1.27.3" || got.Queries[1].Version != "0.58.0" {
		t.Errorf("Anfrage: %+v", got.Queries)
	}
}

// Die Caddy-Binary wird wie das Panel geprüft: hier mit der Testbinary als Ersatz, die ebenfalls
// Go-Version und Module mitbringt.
func TestCheckVulnsIncludesCaddy(t *testing.T) {
	a := testApp(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a.caddyBinary = exe
	a.caddyDeps = filepath.Join(t.TempDir(), "caddy-deps.txt")
	writeTestFile(t, a.caddyDeps, "net/http\ngithub.com/example/used\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var q struct{ Queries []json.RawMessage }
			_ = json.NewDecoder(r.Body).Decode(&q)
			res := make([]string, len(q.Queries))
			for i := range res {
				res[i] = `{}`
			}
			// stdlib: GO-1 trifft ein genutztes Paket, GO-2 nicht.
			res[0] = `{"vulns":[{"id":"GO-1"},{"id":"GO-2"}]}`
			fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(res, ","))
		case "/v1/vulns/GO-1":
			fmt.Fprint(w, `{"affected":[{"ecosystem_specific":{"imports":[{"path":"net/http"}]}}]}`)
		case "/v1/vulns/GO-2":
			fmt.Fprint(w, `{"affected":[{"ecosystem_specific":{"imports":[{"path":"github.com/example/unused"}]}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a.osvAPI = srv.URL

	a.checkVulns(context.Background())
	report := a.loadVulnReport()
	if !report.CaddyChecked || report.CaddyError != "" {
		t.Fatalf("Caddy nicht geprüft: %+v", report)
	}
	var caddy, panel []string
	for _, v := range report.Vulns {
		switch v.Component {
		case componentCaddy:
			caddy = append(caddy, v.ID+" "+v.Module)
		case componentPanel:
			panel = append(panel, v.ID)
		default:
			t.Errorf("ohne Komponente: %+v", v)
		}
	}
	if strings.Join(caddy, ",") != "GO-1 stdlib" {
		t.Errorf("Caddy: %v (GO-2 betrifft kein eingebundenes Paket)", caddy)
	}
	if len(panel) == 0 {
		t.Error("Panel nicht mehr geprüft")
	}

	// Ohne Binary (Entwicklung) bleibt der Bericht ohne Caddy, ohne Fehler.
	a.caddyBinary = filepath.Join(t.TempDir(), "fehlt")
	a.checkVulns(context.Background())
	if r := a.loadVulnReport(); r.CaddyChecked || r.CaddyError != "" {
		t.Errorf("ohne Caddy: %+v", r)
	}
}

// Caddy wird ohne den ACME-Server gebaut (go-jose v3 ohne Fix, siehe deploy/caddy/main.go). Das
// Panel erzeugt nie einen acme_server-Handler.
func TestCaddyBuildWithoutACMEServer(t *testing.T) {
	raw, err := os.ReadFile("deploy/caddy/main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{`"github.com/caddyserver/caddy/v2/modules/standard"`, `"github.com/caddyserver/caddy/v2/modules/caddypki/acmeserver"`,
		`"github.com/caddyserver/caddy/v2/modules/caddypki"`} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("deploy/caddy/main.go bindet %s ein", banned)
		}
	}
	for _, needed := range []string{"modules/caddyhttp/standard", "modules/caddytls", "coraza-caddy"} {
		if !strings.Contains(string(raw), needed) {
			t.Errorf("deploy/caddy/main.go: %s fehlt", needed)
		}
	}
	src, err := os.ReadFile("caddy.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, unused := range []string{"acme_server", `"pki":`, `"module": "internal"`} {
		if strings.Contains(string(src), unused) {
			t.Errorf("caddy.go nutzt %s", unused)
		}
	}
	// go-jose v3 ist nicht mehr im Caddy-Build.
	mod, err := os.ReadFile("deploy/caddy/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "go-jose/go-jose/v3") {
		t.Error("deploy/caddy/go.mod enthält go-jose v3")
	}
}

// OSV führt eine Schwachstelle oft doppelt: in der Go-Datenbank (GO-…) und als GitHub Advisory
// (GHSA-…), verbunden über "aliases". Pro Modul zählt sie einmal, unter der GO-ID.
func TestGroupVulns(t *testing.T) {
	used := map[string]bool{"net/http": true}
	details := map[string]vulnDetail{
		"GHSA-aaaa": {aliases: []string{"CVE-2026-1"}},
		"GO-1":      {imports: []string{"net/http"}, aliases: []string{"GHSA-aaaa", "CVE-2026-1"}},
		// Nur über den gemeinsamen CVE verbunden; die GO-ID sagt: kein genutztes Paket.
		"GHSA-bbbb": {aliases: []string{"CVE-2026-2"}},
		"GO-2":      {imports: []string{"crypto/x509"}, aliases: []string{"CVE-2026-2"}},
		// Ohne Gegenstück und ohne Paketangaben: zählt im Zweifel.
		"GHSA-cccc": {},
	}
	got := []string{}
	for _, g := range groupVulns([]string{"GHSA-aaaa", "GO-1", "GHSA-bbbb", "GO-2", "GHSA-cccc"}, details, used) {
		got = append(got, fmt.Sprintf("%s%v:%v", g.id, g.aliases, g.affects))
	}
	want := "GO-1[CVE-2026-1 GHSA-aaaa]:true GO-2[CVE-2026-2 GHSA-bbbb]:false GHSA-cccc[]:true"
	if strings.Join(got, " ") != want {
		t.Errorf("Gruppen:\n%s\nerwartet\n%s", strings.Join(got, " "), want)
	}
}

func TestQueryOSVMergesAliases(t *testing.T) {
	a := testApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			fmt.Fprint(w, `{"results":[{},{"vulns":[{"id":"GHSA-mgcc-cww5-fp2q"},{"id":"GO-2026-6810"}]}]}`)
		case "/v1/vulns/GO-2026-6810":
			fmt.Fprint(w, `{"aliases":["GHSA-mgcc-cww5-fp2q"],"affected":[{"ecosystem_specific":{"imports":[{"path":"github.com/go-jose/go-jose/v3"}]}}]}`)
		case "/v1/vulns/GHSA-mgcc-cww5-fp2q":
			fmt.Fprint(w, `{"aliases":["GO-2026-6810"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a.osvAPI = srv.URL
	vulns, err := a.queryOSVFor(context.Background(), componentCaddy, "go1.26.12",
		[]ModuleVersion{{"github.com/go-jose/go-jose/v3", "v3.0.5"}}, map[string]bool{"github.com/go-jose/go-jose/v3": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GO-2026-6810" || strings.Join(vulns[0].Aliases, ",") != "GHSA-mgcc-cww5-fp2q" {
		t.Errorf("%+v", vulns)
	}
}

// GHSA-fjhj-hvgg-j937: Der fehlerhafte Code steckte nur bis 1.2.0 in otlptrace. Die Datenbank kennt
// dort keine reparierte Version, OSV meldet darum auch 1.48.0.
func TestQueryOSVLastKnownAffected(t *testing.T) {
	const mod = "go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	entry := func(name, last string) string {
		return fmt.Sprintf(`{"package":{"name":%q},"database_specific":{"last_known_affected_version_range":%q}}`, name, last)
	}
	for _, c := range []struct {
		name, version, affected string
		want                    int
	}{
		{"neuer als der letzte betroffene Stand", "v1.48.0", entry(mod+"/otlptracehttp", "") + "," + entry(mod, "< 1.3.0"), 0},
		{"genau die Grenze", "v1.3.0", entry(mod, "< 1.3.0"), 0},
		{"betroffen", "v1.2.0", entry(mod, "< 1.3.0"), 1},
		{"Grenze gehört dazu", "v1.3.0", entry(mod, "<= 1.3.0"), 1},
		{"ohne Angabe", "v1.48.0", entry(mod, ""), 1},
		{"Angabe nur für ein anderes Modul", "v1.48.0", entry(mod+"/otlptracehttp", "< 1.3.0"), 1},
		{"zweiter Eintrag ohne Angabe", "v1.48.0", entry(mod, "< 1.3.0") + "," + entry(mod, ""), 1},
		{"unlesbare Angabe", "v1.48.0", entry(mod, ">= 1.0.0, < 1.3.0"), 1},
		{"Vorabversion", "v1.48.0-rc.1", entry(mod, "< 1.3.0"), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := testApp(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/querybatch" {
					fmt.Fprint(w, `{"results":[{},{"vulns":[{"id":"GHSA-fjhj-hvgg-j937"}]}]}`)
					return
				}
				fmt.Fprintf(w, `{"aliases":["CVE-2026-162186"],"affected":[%s]}`, c.affected)
			}))
			defer srv.Close()
			a.osvAPI = srv.URL
			vulns, err := a.queryOSVFor(context.Background(), componentCaddy, "go1.26.12", []ModuleVersion{{mod, c.version}}, map[string]bool{mod: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(vulns) != c.want {
				t.Errorf("%d Funde, erwartet %d: %+v", len(vulns), c.want, vulns)
			}
		})
	}
}

func TestVulnNotifyKey(t *testing.T) {
	for _, c := range []struct {
		v    Vuln
		want string
	}{
		{Vuln{ID: "GO-1"}, "GO-1"},
		{Vuln{ID: "GO-1", Component: componentPanel}, "GO-1"},
		{Vuln{ID: "GO-1", Component: componentCaddy}, "caddy:GO-1"},
	} {
		if got := c.v.notifyKey(); got != c.want {
			t.Errorf("%+v: %s", c.v, got)
		}
	}
	msg := composeVulnMessage([]Vuln{{ID: "GO-1", Module: "stdlib", Version: "1.26.12", Component: componentCaddy}})
	if !strings.Contains(msg.Text, "GO-1 in Caddy: stdlib 1.26.12") {
		t.Errorf("Meldung: %s", msg.Text)
	}
}

func TestUpdateRequestsAndNotifications(t *testing.T) {
	a, f, _ := notifyApp(t)
	a.cfg.AgentDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(a.cfg.AgentDir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	do := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.handleUpdateRequest(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), "admin")
		return w
	}
	if w := do(`{"action":"rm -rf /"}`); w.Code != http.StatusBadRequest {
		t.Errorf("Unbekannter Auftrag: %d", w.Code)
	}
	if w := do(`{"action":"security"}`); w.Code != http.StatusAccepted {
		t.Errorf("Auftrag: %d %s", w.Code, w.Body)
	}
	raw, err := os.ReadFile(a.requestPath())
	if err != nil || strings.TrimSpace(string(raw)) != "security" {
		t.Errorf("Auftragsdatei: %q %v", raw, err)
	}
	if w := do(`{"action":"all"}`); w.Code != http.StatusConflict {
		t.Errorf("Zweiter Auftrag: %d", w.Code)
	}
	os.Remove(a.requestPath())

	w := httptest.NewRecorder()
	a.handlePutPolicy(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"os":"beliebig","caddy":true,"panel":true}`)), "admin")
	if w.Code != http.StatusBadRequest {
		t.Errorf("Ungültige Einstellung: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.handlePutPolicy(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"os":"off","caddy":false,"panel":true}`)), "admin")
	if w.Code != http.StatusOK || a.readPolicy() != (AutoPolicy{OS: "off", Panel: true}) {
		t.Errorf("Einstellung: %d %+v", w.Code, a.readPolicy())
	}

	writeStatus := func(runs ...AgentRun) {
		raw, _ := json.Marshal(AgentStatus{Runs: runs})
		if err := os.WriteFile(filepath.Join(a.cfg.AgentDir, "status.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	enableTelegram(t, a)
	old := AgentRun{ID: 1, Action: actionCaddy, Trigger: triggerAuto, OK: true}
	writeStatus(old)
	a.notifyUpdates(context.Background())
	if len(f.texts) != 0 {
		t.Fatalf("Alte Läufe dürfen beim ersten Start nicht gemeldet werden: %v", f.texts)
	}
	manual := AgentRun{ID: 2, Action: actionCaddy, Trigger: triggerManual, OK: true}
	auto := AgentRun{ID: 3, Action: actionSecurity, Trigger: triggerAuto, OK: true, Changes: []Upgrade{{Package: "openssl", From: "1", To: "2"}}}
	failed := AgentRun{ID: 4, Action: actionPanel, Trigger: triggerManual, Error: "kaputt"}
	writeStatus(failed, auto, manual, old)
	a.notifyUpdates(context.Background())
	if len(f.texts) != 2 || !strings.Contains(f.texts[0], "openssl: 1 → 2") || !strings.Contains(f.texts[1], "kaputt") {
		t.Fatalf("Meldungen: %v", f.texts)
	}
	f.texts = nil
	a.notifyUpdates(context.Background())
	if len(f.texts) != 0 {
		t.Errorf("Doppelt gemeldet: %v", f.texts)
	}

	// Schwachstellen: nur neue, und die vorhandenen nicht beim ersten Durchlauf.
	save := func(ids ...string) {
		vulns := []Vuln{}
		for _, id := range ids {
			vulns = append(vulns, Vuln{Module: "stdlib", Version: "1", ID: id})
		}
		raw, _ := json.Marshal(VulnReport{CheckedAt: 1, Vulns: vulns})
		if err := setSetting(a.db.sql, "vuln_report", string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	save("GO-1")
	a.notifyUpdates(context.Background())
	if len(f.texts) != 0 {
		t.Errorf("Bestand gemeldet: %v", f.texts)
	}
	save("GO-1", "GO-2")
	a.notifyUpdates(context.Background())
	if len(f.texts) != 1 || !strings.Contains(f.texts[0], "GO-2") || strings.Contains(f.texts[0], "GO-1") {
		t.Errorf("Neue Schwachstelle: %v", f.texts)
	}

	// Dieselbe ID zusätzlich in Caddy ist neu, die bekannte im Panel nicht.
	f.texts = nil
	raw, _ = json.Marshal(VulnReport{CheckedAt: 2, Vulns: []Vuln{
		{Module: "stdlib", Version: "1", ID: "GO-1"},
		{Module: "stdlib", Version: "1", ID: "GO-2", Component: componentPanel},
		{Module: "stdlib", Version: "1", ID: "GO-1", Component: componentCaddy},
	}})
	if err := setSetting(a.db.sql, "vuln_report", string(raw)); err != nil {
		t.Fatal(err)
	}
	a.notifyUpdates(context.Background())
	if len(f.texts) != 1 || !strings.Contains(f.texts[0], "GO-1 in Caddy:") || strings.Contains(f.texts[0], "GO-2") {
		t.Errorf("Caddy: %v", f.texts)
	}

	// Bisher einzeln gemeldet: GHSA-x in Caddy. Jetzt zusammengefasst unter GO-3 mit Alias GHSA-x:
	// nichts Neues. Ein weiterer Alias kommt in den Bestand, ohne Meldung.
	f.texts = nil
	saveReport := func(vulns ...Vuln) {
		t.Helper()
		raw, _ := json.Marshal(VulnReport{CheckedAt: 3, Vulns: vulns})
		if err := setSetting(a.db.sql, "vuln_report", string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	saveReport(Vuln{Module: "m", Version: "1", ID: "GO-1"}, Vuln{Module: "m", Version: "1", ID: "GHSA-x", Component: componentCaddy})
	a.notifyUpdates(context.Background())
	f.texts = nil
	saveReport(Vuln{Module: "m", Version: "1", ID: "GO-1"}, Vuln{Module: "m", Version: "1", ID: "GO-3", Component: componentCaddy, Aliases: []string{"CVE-3", "GHSA-x"}})
	a.notifyUpdates(context.Background())
	if len(f.texts) != 0 {
		t.Errorf("Zusammenfassen nach Aliasen meldet neu: %v", f.texts)
	}
	// Danach reicht auch die GO-ID allein.
	saveReport(Vuln{Module: "m", Version: "1", ID: "GO-1"}, Vuln{Module: "m", Version: "1", ID: "GO-3", Component: componentCaddy})
	a.notifyUpdates(context.Background())
	if len(f.texts) != 0 {
		t.Errorf("GO-ID nach dem Zusammenfassen: %v", f.texts)
	}
}

func mustRange(t *testing.T, cidr string) addrRange {
	t.Helper()
	return prefixRange(netip.MustParsePrefix(cidr))
}

func TestFirewallRanges(t *testing.T) {
	r := mustRange(t, "1.2.3.0/24")
	if r.from.String() != "1.2.3.0" || r.to.String() != "1.2.3.255" {
		t.Errorf("Bereich: %v", r)
	}
	r6 := mustRange(t, "2001:db8::/32")
	if r6.to.String() != "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Errorf("IPv6: %v", r6)
	}
	merged := mergeRanges([]addrRange{mustRange(t, "1.2.4.0/24"), mustRange(t, "9.9.9.0/24"), mustRange(t, "1.2.3.0/24"), mustRange(t, "1.2.3.128/25")})
	if len(merged) != 2 || merged[0].from.String() != "1.2.3.0" || merged[0].to.String() != "1.2.4.255" {
		t.Errorf("Zusammenfassen: %v", merged)
	}
	top := mergeRanges([]addrRange{mustRange(t, "255.255.255.0/24"), mustRange(t, "255.255.255.128/25")})
	if len(top) != 1 {
		t.Errorf("Ende des Adressraums: %v", top)
	}
}

func TestFirewallNeverBlocksPrivateNetworks(t *testing.T) {
	for _, cidr := range []string{"192.168.10.0/24", "192.168.29.0/24", "172.16.5.0/24", "127.0.0.0/8", "fc00::/7", "fe80::/64", "0.0.0.0/0", "::/0", "10.0.0.0/7"} {
		if blockable(netip.MustParsePrefix(cidr)) {
			t.Errorf("%s darf nie gesperrt werden", cidr)
		}
	}
	for _, cidr := range []string{"1.2.3.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if !blockable(netip.MustParsePrefix(cidr)) {
			t.Errorf("%s müsste sperrbar sein", cidr)
		}
	}
}

func TestFirewallRules(t *testing.T) {
	rules := buildFirewallRules(geoModeBlock, []addrRange{mustRange(t, "1.2.3.0/24")}, nil)
	for _, want := range []string{"delete table inet pk95proxy_geo", "1.2.3.0-1.2.3.255", "tcp dport 443", "udp dport 443", "ct state established,related accept", "policy accept"} {
		if !strings.Contains(rules, want) {
			t.Errorf("%q fehlt in:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "dport 80") {
		t.Error("Port 80 muss für Let's Encrypt offen bleiben")
	}
	empty := buildFirewallRules(geoModeBlock, nil, nil)
	if strings.Contains(empty, "chain") || !strings.Contains(empty, "delete table") {
		t.Errorf("Ohne Länder nur löschen: %s", empty)
	}
	if _, err := normalizeCountries([]string{"de", "DE", "at"}); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"DEU", "D", "1A", "; drop", "D\nE"} {
		if _, err := normalizeCountries([]string{bad}); err == nil {
			t.Errorf("%q müsste abgelehnt werden", bad)
		}
	}
}

func TestAgentFirewallFlow(t *testing.T) {
	f := newFakeAgent(t)
	var gotCountries []string
	f.loadNetworks = func(_ string, c []string) ([]addrRange, []addrRange, error) {
		gotCountries = c
		return []addrRange{mustRange(t, "1.2.3.0/24")}, nil, nil
	}
	path := filepath.Join(f.requestDir(), "geoblock.json")

	// Manipulierte Datei: nichts laden, die Tabelle wird geleert.
	if err := os.WriteFile(path, []byte(`{"countries":["CN","; rm -rf /"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.execute(context.Background(), actionFirewall, triggerManual)
	if len(gotCountries) != 0 {
		t.Errorf("Ungültige Liste verwendet: %v", gotCountries)
	}

	if err := os.WriteFile(path, []byte(`{"countries":["CN","RU"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.execute(context.Background(), actionFirewall, triggerManual)
	s := f.loadStatus()
	if s.Firewall.Networks != 1 || len(s.Firewall.Countries) != 2 || s.Firewall.Error != "" {
		t.Errorf("Status: %+v", s.Firewall)
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, "firewall.nft"))
	if err != nil || !strings.Contains(string(raw), "1.2.3.0-1.2.3.255") {
		t.Errorf("Regelwerk: %s %v", raw, err)
	}
	if !f.called("nft -f") {
		t.Errorf("nft nicht aufgerufen: %v", f.calls)
	}
}

func TestGeoBlockDisablesTLSALPN(t *testing.T) {
	hosts := []Host{{ID: 1, Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "1.1.1.1", UpstreamPort: 80, Enabled: true}}
	off, _ := BuildCaddyConfig(hosts, Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}, "/tmp/a")
	if strings.Contains(string(off), "tls-alpn") {
		t.Error("Ohne Sperre bleibt alles beim Standard")
	}
	on, _ := BuildCaddyConfig(hosts, Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404, GeoCountries: []string{"US"}}, "/tmp/a")
	if !strings.Contains(string(on), "tls-alpn") || !strings.Contains(string(on), `"a.example.de"`) {
		t.Errorf("Mit Sperre nur Port 80: %s", on)
	}
}

func TestAffectsUsedPackages(t *testing.T) {
	used := map[string]bool{"golang.org/x/crypto/bcrypt": true, "crypto/tls": true}
	if affectsUsedPackages([]string{"golang.org/x/crypto/openpgp"}, used) {
		t.Error("Nicht genutztes Paket ist kein Treffer")
	}
	if !affectsUsedPackages([]string{"crypto/tls", "net/http"}, used) {
		t.Error("Genutztes Paket ist ein Treffer")
	}
	if !affectsUsedPackages(nil, used) {
		t.Error("Ohne Angabe im Zweifel betroffen")
	}
}

// --- Sicherheit: IP-Sperre, Freigabeliste, Header ------------------------

func guardRow(ip, host, path string, status int, ts int64) RequestRow {
	return RequestRow{IP: ip, Host: host, Path: path, Status: status, TS: ts, Method: "GET", Country: "US"}
}

func testDetector() *detector {
	return newDetector(defaultGuardConfig(), map[string]bool{"app.example.de": true}, parsePrefixes([]string{"198.51.100.0/24"}), nil)
}

func feedAll(d *detector, rows ...RequestRow) []banDecision {
	out := []banDecision{}
	for _, r := range rows {
		if dec := d.feed(r); dec != nil {
			out = append(out, *dec)
		}
	}
	return out
}

func TestGuardScanPaths(t *testing.T) {
	d := testDetector()
	got := feedAll(d,
		guardRow("203.0.113.9", "app.example.de", "/.env", 200, 1000),
		guardRow("203.0.113.9", "app.example.de", "/.env", 200, 1001),
		guardRow("203.0.113.9", "app.example.de", "/.git/config", 404, 1002),
	)
	if len(got) != 0 {
		t.Fatalf("Zwei verschiedene Pfade reichen nicht: %+v", got)
	}
	got = feedAll(d, guardRow("203.0.113.9", "app.example.de", "/phpinfo.php", 200, 1003))
	if len(got) != 1 || got[0].Key != "203.0.113.9" || got[0].Reason != banReasonScan {
		t.Fatalf("Scan nicht erkannt: %+v", got)
	}
	if again := feedAll(d, guardRow("203.0.113.9", "app.example.de", "/.aws/credentials", 404, 1004)); len(again) != 0 {
		t.Errorf("Doppelt gesperrt: %+v", again)
	}
}

func TestGuardLegitimatePathsStayOpen(t *testing.T) {
	d := testDetector()
	rows := []RequestRow{}
	// WordPress und CGI-Oberflächen gibt es wirklich, solange der Server sie ausliefert.
	for i, p := range []string{"/wp-login.php", "/wp-admin/", "/cgi-bin/nut/upsstats.cgi", "/xmlrpc.php", "/.well-known/acme-challenge/a", "/.well-known/acme-challenge/b", "/.well-known/acme-challenge/.env"} {
		rows = append(rows, guardRow("203.0.113.1", "app.example.de", p, 200, int64(1000+i)))
	}
	if got := feedAll(d, rows...); len(got) != 0 {
		t.Errorf("Echte Anwendung gesperrt: %+v", got)
	}
	// Fehlt WordPress, ist die Suche danach ein Scan.
	got := feedAll(d,
		guardRow("203.0.113.2", "app.example.de", "/wp-login.php", 404, 1000),
		guardRow("203.0.113.2", "app.example.de", "/wp-admin/", 404, 1001),
		guardRow("203.0.113.2", "app.example.de", "/xmlrpc.php", 404, 1002))
	if len(got) != 1 {
		t.Errorf("Suche nach WordPress nicht erkannt: %+v", got)
	}
}

func TestGuardRatioProtectsRealUsers(t *testing.T) {
	d := testDetector()
	ts := int64(1000)
	var got []banDecision
	// Jemand stöbert durch eine Mediathek, 40 Vorschaubilder fehlen.
	for i := 0; i < 100; i++ {
		ts++
		got = append(got, feedAll(d, guardRow("203.0.113.3", "app.example.de", fmt.Sprintf("/ok/%d", i), 200, ts))...)
		if i < 40 {
			got = append(got, feedAll(d, guardRow("203.0.113.3", "app.example.de", fmt.Sprintf("/thumb/%d", i), 404, ts))...)
		}
	}
	if len(got) != 0 {
		t.Errorf("Normale Nutzung gesperrt: %+v", got)
	}
	for i := 0; i < 40 && len(got) == 0; i++ {
		ts++
		got = feedAll(d, guardRow("203.0.113.4", "app.example.de", fmt.Sprintf("/x/%d", i), 404, ts))
	}
	if len(got) != 1 || got[0].Reason != banReasonNotFound {
		t.Errorf("404-Serie nicht erkannt: %+v", got)
	}
}

func TestGuardAuthAndLogin(t *testing.T) {
	d := testDetector()
	var got []banDecision
	for i := 0; i < 40 && len(got) == 0; i++ {
		r := guardRow("203.0.113.5", "app.example.de", "/identity/connect/token", 400, int64(1000+i))
		r.Method = "POST"
		got = feedAll(d, r)
	}
	if len(got) != 1 || got[0].Reason != banReasonAuth {
		t.Errorf("Passwort-Raten nicht erkannt: %+v", got)
	}
	// Dieselbe Antwort auf einem GET außerhalb der Anmeldung ist nur eine kaputte Anfrage.
	for i := 0; i < 100; i++ {
		if bad := feedAll(d, guardRow("203.0.113.6", "app.example.de", "/api/items", 400, int64(1000+i))); len(bad) != 0 {
			t.Fatalf("Falsch erkannt: %+v", bad)
		}
	}
}

func TestGuardUnknownHosts(t *testing.T) {
	d := testDetector()
	var got []banDecision
	for i, h := range []string{"a.example.de", "b.example.de", "c.example.de", "d.example.de", "e.example.de"} {
		got = feedAll(d, guardRow("203.0.113.7", h, "/", 404, int64(1000+i)))
	}
	if len(got) != 1 || got[0].Reason != banReasonUnknown {
		t.Errorf("Subdomain-Suche nicht erkannt: %+v", got)
	}
}

func TestGuardNeverBansProtectedAddresses(t *testing.T) {
	for _, ip := range []string{"192.168.10.1", "192.168.1.5", "127.0.0.1", "100.64.1.1", "fe80::1", "fd00::1", "::1", "198.51.100.7", "kein-ip"} {
		d := testDetector()
		got := feedAll(d,
			guardRow(ip, "app.example.de", "/.env", 200, 1000),
			guardRow(ip, "app.example.de", "/.git/config", 200, 1001),
			guardRow(ip, "app.example.de", "/phpinfo.php", 200, 1002))
		if len(got) != 0 {
			t.Errorf("%s darf nie gesperrt werden: %+v", ip, got)
		}
	}
}

func TestGuardWindowAndIPv6(t *testing.T) {
	d := testDetector()
	gap := int64(11 * 60_000)
	got := feedAll(d,
		guardRow("203.0.113.8", "app.example.de", "/.env", 200, 1000),
		guardRow("203.0.113.8", "app.example.de", "/.git/config", 200, 1000+gap),
		guardRow("203.0.113.8", "app.example.de", "/phpinfo.php", 200, 1000+2*gap))
	if len(got) != 0 {
		t.Errorf("Über mehrere Fenster verteilt: %+v", got)
	}
	// IPv6: Wechsel innerhalb des /64 hilft nicht.
	got = feedAll(d,
		guardRow("2001:db8:1:2::a", "app.example.de", "/.env", 200, 1000),
		guardRow("2001:db8:1:2::b", "app.example.de", "/.git/config", 200, 1001),
		guardRow("2001:db8:1:2::c", "app.example.de", "/phpinfo.php", 200, 1002))
	if len(got) != 1 || got[0].Key != "2001:db8:1:2::/64" {
		t.Errorf("IPv6-Netz nicht erkannt: %+v", got)
	}
}

func TestBanEscalationAndExpiry(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	dec := []banDecision{{Key: "203.0.113.9", Reason: banReasonScan}}
	if n, err := a.db.saveBans(dec, 24, banSourceAuto, now); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if n, _ := a.db.saveBans(dec, 24, banSourceAuto, now.Add(time.Hour)); n != 0 {
		t.Error("Aktive Sperre darf nicht neu beginnen")
	}
	want := map[int]time.Duration{1: 24 * time.Hour, 2: 7 * 24 * time.Hour, 3: 30 * 24 * time.Hour, 4: 30 * 24 * time.Hour}
	at := now
	for strikes := 1; strikes <= 4; strikes++ {
		bans, err := a.db.activeBans(at, 0)
		if err != nil || len(bans) != 1 || bans[0].Strikes != strikes {
			t.Fatalf("Stufe %d: %+v %v", strikes, bans, err)
		}
		if got := time.UnixMilli(bans[0].ExpiresAt).Sub(at).Round(time.Hour); got != want[strikes] {
			t.Errorf("Stufe %d: %v statt %v", strikes, got, want[strikes])
		}
		at = time.UnixMilli(bans[0].ExpiresAt).Add(time.Second)
		if bans, _ := a.db.activeBans(at, 0); len(bans) != 0 {
			t.Errorf("Abgelaufene Sperre noch aktiv: %+v", bans)
		}
		if _, err := a.db.saveBans(dec, 24, banSourceAuto, at); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseBanFileRejectsDangerousEntries(t *testing.T) {
	now := time.Now()
	raw := fmt.Sprintf(`{"bans":[
		{"ip":"203.0.113.9","expires":%d},
		{"ip":"203.0.113.10","expires":0},
		{"ip":"203.0.113.11","expires":1},
		{"ip":"2001:db8:1:2::/64","expires":0},
		{"ip":"10.0.0.1","expires":0},
		{"ip":"192.168.0.0/16","expires":0},
		{"ip":"0.0.0.0/0","expires":0},
		{"ip":"::/0","expires":0},
		{"ip":"127.0.0.1","expires":0},
		{"ip":"1.2.3.4; flush ruleset","expires":0},
		{"ip":"1.2.3.4 }\nflush ruleset","expires":0}
	]}`, now.Add(time.Hour).UnixMilli())
	v4, v6, count, err := parseBanFile([]byte(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 || len(v6) != 1 {
		t.Errorf("Anzahl %d, v6 %d", count, len(v6))
	}
	rules := buildBanRules(v4, v6)
	for _, bad := range []string{"10.0.0.1", "192.168.", "127.0.0.1", "0.0.0.0", "203.0.113.11", "flush ruleset"} {
		if strings.Contains(rules, bad) {
			t.Errorf("%q gehört nicht ins Regelwerk:\n%s", bad, rules)
		}
	}
	for _, want := range []string{"203.0.113.9-203.0.113.10", "2001:db8:1:2::-2001:db8:1:2:ffff:ffff:ffff:ffff", "tcp dport { 80, 443 }", "flush set inet pk95proxy_bans banned4"} {
		if !strings.Contains(rules, want) {
			t.Errorf("%q fehlt:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "ct state") {
		t.Error("Laufende Verbindungen gesperrter Adressen dürfen nicht weiterlaufen")
	}
	if _, _, _, err := parseBanFile([]byte("kein json"), now); err == nil {
		t.Error("Defekte Datei müsste scheitern")
	}
}

func TestAgentBansFlow(t *testing.T) {
	f := newFakeAgent(t)
	path := filepath.Join(f.requestDir(), banDataName)
	marker := filepath.Join(f.requestDir(), banRequestName)
	if err := os.WriteFile(marker, []byte("bans\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"bans":[{"ip":"203.0.113.9","expires":0}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.runBans(context.Background())
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("Auftrag wurde nicht entfernt, die Path-Unit würde endlos laufen")
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, "bans.nft"))
	if err != nil || !strings.Contains(string(raw), "203.0.113.9") {
		t.Errorf("Regelwerk: %s %v", raw, err)
	}
	var st BanStatus
	rawStatus, err := os.ReadFile(filepath.Join(f.dir, banStatusName))
	if err != nil || json.Unmarshal(rawStatus, &st) != nil || st.Count != 1 || st.Error != "" {
		t.Errorf("Status: %s %v", rawStatus, err)
	}
	// Defekte Datei: nft wird nicht aufgerufen, die alten Regeln bleiben.
	f.calls = nil
	if err := os.WriteFile(path, []byte("defekt"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.runBans(context.Background())
	if f.called("nft -f") {
		t.Error("Defekte Liste darf nicht geladen werden")
	}
	// Ein Symlink wird nicht gelesen.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	f.runBans(context.Background())
	if f.called("nft -f") {
		t.Error("Symlink darf nicht geladen werden")
	}
}

func TestPublishBansAndAPI(t *testing.T) {
	a := testApp(t)
	a.cfg.AgentDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(a.cfg.AgentDir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(a.cfg.AgentDir, "request", banRequestName)
	do := func(method, target, body string, fn authedHandler) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequest(method, target, strings.NewReader(body)), "admin")
		return w
	}
	for _, bad := range []string{"10.0.0.1", "0.0.0.0/0", "::/0", "1.0.0.0/4", "kein", ""} {
		if w := do(http.MethodPost, "/", fmt.Sprintf(`{"ip":%q,"hours":24}`, bad), a.handleAddBan); w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
	if w := do(http.MethodPost, "/", `{"ip":"203.0.113.9","hours":0}`, a.handleAddBan); w.Code != http.StatusCreated {
		t.Fatalf("Sperren: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("Agent nicht angestoßen")
	}
	raw, _ := os.ReadFile(filepath.Join(a.cfg.AgentDir, "request", banDataName))
	if !strings.Contains(string(raw), `"203.0.113.9"`) {
		t.Errorf("Liste: %s", raw)
	}
	// Unveränderte Liste stößt nichts an.
	os.Remove(marker)
	if err := a.publishBans(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("Unveränderte Liste darf den Agenten nicht anstoßen")
	}
	// Aufheben mit "Nie sperren": Adresse lässt sich danach nicht mehr sperren.
	if w := do(http.MethodDelete, "/?ip=203.0.113.9&exempt=1", "", a.handleDeleteBan); w.Code != http.StatusOK {
		t.Fatalf("Aufheben: %d %s", w.Code, w.Body)
	}
	if bans, _ := a.db.activeBans(time.Now(), 0); len(bans) != 0 {
		t.Errorf("Sperre noch aktiv: %+v", bans)
	}
	if w := do(http.MethodPost, "/", `{"ip":"203.0.113.9","hours":1}`, a.handleAddBan); w.Code != http.StatusBadRequest {
		t.Errorf("Ausnahme gesperrt: %d", w.Code)
	}
	if w := do(http.MethodPut, "/", `{"enabled":true,"window_minutes":0,"scan_hits":3,"not_found":30,"auth_fails":30,"unknown_hosts":5,"ban_hours":24,"exempt":[],"notify":false}`, a.handlePutGuard); w.Code != http.StatusBadRequest {
		t.Errorf("Zeitfenster 0: %d", w.Code)
	}
	if w := do(http.MethodPut, "/", `{"enabled":true,"window_minutes":10,"scan_hits":0,"not_found":30,"auth_fails":30,"unknown_hosts":5,"ban_hours":24,"exempt":["kein"],"notify":false}`, a.handlePutGuard); w.Code != http.StatusBadRequest {
		t.Errorf("Ungültige Ausnahme: %d", w.Code)
	}
}

func TestGuardObserveEndToEnd(t *testing.T) {
	a := testApp(t)
	a.cfg.AgentDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(a.cfg.AgentDir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	// Alte Zeilen aus erneutem Einlesen lösen nichts aus.
	old := now - int64(2*time.Hour/time.Millisecond)
	a.guardObserve(context.Background(), []RequestRow{
		guardRow("203.0.113.1", "x", "/.env", 200, old), guardRow("203.0.113.1", "x", "/.git/config", 200, old), guardRow("203.0.113.1", "x", "/phpinfo.php", 200, old),
	})
	if bans, _ := a.db.activeBans(time.Now(), 0); len(bans) != 0 {
		t.Errorf("Alte Zeilen gesperrt: %+v", bans)
	}
	a.guardObserve(context.Background(), []RequestRow{
		guardRow("203.0.113.2", "x", "/.env", 200, now), guardRow("203.0.113.2", "x", "/.git/config", 200, now), guardRow("203.0.113.2", "x", "/phpinfo.php", 200, now),
	})
	bans, err := a.db.activeBans(time.Now(), 0)
	if err != nil || len(bans) != 1 || bans[0].IP != "203.0.113.2" {
		t.Fatalf("%+v %v", bans, err)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.AgentDir, "request", banRequestName)); err != nil {
		t.Error("Agent nicht angestoßen")
	}
	// Ausgeschaltet: keine neue Sperre.
	raw, _ := json.Marshal(GuardConfig{Enabled: false, WindowMinutes: 10, ScanHits: 3, BanHours: 24})
	if err := setSetting(a.db.sql, "guard_config", string(raw)); err != nil {
		t.Fatal(err)
	}
	a.resetGuard()
	a.guardObserve(context.Background(), []RequestRow{
		guardRow("203.0.113.3", "x", "/.env", 200, now), guardRow("203.0.113.3", "x", "/.git/config", 200, now), guardRow("203.0.113.3", "x", "/phpinfo.php", 200, now),
	})
	if bans, _ := a.db.activeBans(time.Now(), 0); len(bans) != 1 {
		t.Errorf("Ausgeschaltet trotzdem gesperrt: %+v", bans)
	}
}

func TestGeoAllowMode(t *testing.T) {
	rules := buildFirewallRules(geoModeAllow, []addrRange{mustRange(t, "1.2.3.0/24")}, nil)
	for _, want := range []string{"set allowed4", "ip saddr != @allowed4 tcp dport 443", "ip6 saddr != @allowed6 udp dport 443", "iif lo accept", "ct state established,related accept"} {
		if !strings.Contains(rules, want) {
			t.Errorf("%q fehlt:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "dport 80") {
		t.Error("Port 80 muss offen bleiben")
	}

	f := newFakeAgent(t)
	f.loadNetworks = func(string, []string) ([]addrRange, []addrRange, error) {
		return []addrRange{mustRange(t, "1.2.3.0/24")}, nil, nil
	}
	path := filepath.Join(f.requestDir(), "geoblock.json")
	if err := os.WriteFile(path, []byte(`{"mode":"allow","countries":["DE"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.execute(context.Background(), actionFirewall, triggerManual)
	raw, err := os.ReadFile(filepath.Join(f.dir, "firewall.nft"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1.2.3.0-1.2.3.255", "10.0.0.0-10.255.255.255", "192.168.0.0-192.168.255.255", "127.0.0.0-127.255.255.255", "100.64.0.0-100.127.255.255", "fc00::", "::1"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("Freigabe %q fehlt:\n%s", want, raw)
		}
	}

	// Leere Datenbank: Die bisherige Regel bleibt, sonst käme niemand mehr hinein.
	f.calls = nil
	f.loadNetworks = func(string, []string) ([]addrRange, []addrRange, error) { return nil, nil, nil }
	f.execute(context.Background(), actionFirewall, triggerManual)
	if f.called("nft -f") {
		t.Error("Ohne Netze darf die Freigabe nicht geladen werden")
	}
	if s := f.loadStatus(); s.Firewall.Error == "" {
		t.Error("Fehler fehlt im Status")
	}

	// Freigabe ohne Länder wird nicht zur Sperre aller.
	if err := os.WriteFile(path, []byte(`{"mode":"allow","countries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if mode, c := f.loadGeoPolicy(); mode != geoModeBlock || len(c) != 0 {
		t.Errorf("%s %v", mode, c)
	}
	// Alte Datei ohne Modus bleibt eine Sperrliste.
	if err := os.WriteFile(path, []byte(`{"countries":["RU"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if mode, c := f.loadGeoPolicy(); mode != geoModeBlock || len(c) != 1 {
		t.Errorf("%s %v", mode, c)
	}
}

func TestGeoModeAPI(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	a.cfg.AgentDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(a.cfg.AgentDir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	put := func(body string) *httptest.ResponseRecorder {
		os.Remove(a.requestPath())
		w := httptest.NewRecorder()
		a.handlePutSecurity(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)), "admin")
		return w
	}
	if w := put(`{"mode":"allow","countries":[]}`); w.Code != http.StatusBadRequest {
		t.Errorf("Leere Freigabe: %d", w.Code)
	}
	if w := put(`{"mode":"x","countries":["DE"]}`); w.Code != http.StatusBadRequest {
		t.Errorf("Unbekannter Modus: %d", w.Code)
	}
	if w := put(`{"mode":"block","countries":["RU","BR"]}`); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := put(`{"mode":"allow","countries":["DE"]}`); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	s, err := a.db.GetSettings(a.db.sql)
	if err != nil || len(s.GeoCountries) != 1 || s.GeoCountries[0] != "DE" {
		t.Errorf("%+v %v", s.GeoCountries, err)
	}
	raw, _ := os.ReadFile(filepath.Join(a.cfg.AgentDir, "request", "geoblock.json"))
	if !strings.Contains(string(raw), `"mode":"allow"`) {
		t.Errorf("Datei: %s", raw)
	}
	// Beim Zurückwechseln ist die alte Sperrliste noch da.
	blocked, _ := a.db.loadCountryList(a.db.sql, "geo_block")
	if len(blocked) != 2 {
		t.Errorf("Sperrliste verloren: %v", blocked)
	}
}

func TestSecurityHeadersInConfig(t *testing.T) {
	base := Host{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}
	render := func(mode string) string {
		h := base
		h.SecurityHeaders = mode
		raw, err := json.Marshal(hostRoute(h, Settings{}))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if got := render(secHeadersOff); strings.Contains(got, "X-Content-Type-Options") {
		t.Errorf("Aus: %s", got)
	}
	basic := render(secHeadersBasic)
	for _, want := range []string{"X-Content-Type-Options", "nosniff", "Referrer-Policy", `"require":{"headers":{"X-Content-Type-Options":null}}`, `"deferred":true`} {
		if !strings.Contains(basic, want) {
			t.Errorf("%q fehlt: %s", want, basic)
		}
	}
	if strings.Contains(basic, "X-Frame-Options") || strings.Contains(basic, "Permissions-Policy") {
		t.Errorf("Standard darf Einbetten und Kamera nicht verbieten: %s", basic)
	}
	strict := render(secHeadersStrict)
	for _, want := range []string{"X-Frame-Options", "Permissions-Policy", "Content-Security-Policy", "frame-ancestors"} {
		if !strings.Contains(strict, want) {
			t.Errorf("%q fehlt: %s", want, strict)
		}
	}
	for _, s := range []Settings{{HideServer: true}, {HideServer: false}} {
		s.InternalRanges, s.DefaultAction = []string{"10.0.0.0/8"}, defaultAction404
		raw, err := BuildCaddyConfig([]Host{base}, s, "/tmp/a")
		if err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(string(raw), `"Server"`)
		if has != s.HideServer {
			t.Errorf("HideServer %v, in Konfiguration: %v", s.HideServer, has)
		}
	}
	in := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, SecurityHeaders: "kaputt"}
	if err := in.Validate(); err == nil {
		t.Error("Unbekannte Stufe müsste scheitern")
	}
	in.SecurityHeaders = ""
	if err := in.Validate(); err != nil || in.SecurityHeaders != secHeadersBasic {
		t.Errorf("Vorgabe: %q %v", in.SecurityHeaders, err)
	}
}

func TestMigrationAddsSecurityHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE hosts(id INTEGER PRIMARY KEY, domains TEXT NOT NULL, scheme TEXT NOT NULL, upstream_host TEXT NOT NULL, upstream_port INTEGER NOT NULL, skip_verify INTEGER NOT NULL DEFAULT 0, upstream_host_header INTEGER NOT NULL DEFAULT 0, hsts INTEGER NOT NULL DEFAULT 0, ip_allow TEXT NOT NULL DEFAULT '[]', basic_user TEXT NOT NULL DEFAULT '', basic_hash TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, notes TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
		INSERT INTO hosts(domains,scheme,upstream_host,upstream_port,created_at,updated_at,ip_allow) VALUES('["a.example.de"]','http','10.0.0.1',80,1,1,'["10.0.0.0/8"]');`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hosts, err := db.ListHosts(db.sql)
	if err != nil || len(hosts) != 1 || hosts[0].SecurityHeaders != secHeadersBasic {
		t.Errorf("%+v %v", hosts, err)
	}
}

func TestHTTPRedirectsWithoutAutomaticRoutes(t *testing.T) {
	base := Host{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}
	off := base
	off.Domains, off.Enabled = []string{"aus.example.de"}, false
	raw, err := BuildCaddyConfig([]Host{base, off}, Settings{HideServer: true, InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]json.RawMessage `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg.Apps.HTTP.Servers["https"]), `"disable_redirects": true`) {
		t.Errorf("Automatische Weiterleitung noch aktiv: %s", cfg.Apps.HTTP.Servers["https"])
	}
	h := string(cfg.Apps.HTTP.Servers["http"])
	for _, want := range []string{"a.example.de", "https://{http.request.host}{http.request.uri}", "308"} {
		if !strings.Contains(h, want) {
			t.Errorf("%q fehlt: %s", want, h)
		}
	}
	if strings.Contains(h, "aus.example.de") {
		t.Errorf("Deaktivierter Host wird weitergeleitet: %s", h)
	}
	if strings.Index(h, `"Server"`) > strings.Index(h, "308") {
		t.Errorf("Kennung wird erst nach der Weiterleitung entfernt: %s", h)
	}
}

func TestMigrationAddsUploadColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE requests(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, proto TEXT NOT NULL, status INTEGER NOT NULL, bytes INTEGER NOT NULL, duration_ms REAL NOT NULL, ip TEXT NOT NULL, country TEXT NOT NULL, client TEXT NOT NULL, is_bot INTEGER NOT NULL, ua TEXT NOT NULL, referer TEXT NOT NULL);
		INSERT INTO requests(ts,host,method,path,proto,status,bytes,duration_ms,ip,country,client,is_bot,ua,referer) VALUES(1,'a.de','GET','/','h',200,5,1,'1.1.1.1','','',0,'','');`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var in int64
	if err := db.sql.QueryRow(`SELECT bytes_in FROM requests`).Scan(&in); err != nil || in != 0 {
		t.Errorf("%d %v", in, err)
	}
	since, err := getSetting(db.sql, "bytes_in_since")
	if n, _ := strconv.ParseInt(since, 10, 64); err != nil || n < time.Now().Add(-time.Minute).UnixMilli() {
		t.Errorf("Startzeitpunkt: %q %v", since, err)
	}
	// Ein zweiter Start darf den Zeitpunkt nicht verschieben.
	db.Close()
	db2, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if again, _ := getSetting(db2.sql, "bytes_in_since"); again != since {
		t.Errorf("Zeitpunkt verändert: %q %q", since, again)
	}
}

// --- Host-Arten, Statusseiten, Zertifikate, Streams ----------------------

func TestRedirectValidation(t *testing.T) {
	base := func() HostInput {
		return HostInput{Kind: kindRedirect, Domains: []string{"alt.example.de"}, RedirectURL: "https://neu.example.de/start", RedirectCode: 301}
	}
	in := base()
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	if in.UpstreamHost != "" || in.UpstreamPort != 0 {
		t.Errorf("Felder nicht geleert: %+v", in)
	}
	for _, bad := range []string{"", "neu.example.de", "ftp://neu.example.de", "javascript:alert(1)", "https://", "https://a b.de", "https://x.de/\r\nSet-Cookie: a=1"} {
		in := base()
		in.RedirectURL = bad
		if err := in.Validate(); err == nil {
			t.Errorf("%q müsste scheitern", bad)
		}
	}
	code := base()
	code.RedirectCode = 200
	if err := code.Validate(); err == nil {
		t.Error("Status 200 müsste scheitern")
	}
	loop := base()
	loop.RedirectURL, loop.RedirectKeepPath = "https://alt.example.de/", true
	if err := loop.Validate(); err == nil {
		t.Error("Selbstverweis müsste scheitern")
	}
	unknown := base()
	unknown.Kind = "kaputt"
	if err := unknown.Validate(); err == nil {
		t.Error("Unbekannte Art müsste scheitern")
	}
	// Ein Proxy braucht weiter ein Ziel.
	proxy := HostInput{Domains: []string{"a.example.de"}}
	if err := proxy.Validate(); err == nil {
		t.Error("Proxy ohne Ziel müsste scheitern")
	}
	dead := HostInput{Kind: kindDead, Domains: []string{"a.example.de"}}
	if err := dead.Validate(); err != nil {
		t.Error(err)
	}
	status := HostInput{Kind: kindStatus, Domains: []string{"s.example.de"}}
	if err := status.Validate(); err == nil {
		t.Error("Statusseite ohne Dienste müsste scheitern")
	}
}

func TestHostKindsInCaddyConfig(t *testing.T) {
	render := func(h Host) string {
		h.Domains, h.Enabled = []string{"a.example.de"}, true
		raw, err := json.Marshal(hostRoute(h, Settings{StatusRoot: "/data/status"}))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	keep := render(Host{Kind: kindRedirect, RedirectURL: "https://neu.example.de/", RedirectCode: 301, RedirectKeepPath: true})
	for _, want := range []string{`"status_code":301`, `https://neu.example.de{http.request.uri}`} {
		if !strings.Contains(keep, want) {
			t.Errorf("%q fehlt: %s", want, keep)
		}
	}
	if strings.Contains(keep, "reverse_proxy") {
		t.Errorf("Weiterleitung ohne Proxy: %s", keep)
	}
	// Klammern im Ziel dürfen kein Caddy-Platzhalter werden.
	literal := render(Host{Kind: kindRedirect, RedirectURL: "https://x.de/{env.GEHEIM}", RedirectCode: 302})
	if !strings.Contains(literal, `\\{env.GEHEIM\\}`) {
		t.Errorf("Platzhalter nicht maskiert: %s", literal)
	}
	dead := render(Host{Kind: kindDead})
	if !strings.Contains(dead, `"status_code":404`) || !strings.Contains(dead, `"handler":"error"`) || strings.Contains(dead, "reverse_proxy") {
		t.Errorf("404-Host: %s", dead)
	}
	status := render(Host{ID: 7, Kind: kindStatus})
	for _, want := range []string{"file_server", "/data/status", `"uri":"/7.html"`, "Content-Security-Policy"} {
		if !strings.Contains(status, want) {
			t.Errorf("%q fehlt: %s", want, status)
		}
	}
	proxy := render(Host{Kind: kindProxy, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80})
	if !strings.Contains(proxy, "reverse_proxy") {
		t.Errorf("Proxy: %s", proxy)
	}
}

func TestStatusPageLeaksNothing(t *testing.T) {
	up := 99.999
	report := &HealthReport{
		Hosts: []HostHealth{
			{HostID: 1, Domains: []string{"sichtbar.example.de"}, Target: "http://10.20.30.40:8123", Enabled: true, Known: true, Up: false, Error: "Verbindung zu 10.20.30.40 abgelehnt", Uptime7d: &up, Timeline: []HealthBucket{{TS: 1, OK: 5, Total: 5}, {TS: 2, OK: 0, Total: 5}, {TS: 3}}},
			{HostID: 2, Domains: []string{"geheim.example.de"}, Target: "http://10.99.99.99:1", Enabled: true, Known: true, Up: true},
		},
		Events: []HealthEvent{
			{HostID: 1, Domain: "sichtbar.example.de", TS: time.Now().UnixMilli(), Detail: "Fehler bei 10.20.30.40"},
			{HostID: 2, Domain: "geheim.example.de", TS: time.Now().UnixMilli()},
		},
	}
	view := buildStatusView(Host{Kind: kindStatus, StatusTitle: "Mein <Status>", StatusHosts: []int64{1}}, report, time.Now())
	var buf strings.Builder
	if err := statusTemplate.Execute(&buf, view); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, bad := range []string{"10.20.30.40", "10.99.99.99", "geheim.example.de", "8123", "abgelehnt", "<Status>"} {
		if strings.Contains(page, bad) {
			t.Errorf("%q steht in der öffentlichen Seite", bad)
		}
	}
	for _, want := range []string{"sichtbar.example.de", "Ein Dienst ist gestört", "Gestört", "99,99 %", "ausgefallen", "Mein &lt;Status&gt;"} {
		if !strings.Contains(page, want) {
			t.Errorf("%q fehlt", want)
		}
	}
	if strings.Contains(page, "<script") {
		t.Error("Die Seite kommt ohne Skripte aus")
	}
}

func TestFormatUptimeRoundsDown(t *testing.T) {
	v := 99.999
	if got := formatUptime(&v); got != "99,99 %" {
		t.Errorf("%q", got)
	}
	if got := formatUptime(nil); got != "" {
		t.Errorf("%q", got)
	}
}

func testCert(t *testing.T, domains []string, notAfter time.Time, ca bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Test"}, DNSNames: domains, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IsCA: ca}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestCertUploadValidation(t *testing.T) {
	now := time.Now()
	cert, key := testCert(t, []string{"*.Example.de", "example.de"}, now.Add(30*24*time.Hour), false)
	meta, cleanCert, cleanKey, err := parseCertUpload("", "Text davor\n"+cert+"Text danach", "egal\n"+key, now)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Name != "*.example.de" || len(meta.Domains) != 2 || meta.Trusted || meta.Fingerprint == "" {
		t.Errorf("%+v", meta)
	}
	if strings.Contains(string(cleanCert), "Text") || strings.Contains(string(cleanKey), "egal") {
		t.Error("Fremder Text muss entfernt werden")
	}
	_, otherKey := testCert(t, []string{"a.de"}, now.Add(time.Hour), false)
	expired, expiredKey := testCert(t, []string{"a.de"}, now.Add(-time.Minute), false)
	noSAN, noSANKey := testCert(t, nil, now.Add(time.Hour), false)
	cases := map[string][2]string{
		"kein PEM":            {"Quatsch", key},
		"kein Schlüssel":      {cert, "Quatsch"},
		"falscher Schlüssel":  {cert, otherKey},
		"abgelaufen":          {expired, expiredKey},
		"ohne Domains":        {noSAN, noSANKey},
		"Schlüssel im Zert":   {key, key},
		"Passwort":            {cert, string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}}))},
		"Passwort, altes Art": {cert, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"DEK-Info": "AES-256-CBC,00"}, Bytes: []byte{1}}))},
	}
	for name, c := range cases {
		var v validationError
		if _, _, _, err := parseCertUpload("x", c[0], c[1], now); !errors.As(err, &v) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range []struct {
		certs  []string
		domain string
		want   bool
	}{
		{[]string{"*.example.de"}, "a.example.de", true},
		{[]string{"*.example.de"}, "a.b.example.de", false},
		{[]string{"*.example.de"}, "example.de", false},
		{[]string{"example.de"}, "example.de", true},
		{[]string{"example.de"}, "xexample.de", false},
	} {
		if got := certCovers(c.certs, c.domain); got != c.want {
			t.Errorf("%v %s: %v", c.certs, c.domain, got)
		}
	}
}

func TestCertUploadAPIAndConfig(t *testing.T) {
	var loaded []byte
	caddy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		loaded, _ = io.ReadAll(r.Body)
	}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy", "caddy.json")
	if err := os.MkdirAll(filepath.Dir(a.cfg.CaddyConfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.SaveHost(a.db.sql, 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cert, key := testCert(t, []string{"*.example.de"}, time.Now().Add(90*24*time.Hour), false)
	body, _ := json.Marshal(map[string]string{"name": "Wildcard", "certificate": cert, "key": key})
	w := httptest.NewRecorder()
	a.handleUploadCert(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), "admin")
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Error("Der Schlüssel darf die API nicht verlassen")
	}
	var meta CustomCert
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := a.certPaths(meta.ID)
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("Schlüsseldatei: %v %v", fi, err)
	}
	for _, want := range []string{certPath, keyPath, "load_files", "skip_certificates", "app.example.de"} {
		if !strings.Contains(string(loaded), want) {
			t.Errorf("%q fehlt in der Caddy-Konfiguration", want)
		}
	}
	// Doppelt hochladen geht nicht.
	w = httptest.NewRecorder()
	a.handleUploadCert(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), "admin")
	if w.Code != http.StatusBadRequest {
		t.Errorf("Doppelt: %d", w.Code)
	}
	// Pfadmanipulation wird abgewiesen.
	for _, id := range []string{"../../etc/passwd", "x", ""} {
		r := httptest.NewRequest(http.MethodDelete, "/", nil)
		r.SetPathValue("id", id)
		w = httptest.NewRecorder()
		a.handleDeleteCert(w, r, "admin")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", id, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodDelete, "/", nil)
	r.SetPathValue("id", meta.ID)
	w = httptest.NewRecorder()
	a.handleDeleteCert(w, r, "admin")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Error("Schlüsseldatei muss weg sein")
	}
	if strings.Contains(string(loaded), "load_files") {
		t.Error("Caddy lädt das Zertifikat noch")
	}
}

func TestExpiredCertIsNotLoaded(t *testing.T) {
	a := testApp(t)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	now := time.Now().Unix()
	for id, after := range map[string]int64{"gut": now + 1000, "alt": now - 1000} {
		if _, err := a.db.sql.Exec(`INSERT INTO custom_certs(id,name,domains,issuer,not_before,not_after,fingerprint,trusted,created_at) VALUES(?,?,'["a.de"]','',0,?,?,0,0)`, id, id, after, id); err != nil {
			t.Fatal(err)
		}
	}
	s, err := a.caddySettings(a.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.CertFiles) != 1 || !strings.Contains(s.CertFiles[0].Cert, "gut") {
		t.Errorf("%+v", s.CertFiles)
	}
}

func TestCertWarnStep(t *testing.T) {
	for _, c := range []struct{ days, limit, want int }{
		{60, 30, 0}, {30, 30, 30}, {20, 30, 30}, {14, 30, 14}, {3, 30, 7}, {1, 30, 1},
		{20, 7, 0}, {7, 7, 7}, {0, 7, 1},
	} {
		if got := certWarnStep(c.days, c.limit); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestStreamValidation(t *testing.T) {
	base := func() Stream {
		return Stream{Name: "Spiel", Protocol: protoTCP, ListenPort: 25565, TargetHost: "10.0.0.5", TargetPort: 25565, AccessMode: accessInternal, Enabled: true}
	}
	local := map[string]bool{"192.168.10.95": true}
	ok := base()
	if err := ok.Validate(nil, local); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Stream){
		"Name":      func(s *Stream) { s.Name = " " },
		"Protokoll": func(s *Stream) { s.Protocol = "icmp" },
		"Port 0":    func(s *Stream) { s.ListenPort = 0 },
		"Port hoch": func(s *Stream) { s.ListenPort = 70000 },
		"Ziel-Port": func(s *Stream) { s.TargetPort = 0 },
		"Ziel":      func(s *Stream) { s.TargetHost = "a b; rm" },
		"Loopback":  func(s *Stream) { s.TargetHost = "127.0.0.1" },
		"localhost": func(s *Stream) { s.TargetHost = "localhost" },
		"Eigene IP": func(s *Stream) { s.TargetHost = "192.168.10.95" },
		"Zugriff":   func(s *Stream) { s.AccessMode = "x" },
		"Ohne IPs":  func(s *Stream) { s.AccessMode = accessCustom },
	}
	for name, change := range bad {
		s := base()
		change(&s)
		if err := s.Validate(nil, local); err == nil {
			t.Errorf("%s müsste scheitern", name)
		}
	}
	for _, port := range []int{22, 25, 80, 443, 2019, 8080} {
		s := base()
		s.ListenPort = port
		if err := s.Validate(nil, local); err == nil {
			t.Errorf("Port %d müsste reserviert sein", port)
		}
	}
	other := []Stream{{ID: 1, Name: "Alt", Protocol: protoBoth, ListenPort: 25565}}
	dup := base()
	if err := dup.Validate(other, local); err == nil {
		t.Error("Doppelter Port müsste scheitern")
	}
	self := base()
	self.ID = 1
	if err := self.Validate(other, local); err != nil {
		t.Errorf("Eigener Eintrag: %v", err)
	}
	tcpOnly := []Stream{{ID: 1, Name: "Alt", Protocol: protoTCP, ListenPort: 25565}}
	udp := base()
	udp.Protocol = protoUDP
	if err := udp.Validate(tcpOnly, local); err != nil {
		t.Errorf("TCP und UDP dürfen denselben Port nutzen: %v", err)
	}
}

func TestStreamConfigAccess(t *testing.T) {
	cfg := buildStreamConfig([]Stream{
		{ID: 1, Name: "a", Protocol: protoTCP, ListenPort: 1000, TargetHost: "10.0.0.1", TargetPort: 1, AccessMode: accessPublic, Enabled: true},
		{ID: 2, Name: "b", Protocol: protoTCP, ListenPort: 1001, TargetHost: "fd00::1", TargetPort: 1, AccessMode: accessInternal, Enabled: true},
		{ID: 3, Name: "c", Protocol: protoTCP, ListenPort: 1002, TargetHost: "h", TargetPort: 1, AccessMode: accessCustom, IPAllow: []string{"1.2.3.4"}, Enabled: true},
		{ID: 4, Name: "aus", Protocol: protoTCP, ListenPort: 1003, TargetHost: "h", TargetPort: 1, AccessMode: accessPublic},
	}, []string{"10.0.0.0/8"})
	if len(cfg.Rules) != 3 || cfg.Rules[0].Allow != nil || cfg.Rules[1].Allow[0] != "10.0.0.0/8" || cfg.Rules[2].Allow[0] != "1.2.3.4" {
		t.Errorf("%+v", cfg.Rules)
	}
	if cfg.Rules[1].Target != "[fd00::1]:1" {
		t.Errorf("%s", cfg.Rules[1].Target)
	}
}

func TestAccessGate(t *testing.T) {
	g := &accessGate{bans4: rangeSet{{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("203.0.113.9")}}, bans6: rangeSet{mustRange(t, "2001:db8:1::/64")}}
	addr := netip.MustParseAddr
	for _, c := range []struct {
		ip    string
		allow []netip.Prefix
		ok    bool
	}{
		{"8.8.8.8", nil, true},
		{"203.0.113.5", nil, false},
		{"203.0.113.9", nil, false},
		{"203.0.113.10", nil, true},
		{"::ffff:203.0.113.7", nil, false},
		{"2001:db8:1::5", nil, false},
		{"2001:db8:2::5", nil, true},
		{"10.0.0.1", nil, true},
		{"8.8.8.8", parsePrefixes([]string{"10.0.0.0/8"}), false},
		{"10.0.0.1", parsePrefixes([]string{"10.0.0.0/8"}), true},
		{"192.168.1.1", parsePrefixes([]string{"10.0.0.0/8"}), false},
		{"203.0.113.5", parsePrefixes([]string{"203.0.113.0/24"}), false},
	} {
		if got := g.check(addr(c.ip), c.allow) == ""; got != c.ok {
			t.Errorf("%s %v: %v", c.ip, c.allow, got)
		}
	}
	empty := rangeSet{}
	if empty.contains(addr("1.1.1.1")) {
		t.Error("Leere Menge")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestStreamRunnerTCP(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// Antwortet erst nach dem halben Schließen des Clients.
				data, _ := io.ReadAll(c)
				_, _ = c.Write(append([]byte("echo:"), data...))
			}()
		}
	}()
	r := newStreamRunner(t.TempDir())
	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	rule := streamRule{ID: 1, Name: "t", Protocol: protoTCP, ListenPort: port, Target: backend.Addr().String()}
	r.sync(streamConfig{Rules: []streamRule{rule}})
	defer r.sync(streamConfig{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("hallo"))
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || string(got) != "echo:hallo" {
		t.Fatalf("%q %v", got, err)
	}
	waitFor(t, func() bool {
		st := r.report().Streams["1"]
		return st.Total == 1 && st.Active == 0 && st.BytesIn == 5 && st.BytesOut == 10
	})
	// Änderung am Ziel startet die Weiterleitung neu, gleiche Regel lässt sie laufen.
	first := r.running[1]
	r.sync(streamConfig{Rules: []streamRule{rule}})
	if r.running[1] != first {
		t.Error("Unveränderte Regel darf nicht neu starten")
	}
	// Eine gesperrte Adresse kommt nicht durch, eine offene Verbindung wird getrennt.
	long, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer long.Close()
	waitFor(t, func() bool { return r.report().Streams["1"].Active == 1 })
	allowOther := rule
	allowOther.Allow = []string{"203.0.113.0/24"}
	r.sync(streamConfig{Rules: []streamRule{allowOther}})
	denied, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	_ = denied.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := denied.Read(make([]byte, 1)); err == nil {
		t.Error("Nicht freigegebene Adresse hätte getrennt werden müssen")
	}
	waitFor(t, func() bool { return r.report().Streams["1"].Denied == 1 })
	// Die Reihenfolge ist offen: Auch die beim Neustart getrennte Verbindung landet im Protokoll.
	sawDenied := false
	for _, e := range r.report().Recent {
		sawDenied = sawDenied || e.Denied != ""
	}
	if !sawDenied {
		t.Errorf("Abweisung fehlt im Protokoll: %+v", r.report().Recent)
	}
	// Sperre greift auch bei laufender Verbindung.
	r.sync(streamConfig{Rules: []streamRule{rule}})
	held, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	waitFor(t, func() bool { return r.report().Streams["1"].Active == 1 })
	r.running[1].allow = parsePrefixes([]string{"203.0.113.0/24"})
	r.running[1].enforce(r.gate.Load())
	_ = held.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := held.Read(make([]byte, 1)); err == nil {
		t.Error("Verbindung hätte getrennt werden müssen")
	}
}

func TestStreamRunnerUDP(t *testing.T) {
	backend, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := backend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	r := newStreamRunner(t.TempDir())
	defer r.sync(streamConfig{})
	port := freePort(t)
	r.sync(streamConfig{Rules: []streamRule{{ID: 2, Name: "u", Protocol: protoUDP, ListenPort: port, Target: backend.LocalAddr().String()}}})
	exchange := func(c net.Conn, msg string) string {
		_, _ = c.Write([]byte(msg))
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	a, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got := exchange(a, "eins"); got != "echo:eins" {
		t.Errorf("%q", got)
	}
	if got := exchange(b, "zwei"); got != "echo:zwei" {
		t.Errorf("%q", got)
	}
	if got := exchange(a, "drei"); got != "echo:drei" {
		t.Errorf("%q", got)
	}
	st := r.report().Streams["2"]
	if st.Total != 2 || st.Active != 2 {
		t.Errorf("Jeder Client braucht eine eigene Sitzung: %+v", st)
	}
}

func TestStreamPortInUseIsReported(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	r := newStreamRunner(t.TempDir())
	defer r.sync(streamConfig{})
	cfg := streamConfig{Rules: []streamRule{{ID: 3, Name: "b", Protocol: protoTCP, ListenPort: port, Target: "127.0.0.1:1"}}}
	r.sync(cfg)
	if st := r.report().Streams["3"]; !strings.Contains(st.TCPError, "belegt") {
		t.Errorf("%+v", st)
	}
	// Wird der Port frei, öffnet der nächste Durchlauf ihn.
	ln.Close()
	r.sync(cfg)
	if st := r.report().Streams["3"]; st.TCPError != "" {
		t.Errorf("%+v", st)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("Bedingung wurde nicht erreicht")
}

func TestErrorPagesInConfig(t *testing.T) {
	base := Settings{HideServer: true, InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404, ErrorPages: defaultErrorPages()}
	base.ErrorPages.Pages[errGroupForbidden] = ErrorPage{Title: "Nein <b>{env.GEHEIM}</b>", Text: "Text"}
	base.ErrorPages.Pages[errGroupOther] = ErrorPage{Title: "x", Text: "y", HTML: "<style>a{color:red}</style>Fehler {{code}} {file./etc/passwd}"}
	routes := caddyErrorRoutes(base)
	raw, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(raw)
	for _, want := range []string{"*text/html*", `"502"`, `"403"`, `"404"`, "Dienst gerade nicht erreichbar", `http-equiv=\"refresh\"`, "Content-Security-Policy", "{http.error.status_code}", `"Server"`} {
		if !strings.Contains(cfg, want) {
			t.Errorf("%q fehlt in %s", want, cfg)
		}
	}
	// Eingaben dürfen keine Platzhalter werden und werden in der Vorlage maskiert.
	if !strings.Contains(cfg, `\\{env.GEHEIM\\}`) || !strings.Contains(cfg, `\\{file./etc/passwd\\}`) {
		t.Errorf("Platzhalter nicht maskiert: %s", cfg)
	}
	if strings.Contains(cfg, "<b>") && !strings.Contains(cfg, "style>a") {
		t.Errorf("Titel nicht maskiert: %s", cfg)
	}
	if strings.Contains(cfg, "Nein <b>") {
		t.Errorf("Titel nicht maskiert: %s", cfg)
	}
	if strings.Contains(cfg, "PK95PROXYERRORCODE") {
		t.Errorf("Marke nicht ersetzt: %s", cfg)
	}
	// Die letzte Route antwortet allen übrigen Clients ohne Inhalt.
	list := routes["routes"].([]any)
	last, _ := json.Marshal(list[len(list)-1])
	if strings.Contains(string(last), "body") || strings.Contains(string(last), "match") {
		t.Errorf("Letzte Route: %s", last)
	}
	// Aus: nur noch die Server-Kennung ausblenden.
	off := base
	off.ErrorPages.Enabled = false
	rawOff, _ := json.Marshal(caddyErrorRoutes(off))
	if strings.Contains(string(rawOff), "text/html") || !strings.Contains(string(rawOff), `"Server"`) {
		t.Errorf("Ausgeschaltet: %s", rawOff)
	}
	if caddyErrorRoutes(Settings{}) != nil {
		t.Error("Ohne beides braucht es keine Fehlerbehandlung")
	}
	c, err := BuildCaddyConfig(nil, base, "/tmp/a")
	if err != nil || strings.Count(string(c), `"errors"`) != 2 {
		t.Errorf("HTTP und HTTPS brauchen beide die Seiten: %v", err)
	}
}

func TestErrorPagesValidation(t *testing.T) {
	e := ErrorPages{Enabled: true, Pages: map[string]ErrorPage{errGroupForbidden: {Title: " ", Text: "", HTML: "  "}}}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	d := defaultErrorPages().Pages
	if e.Pages[errGroupForbidden].Title != d[errGroupForbidden].Title || e.Pages[errGroupForbidden].HTML != "" || len(e.Pages) != len(errorGroups) {
		t.Errorf("Leere Felder müssen zur Vorgabe werden: %+v", e.Pages)
	}
	bad := []ErrorPages{
		{Pages: map[string]ErrorPage{"kaputt": {}}},
		{Pages: map[string]ErrorPage{errGroupOther: {Title: strings.Repeat("x", maxErrorTitle+1)}}},
		{Pages: map[string]ErrorPage{errGroupOther: {Text: strings.Repeat("x", maxErrorText+1)}}},
		{Pages: map[string]ErrorPage{errGroupOther: {HTML: strings.Repeat("x", maxDefaultHTML+1)}}},
	}
	for i, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("Fall %d müsste scheitern", i)
		}
	}
}

func TestErrorPagesPreview(t *testing.T) {
	a := testApp(t)
	do := func(group string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("group", group)
		w := httptest.NewRecorder()
		a.handlePreviewErrorPage(w, r, "admin")
		return w
	}
	w := do(errGroupUnavailable)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Fehler 504") || strings.Contains(w.Body.String(), "PK95PROXY") || strings.Contains(w.Body.String(), "refresh") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error("Die Vorschau muss in einer Sandbox laufen")
	}
	if w := do("../etc"); w.Code != http.StatusNotFound {
		t.Errorf("%d", w.Code)
	}
}

func TestMaintenanceRoute(t *testing.T) {
	settings := Settings{InternalRanges: []string{"10.0.0.0/8"}, ErrorPages: defaultErrorPages()}
	h := Host{Kind: kindProxy, Domains: []string{"a.example.de"}, Enabled: true, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Maintenance: true, SecurityHeaders: secHeadersOff}
	render := func(h Host) (string, []any) {
		r := hostRoute(h, settings)
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw), r["handle"].([]any)[0].(obj)["routes"].([]any)
	}
	cfg, routes := render(h)
	for _, want := range []string{`"status_code":503`, "Retry-After", "Wartungsarbeiten", "*text/html*", `http-equiv=\"refresh\"`} {
		if !strings.Contains(cfg, want) {
			t.Errorf("%q fehlt: %s", want, cfg)
		}
	}
	if len(routes) != 3 {
		t.Fatalf("Erwartet Seite, Status und Proxy: %s", cfg)
	}
	// Die Wartung steht vor dem Proxy und beendet die Abarbeitung.
	if first, _ := json.Marshal(routes[0]); strings.Contains(string(first), "reverse_proxy") || !strings.Contains(string(first), `"terminal":true`) {
		t.Errorf("Reihenfolge: %s", first)
	}
	if strings.Contains(cfg, `"client_ip":{"ranges"`) {
		t.Errorf("Ohne Ausnahme gibt es keinen IP-Vergleich: %s", cfg)
	}
	// Ohne Wartung läuft alles wie gehabt.
	off := h
	off.Maintenance = false
	if cfg, _ := render(off); strings.Contains(cfg, "Wartungsarbeiten") {
		t.Errorf("%s", cfg)
	}
	// Interne Netze dürfen auf Wunsch durch.
	bypass := h
	bypass.MaintenanceBypass = true
	if cfg, _ := render(bypass); strings.Count(cfg, `"not"`) != 2 || !strings.Contains(cfg, "10.0.0.0/8") {
		t.Errorf("Ausnahme: %s", cfg)
	}
	// Eigener Text wird maskiert und kann keine Platzhalter auslösen.
	text := h
	text.MaintenanceText = "Bis <b>18 Uhr</b> {env.GEHEIM}"
	cfg, _ = render(text)
	if !strings.Contains(cfg, "Bis") || strings.Contains(cfg, "<b>18") || !strings.Contains(cfg, `\\{env.GEHEIM\\}`) {
		t.Errorf("Text: %s", cfg)
	}
	// Eine reine IP-Liste prüft zuerst den Zugriff.
	settings.AccessRules = map[int64]accessRule{9: {Allow: []string{"10.0.0.0/8"}}}
	internal := h
	internal.AccessListID = 9
	_, list := render(internal)
	if first, _ := json.Marshal(list[0]); !strings.Contains(string(first), `"status_code":403`) {
		t.Errorf("Zugriffsprüfung muss zuerst kommen: %s", first)
	}
	// Eigenes HTML bekommt Status und Text.
	settings.ErrorPages.Pages[errGroupMaintenance] = ErrorPage{Title: "t", Text: "Standard", HTML: "<p>{{code}}: {{text}}</p>"}
	custom := h
	custom.MaintenanceText = "a<b"
	if cfg, _ := render(custom); !strings.Contains(cfg, `503: a\u0026lt;b`) {
		t.Errorf("Eigenes HTML: %s", cfg)
	}
}

func TestMaintenanceValidationAndHealth(t *testing.T) {
	in := HostInput{Kind: kindDead, Domains: []string{"a.example.de"}, Maintenance: true, MaintenanceBypass: true, MaintenanceText: "x"}
	if err := in.Validate(); err != nil || in.Maintenance || in.MaintenanceText != "" {
		t.Errorf("Wartung nur für Proxys: %+v %v", in, err)
	}
	long := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, MaintenanceText: strings.Repeat("x", maxErrorText+1)}
	if err := long.Validate(); err == nil {
		t.Error("Zu langer Text müsste scheitern")
	}

	// Ein Ziel im Wartungsmodus wird nicht geprüft, darf also keinen Ausfall melden.
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	a := testApp(t)
	id, err := a.db.SaveHost(a.db.sql, 0, HostInput{Kind: kindProxy, Domains: []string{"w.example.de"}, Scheme: "http", UpstreamHost: host, UpstreamPort: port, Enabled: true, Maintenance: true})
	if err != nil {
		t.Fatal(err)
	}
	a.checkAllHosts(context.Background())
	if hits.Load() != 0 {
		t.Errorf("%d Anfragen an ein Ziel in Wartung", hits.Load())
	}
	report, err := a.healthReport(context.Background())
	if err != nil || len(report.Hosts) != 1 || !report.Hosts[0].Maintenance || report.Hosts[0].HostID != id {
		t.Errorf("%+v %v", report, err)
	}

	view := buildStatusView(Host{Kind: kindStatus, StatusHosts: []int64{id}}, report, time.Now())
	if view.Rows[0].State != "Wartung" || view.Class != "maint" || view.Summary != "Alle Dienste werden gewartet" {
		t.Errorf("%+v", view)
	}
	var mixed = &HealthReport{Hosts: []HostHealth{
		{HostID: 1, Domains: []string{"a"}, Enabled: true, Maintenance: true},
		{HostID: 2, Domains: []string{"b"}, Enabled: true, Known: true, Up: true},
	}}
	if v := buildStatusView(Host{StatusHosts: []int64{1, 2}}, mixed, time.Now()); v.Summary != "Ein Dienst wird gewartet, alle anderen laufen" {
		t.Errorf("%s", v.Summary)
	}
	// Ein echter Ausfall wiegt schwerer als die Wartung.
	mixed.Hosts[1].Up = false
	if v := buildStatusView(Host{StatusHosts: []int64{1, 2}}, mixed, time.Now()); v.Class != "bad" {
		t.Errorf("%+v", v)
	}
}

func TestHostTLSRulesInConfig(t *testing.T) {
	base := Settings{HideServer: true, InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}
	mk := func(d string) Host {
		return Host{Kind: kindProxy, Domains: []string{d}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true, TLSMin: tlsMin12}
	}
	std, min13, bsi, plain := mk("std.example.de"), mk("neu.example.de"), mk("bsi.example.de"), mk("alt.example.de")
	min13.TLSMin = tlsMin13
	bsi.TLSBSI = true
	plain.AllowHTTP = true
	raw, err := BuildCaddyConfig([]Host{std, min13, bsi, plain}, base, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					TLSPolicies []map[string]any  `json:"tls_connection_policies"`
					Allow0RTT   *bool             `json:"allow_0rtt"`
					Routes      []json.RawMessage `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	https := cfg.Apps.HTTP.Servers["https"]
	if https.Allow0RTT == nil || *https.Allow0RTT {
		t.Error("0-RTT muss aus sein")
	}
	if len(https.TLSPolicies) != 3 {
		t.Fatalf("Zwei Host-Regeln und die allgemeine: %+v", https.TLSPolicies)
	}
	// Die allgemeine Regel darf die Host-Regeln nicht verdecken.
	if _, ok := https.TLSPolicies[2]["match"]; ok {
		t.Errorf("Letzte Regel muss allgemein sein: %+v", https.TLSPolicies[2])
	}
	if https.TLSPolicies[0]["protocol_min"] != "tls1.3" || https.TLSPolicies[0]["curves"] != nil {
		t.Errorf("TLS 1.3: %+v", https.TLSPolicies[0])
	}
	b, _ := json.Marshal(https.TLSPolicies[1])
	for _, want := range []string{"tls1.2", "secp384r1", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q fehlt: %s", want, b)
		}
	}
	for _, bad := range []string{"x25519", "CBC", "CHACHA", "RSA_WITH_3DES"} {
		if strings.Contains(strings.ToLower(string(b)), strings.ToLower(bad)) {
			t.Errorf("%q gehört nicht ins BSI-Profil: %s", bad, b)
		}
	}
	// Ohne eigene Regeln entsteht keine Bindung an den Namen.
	stdRoute, _ := json.Marshal(hostRoute(std, base))
	if strings.Contains(string(stdRoute), "421") {
		t.Errorf("Ohne Regeln kein 421: %s", stdRoute)
	}
	bsiRoute, _ := json.Marshal(hostRoute(bsi, base))
	if !strings.Contains(string(bsiRoute), `"status_code":421`) || !strings.Contains(string(bsiRoute), "http.request.tls.server_name") {
		t.Errorf("Bindung fehlt: %s", bsiRoute)
	}
	// Port 80: nur alt.example.de läuft direkt, die anderen leiten weiter.
	httpSrv := cfg.Apps.HTTP.Servers["http"]
	routes := ""
	for _, r := range httpSrv.Routes {
		routes += string(r)
	}
	if !strings.Contains(routes, "reverse_proxy") || strings.Count(routes, "alt.example.de") != 1 {
		t.Errorf("Port 80: %s", routes)
	}
	redirect := ""
	for _, r := range httpSrv.Routes {
		if strings.Contains(string(r), "308") {
			redirect = string(r)
		}
	}
	if strings.Contains(redirect, "alt.example.de") || !strings.Contains(redirect, "std.example.de") {
		t.Errorf("Weiterleitung: %s", redirect)
	}
}

func TestHostTLSValidation(t *testing.T) {
	base := func() HostInput {
		return HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80}
	}
	in := base()
	if err := in.Validate(); err != nil || in.TLSMin != tlsMin12 {
		t.Errorf("Vorgabe: %q %v", in.TLSMin, err)
	}
	bad := map[string]func(*HostInput){
		"Version":         func(h *HostInput) { h.TLSMin = "1.1" },
		"HSTS ohne HTTPS": func(h *HostInput) { h.AllowHTTP, h.HSTS = true, true },
	}
	for name, change := range bad {
		h := base()
		change(&h)
		if err := h.Validate(); err == nil {
			t.Errorf("%s müsste scheitern", name)
		}
	}
	a := testApp(t)
	in = base()
	in.TLSMin, in.TLSBSI, in.AllowHTTP = tlsMin13, true, true
	id, err := a.db.SaveHost(a.db.sql, 0, in)
	if err != nil {
		t.Fatal(err)
	}
	h, err := a.db.GetHost(a.db.sql, id)
	if err != nil || h.TLSMin != tlsMin13 || !h.TLSBSI || !h.AllowHTTP {
		t.Errorf("Gespeichert: %+v %v", h, err)
	}
	// Ein Eintrag ohne Angabe bekommt die Vorgabe.
	id2, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"b.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := a.db.GetHost(a.db.sql, id2); h.TLSMin != tlsMin12 {
		t.Errorf("Vorgabe: %q", h.TLSMin)
	}
}

func compileTestList(mode string, allow, deny []string, users ...authUser) *compiledList {
	c := &compiledList{authList: authList{ID: 5, Mode: mode, SessionHours: 12, Title: "Test <b>", Users: users}, allow: parsePrefixes(allow), deny: parsePrefixes(deny), users: map[string]authUser{}}
	for _, u := range users {
		c.users[u.Username] = u
	}
	return c
}

func TestAccessDecision(t *testing.T) {
	user := authUser{Username: "a", Hash: "x", Version: 1}
	in, out, bad := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.66")
	allow, deny := []string{"10.0.0.0/8"}, []string{"10.0.0.66"}
	for _, c := range []struct {
		name    string
		list    *compiledList
		ip      netip.Addr
		session bool
		want    authDecision
	}{
		{"beides, passt, ohne Login", compileTestList(authModeAll, allow, deny, user), in, false, authNeedLogin},
		{"beides, passt, mit Login", compileTestList(authModeAll, allow, deny, user), in, true, authAllow},
		{"beides, falsche IP, mit Login", compileTestList(authModeAll, allow, deny, user), out, true, authDeny},
		{"beides, falsche IP, ohne Login", compileTestList(authModeAll, allow, deny, user), out, false, authDeny},
		{"beides, gesperrt, mit Login", compileTestList(authModeAll, allow, deny, user), bad, true, authDeny},
		{"beides, keine IP-Regel", compileTestList(authModeAll, nil, nil, user), out, false, authNeedLogin},
		{"beides, keine IP-Regel, Login", compileTestList(authModeAll, nil, nil, user), out, true, authAllow},
		{"beides, keine Benutzer, passt", compileTestList(authModeAll, allow, nil), in, false, authAllow},
		{"beides, keine Benutzer, falsch", compileTestList(authModeAll, allow, nil), out, false, authDeny},
		{"eine, passt", compileTestList(authModeAny, allow, deny, user), in, false, authAllow},
		{"eine, andere IP, ohne Login", compileTestList(authModeAny, allow, deny, user), out, false, authNeedLogin},
		{"eine, andere IP, mit Login", compileTestList(authModeAny, allow, deny, user), out, true, authAllow},
		{"eine, gesperrt, mit Login", compileTestList(authModeAny, allow, deny, user), bad, true, authDeny},
		{"eine, keine Benutzer, falsch", compileTestList(authModeAny, allow, nil), out, false, authDeny},
		{"eine, Sitzung ohne Benutzer zählt nicht", compileTestList(authModeAny, allow, nil), out, true, authDeny},
		{"ungültige IP", compileTestList(authModeAny, nil, nil, user), netip.Addr{}, true, authDeny},
		{"gemappte IPv4", compileTestList(authModeAll, allow, nil), netip.MustParseAddr("::ffff:10.0.0.5"), false, authAllow},
	} {
		if got := c.list.decide(c.ip, c.session); got != c.want {
			t.Errorf("%s: %v statt %v", c.name, got, c.want)
		}
	}
}

func TestAuthSessionToken(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	s := authSession{List: 5, User: "a", Version: 1, Host: "x.de", Expires: 100}
	token := signSession(secret, s)
	if got, ok := readSession(secret, token); !ok || got != s {
		t.Fatalf("%+v %v", got, ok)
	}
	if _, ok := readSession([]byte(strings.Repeat("x", 32)), token); ok {
		t.Error("Falscher Schlüssel")
	}
	body, sig, _ := strings.Cut(token, ".")
	forged := base64.RawURLEncoding.EncodeToString([]byte(`{"l":5,"u":"admin","v":1,"h":"x.de","e":9999999999}`))
	for _, bad := range []string{"", "x", ".", body, body + ".", forged + "." + sig, "a.b"} {
		if _, ok := readSession(secret, bad); ok {
			t.Errorf("%q müsste scheitern", bad)
		}
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/a?b=1":              "/a?b=1",
		"":                    "/",
		"https://boese.de":    "/",
		"//boese.de":          "/",
		"/\\\\boese.de":       "/",
		"/x\r\nSet-Cookie: a": "/",
		authLoginPath:         "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func authTestServer(t *testing.T, mode string, allow, deny []string) (*authServer, string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("richtiges-passwort"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	s := newAuthServer([]byte(strings.Repeat("k", 32)))
	s.load(authConfig{ForbiddenHTML: "<h1>Kein Zugriff</h1>", Lists: []authList{{ID: 5, Title: "Test <b>", Mode: mode, Allow: allow, Deny: deny, SessionHours: 12, Users: []authUser{{Username: "anna", Hash: string(hash), Version: 1}}}}})
	return s, string(hash)
}

func authRequest(s *authServer, method, target, body, ip string, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "app.example.de"
	r.Header.Set(headerAuthList, "5")
	r.Header.Set(headerAuthIP, ip)
	r.Header.Set("Accept", "text/html")
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

func TestAuthLoginFlow(t *testing.T) {
	s, _ := authTestServer(t, authModeAll, nil, nil)
	verify := func(mod func(*http.Request)) *httptest.ResponseRecorder {
		return authRequest(s, http.MethodGet, "/verify", "", "8.8.8.8", func(r *http.Request) {
			r.Header.Set("X-Forwarded-Method", "GET")
			r.Header.Set("X-Forwarded-Uri", "/seite?x=1")
			if mod != nil {
				mod(r)
			}
		})
	}
	w := verify(nil)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "next=%2Fseite%3Fx%3D1") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	// Apps bekommen keinen Dialog und keine Weiterleitung.
	w = verify(func(r *http.Request) { r.Header.Set("Accept", "application/json") })
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	w = verify(func(r *http.Request) { r.Header.Set("X-Forwarded-Method", "POST") })
	if w.Code != http.StatusUnauthorized {
		t.Errorf("POST: %d", w.Code)
	}
	page := authRequest(s, http.MethodGet, authLoginPath+"?next=/seite", "", "8.8.8.8", nil)
	for _, want := range []string{"Test &lt;b&gt;", "app.example.de", `value="/seite"`, `type="password"`} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("%q fehlt", want)
		}
	}
	if !strings.Contains(page.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Error("CSP fehlt")
	}
	// Mit no-referrer senden Browser "Origin: null", dann käme niemand mehr hinein.
	if got := page.Header().Get("Referrer-Policy"); got == "no-referrer" || got == "" {
		t.Errorf("Referrer-Policy: %q", got)
	}
	login := func(user, pass string) *httptest.ResponseRecorder {
		form := url.Values{"username": {user}, "password": {pass}, "next": {"/seite"}}.Encode()
		return authRequest(s, http.MethodPost, authLoginPath, form, "8.8.8.8", nil)
	}
	for _, c := range [][2]string{{"anna", "falsch"}, {"niemand", "richtiges-passwort"}} {
		w := login(c[0], c[1])
		if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Body.String(), "Benutzername oder Passwort falsch") {
			t.Errorf("%v: %d", c, w.Code)
		}
	}
	w = login("anna", "richtiges-passwort")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/seite" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	cookie := w.Result().Cookies()[0]
	if cookie.Name != authCookie || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Errorf("%+v", cookie)
	}
	withCookie := func(r *http.Request) { r.AddCookie(cookie) }
	if w := verify(withCookie); w.Code != http.StatusNoContent {
		t.Errorf("Mit Sitzung: %d", w.Code)
	}
	// Ein Cookie unter dem früheren Namen (bis 1.11) gilt weiter.
	if w := verify(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: legacyAuthCookie, Value: cookie.Value}) }); w.Code != http.StatusNoContent {
		t.Errorf("Früheres Cookie: %d", w.Code)
	}
	// Gleiches Cookie auf anderem Host zählt nicht.
	if w := verify(func(r *http.Request) { r.AddCookie(cookie); r.Host = "andere.example.de" }); w.Code == http.StatusNoContent {
		t.Error("Sitzung gilt auf fremdem Host")
	}
	// Abgelaufen.
	s.now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	if w := verify(withCookie); w.Code == http.StatusNoContent {
		t.Error("Abgelaufene Sitzung gilt")
	}
	s.now = time.Now
	// Neues Passwort beendet die Sitzung.
	s.load(authConfig{Lists: []authList{{ID: 5, Mode: authModeAll, SessionHours: 12, Users: []authUser{{Username: "anna", Hash: "x", Version: 2}}}}})
	if w := verify(withCookie); w.Code == http.StatusNoContent {
		t.Error("Sitzung überlebt neues Passwort")
	}
	// Unbekannte Liste bleibt zu.
	if w := authRequest(s, http.MethodGet, "/verify", "", "8.8.8.8", func(r *http.Request) { r.Header.Set(headerAuthList, "99") }); w.Code != http.StatusForbidden {
		t.Errorf("Unbekannte Liste: %d", w.Code)
	}
	if w := authRequest(s, http.MethodGet, "/verify", "", "8.8.8.8", func(r *http.Request) { r.Header.Del(headerAuthList) }); w.Code != http.StatusForbidden {
		t.Errorf("Ohne Liste: %d", w.Code)
	}
}

func TestAuthLoginProtection(t *testing.T) {
	s, _ := authTestServer(t, authModeAll, nil, nil)
	form := url.Values{"username": {"anna"}, "password": {"falsch"}}.Encode()
	var last *httptest.ResponseRecorder
	for i := 0; i <= maxLoginFails; i++ {
		last = authRequest(s, http.MethodPost, authLoginPath, form, "8.8.8.8", nil)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Errorf("Sperre: %d", last.Code)
	}
	// Auch das richtige Passwort kommt dann nicht durch, andere Adressen schon.
	good := url.Values{"username": {"anna"}, "password": {"richtiges-passwort"}}.Encode()
	if w := authRequest(s, http.MethodPost, authLoginPath, good, "8.8.8.8", nil); w.Code != http.StatusTooManyRequests {
		t.Errorf("%d", w.Code)
	}
	if w := authRequest(s, http.MethodPost, authLoginPath, good, "8.8.4.4", nil); w.Code != http.StatusSeeOther {
		t.Errorf("Andere Adresse: %d", w.Code)
	}
	// Formular einer fremden Seite.
	if w := authRequest(s, http.MethodPost, authLoginPath, good, "9.9.9.9", func(r *http.Request) { r.Header.Set("Origin", "https://boese.de") }); w.Code != http.StatusBadRequest {
		t.Errorf("Fremde Seite: %d", w.Code)
	}
	if w := authRequest(s, http.MethodPost, authLoginPath, url.Values{"username": {"anna"}, "password": {"richtiges-passwort"}, "next": {"https://boese.de"}}.Encode(), "9.9.9.9", nil); w.Header().Get("Location") != "/" {
		t.Errorf("Offene Weiterleitung: %v", w.Header())
	}
	// "Beides nötig" bietet bei falscher Adresse nichts an, auch nicht das Passwort prüfen.
	d, _ := authTestServer(t, authModeAll, []string{"10.0.0.0/8"}, nil)
	if w := authRequest(d, http.MethodGet, authLoginPath, "", "8.8.8.8", nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Kein Zugriff") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := authRequest(d, http.MethodPost, authLoginPath, good, "8.8.8.8", nil); w.Code != http.StatusForbidden {
		t.Errorf("POST: %d", w.Code)
	}
	// Abmelden löscht das Cookie, auch unter dem früheren Namen.
	l, _ := authTestServer(t, authModeAll, nil, nil)
	w := authRequest(l, http.MethodPost, authLogoutPath, "x=1", "8.8.8.8", nil)
	cleared := map[string]bool{}
	for _, c := range w.Result().Cookies() {
		cleared[c.Name] = c.MaxAge < 0
	}
	if len(cleared) != 2 || !cleared[authCookie] || !cleared[legacyAuthCookie] {
		t.Errorf("%+v", w.Result().Cookies())
	}
}

func TestAccessListInCaddyConfig(t *testing.T) {
	h := Host{ID: 1, Kind: kindProxy, Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true, AccessListID: 7, SecurityHeaders: secHeadersOff}
	settings := Settings{InternalRanges: []string{"10.0.0.0/8"}, AccessRules: map[int64]accessRule{7: {HasUsers: true}}}
	route := hostRoute(h, settings)
	raw, _ := json.Marshal(route)
	cfg := string(raw)
	for _, want := range []string{authListen, `"X-Pp-List":["7"]`, "{http.vars.client_ip}", `"uri":"/verify"`, `"status_code":[2]`, "/.pk95proxy-auth/*", "search_regexp", authCookie} {
		if !strings.Contains(cfg, want) {
			t.Errorf("%q fehlt: %s", want, cfg)
		}
	}
	// Das Ziel kommt erst nach der Prüfung.
	if a, b := strings.Index(cfg, "/verify"), strings.Index(cfg, "10.0.0.1:80"); a < 0 || b < a {
		t.Errorf("Reihenfolge: %s", cfg)
	}
	off := h
	off.AccessListID = 0
	rawOff, _ := json.Marshal(hostRoute(off, settings))
	if strings.Contains(string(rawOff), authListen) || strings.Contains(string(rawOff), "search_regexp") {
		t.Errorf("Ohne Liste: %s", rawOff)
	}
	neg := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, AccessListID: -1}
	if err := neg.Validate(); err == nil {
		t.Error("Negative ID müsste scheitern")
	}
	dead := HostInput{Kind: kindDead, Domains: []string{"a.example.de"}, AccessListID: 7}
	if err := dead.Validate(); err != nil || dead.AccessListID != 0 {
		t.Errorf("%+v %v", dead, err)
	}
}

func TestAccessListAPI(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	if err := os.MkdirAll(filepath.Join(a.cfg.DataDir, authDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	do := func(fn authedHandler, method, id, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		if id != "" {
			r.SetPathValue("id", id)
		}
		w := httptest.NewRecorder()
		fn(w, r, "admin")
		return w
	}
	for _, bad := range []string{
		`{"name":"","mode":"all","users":[{"username":"a","password":"langesPasswort"}]}`,
		`{"name":"x","mode":"kaputt","users":[{"username":"a","password":"langesPasswort"}]}`,
		`{"name":"x","mode":"all"}`,
		`{"name":"x","mode":"all","users":[{"username":"a"}]}`,
		`{"name":"x","mode":"all","users":[{"username":"a","password":"kurz"}]}`,
		`{"name":"x","mode":"all","users":[{"username":"a b","password":"langesPasswort"}]}`,
		`{"name":"x","mode":"all","users":[{"username":"a","password":"langesPasswort"},{"username":"a","password":"langesPasswort"}]}`,
		`{"name":"x","mode":"all","allow":["kein"]}`,
		`{"name":"x","mode":"all","allow":["10.0.0.0/8"],"session_hours":9999}`,
	} {
		if w := do(a.handleCreateAccess, http.MethodPost, "", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	w := do(a.handleCreateAccess, http.MethodPost, "", `{"name":"Familie","mode":"all","users":[{"username":"anna","password":"langesPasswort"}],"allow":["192.168.1.5"]}`)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "langesPasswort") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var created AccessList
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	idStr := strconv.FormatInt(created.ID, 10)
	list := do(a.handleListAccess, http.MethodGet, "", "")
	if strings.Contains(list.Body.String(), "$2a$") || strings.Contains(list.Body.String(), "hash") {
		t.Errorf("Hash in der Antwort: %s", list.Body)
	}
	readConfig := func() authConfig {
		raw, err := os.ReadFile(filepath.Join(a.cfg.DataDir, authDirName, authConfigName))
		if err != nil {
			t.Fatal(err)
		}
		var c authConfig
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := readConfig().Lists[0].Users[0]
	if first.Version <= 0 || bcrypt.CompareHashAndPassword([]byte(first.Hash), []byte("langesPasswort")) != nil {
		t.Errorf("%+v", first)
	}
	// Ohne neues Passwort bleibt alles, mit neuem wechselt die Version.
	if w := do(a.handleUpdateAccess, http.MethodPut, idStr, `{"name":"Familie","mode":"any","users":[{"username":"anna"}],"allow":["192.168.1.5"]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if u := readConfig().Lists[0].Users[0]; u.Hash != first.Hash || u.Version != first.Version {
		t.Errorf("%+v", u)
	}
	if w := do(a.handleUpdateAccess, http.MethodPut, idStr, `{"name":"Familie","mode":"any","users":[{"username":"anna","password":"anderesPasswort"}]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if u := readConfig().Lists[0].Users[0]; u.Hash == first.Hash || u.Version == first.Version || u.Version <= 0 {
		t.Errorf("%+v", u)
	}
	// Eine Liste in Verwendung lässt sich nicht löschen.
	in := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, AccessListID: 9999}
	if _, err := a.saveHost(context.Background(), 0, in); err == nil {
		t.Error("Unbekannte Liste müsste scheitern")
	}
	in.AccessListID = created.ID
	host, err := a.saveHost(context.Background(), 0, in)
	if err != nil || host.AccessListID != created.ID {
		t.Fatalf("%+v %v", host, err)
	}
	if w := do(a.handleDeleteAccess, http.MethodDelete, idStr, ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "a.example.de") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	in.AccessListID = 0
	if _, err := a.saveHost(context.Background(), host.ID, in); err != nil {
		t.Fatal(err)
	}
	if w := do(a.handleDeleteAccess, http.MethodDelete, idStr, ""); w.Code != http.StatusOK {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if len(readConfig().Lists) != 0 {
		t.Error("Liste steht noch in der Datei")
	}
}

func TestGuardCountsLoginLockout(t *testing.T) {
	d := testDetector()
	var got []banDecision
	for i := 0; i < 40 && len(got) == 0; i++ {
		r := guardRow("203.0.113.40", "app.example.de", authLoginPath, 429, int64(1000+i))
		r.Method = "POST"
		got = feedAll(d, r)
	}
	if len(got) != 1 || got[0].Reason != banReasonAuth {
		t.Errorf("Passwort-Raten trotz Sperre nicht erkannt: %+v", got)
	}
}

func TestIPOnlyListInCaddyConfig(t *testing.T) {
	h := Host{Kind: kindProxy, Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true, SecurityHeaders: secHeadersOff, AccessListID: 3}
	render := func(s Settings) string {
		raw, _ := json.Marshal(hostRoute(h, s))
		return string(raw)
	}
	cfg := render(Settings{AccessRules: map[int64]accessRule{3: {Allow: []string{"10.0.0.0/8"}, Deny: []string{"10.1.1.1"}}}})
	for _, want := range []string{`"client_ip":{"ranges":["10.1.1.1"]}`, `"not":[{"client_ip":{"ranges":["10.0.0.0/8"]}}]`, `"status_code":403`} {
		if !strings.Contains(cfg, want) {
			t.Errorf("%q fehlt: %s", want, cfg)
		}
	}
	// Caddy prüft selbst, der Anmeldedienst bleibt außen vor.
	if strings.Contains(cfg, authListen) || strings.Contains(cfg, "search_regexp") {
		t.Errorf("Reine IP-Liste braucht den Dienst nicht: %s", cfg)
	}
	if a, b := strings.Index(cfg, "client_ip"), strings.Index(cfg, "10.0.0.1:80"); b < a {
		t.Errorf("Reihenfolge: %s", cfg)
	}
	// Liste fehlt: lieber zu als offen.
	missing := hostRoute(h, Settings{})
	routes := missing["handle"].([]any)[0].(obj)["routes"].([]any)
	if first, _ := json.Marshal(routes[0]); !strings.Contains(string(first), `"status_code":403`) || strings.Contains(string(first), "match") {
		t.Errorf("Fehlende Liste muss sperren: %s", first)
	}
	// Ohne erlaubte Adresse kommt niemand durch.
	empty := hostRoute(h, Settings{AccessRules: map[int64]accessRule{3: {}}})
	routes = empty["handle"].([]any)[0].(obj)["routes"].([]any)
	if first, _ := json.Marshal(routes[0]); !strings.Contains(string(first), `"status_code":403`) || strings.Contains(string(first), "match") {
		t.Errorf("Leere Liste muss sperren: %s", first)
	}
}

func TestMigrateHostAccess(t *testing.T) {
	a := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.sql.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(id int, domain, mode, allow string, list int) {
		exec(`INSERT INTO hosts(id,domains,scheme,upstream_host,upstream_port,created_at,updated_at,access_mode,ip_allow,access_list_id) VALUES(?,?,?,?,?,1,1,?,?,?)`, id, `["`+domain+`"]`, "http", "10.0.0.1", 80, mode, allow, list)
	}
	exec(`INSERT INTO access_lists(id,name,title,mode,allow,deny,session_hours,users,created_at,updated_at) VALUES(50,'Alt','','any','[]','["1.1.1.1"]',5,'[{"username":"anna","hash":"x","version":3}]',1,1)`)
	insert(1, "offen.de", accessPublic, "[]", 0)
	insert(2, "intern.de", accessInternal, "[]", 0)
	insert(3, "eigen.de", accessCustom, `["203.0.113.0/24"]`, 0)
	insert(4, "beides.de", accessInternal, "[]", 50)
	insert(5, "login.de", accessPublic, "[]", 50)
	if err := migrateHostAccess(a.db.sql); err != nil {
		t.Fatal(err)
	}
	if err := migrateInternalNetworks(a.db.sql); err != nil {
		t.Fatal(err)
	}
	lists, names, err := a.db.loadAccessRows(a.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]authList{}
	for _, l := range lists {
		byName[names[l.ID]] = l
	}
	intern, ok := byName["Intern"]
	if !ok || !intern.IsInternal || intern.Mode != authModeAll || len(intern.Users) != 0 || len(intern.Allow) != 4 {
		t.Fatalf("Intern: %+v", intern)
	}
	host := func(id int64) Host {
		h, err := a.db.GetHost(a.db.sql, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if host(1).AccessListID != 0 {
		t.Error("Öffentlich bleibt ohne Liste")
	}
	if host(2).AccessListID != intern.ID {
		t.Errorf("Intern: %d", host(2).AccessListID)
	}
	eigen := byName["IP-Regeln eigen.de"]
	if host(3).AccessListID != eigen.ID || len(eigen.Allow) != 1 || eigen.Allow[0] != "203.0.113.0/24" || eigen.IsInternal {
		t.Errorf("Eigene IP-Bereiche: %+v", eigen)
	}
	// Nichts darf offener werden: Beide Bedingungen gelten weiter, auch Sperren und Benutzer bleiben.
	both := byName["Alt und beides.de"]
	if host(4).AccessListID != both.ID || len(both.Allow) != 4 || both.IsInternal || both.Mode != authModeAll || len(both.Users) != 1 || both.Users[0].Version != 3 || len(both.Deny) != 1 {
		t.Errorf("Kombination: %+v", both)
	}
	if host(5).AccessListID != 50 {
		t.Errorf("Unverändert: %d", host(5).AccessListID)
	}
	// Nur einmal: Eine gelöschte Liste "Intern" kommt nicht wieder.
	before := len(lists)
	if err := migrateHostAccess(a.db.sql); err != nil {
		t.Fatal(err)
	}
	if lists, _, _ := a.db.loadAccessRows(a.db.sql); len(lists) != before {
		t.Errorf("Zweiter Lauf: %d statt %d", len(lists), before)
	}
}

func TestInternalNetworksComeFromTheList(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	if err := os.MkdirAll(filepath.Join(a.cfg.DataDir, authDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	// Selbst eingestellte Netze wandern mit.
	raw, _ := json.Marshal([]string{"10.20.0.0/16", "192.168.5.0/24"})
	if err := setSetting(a.db.sql, "internal_ranges", string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := migrateHostAccess(a.db.sql); err != nil {
		t.Fatal(err)
	}
	if err := migrateInternalNetworks(a.db.sql); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := a.db.sql.QueryRow(`SELECT id FROM access_lists WHERE is_internal=1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	idStr := strconv.FormatInt(id, 10)
	s, err := a.db.GetSettings(a.db.sql)
	if err != nil || len(s.InternalRanges) != 2 || s.InternalRanges[0] != "10.20.0.0/16" {
		t.Fatalf("%+v %v", s.InternalRanges, err)
	}
	put := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		r.SetPathValue("id", idStr)
		w := httptest.NewRecorder()
		a.handleUpdateAccess(w, r, "admin")
		return w
	}
	// Änderungen an der Liste gelten überall, Name und Art bleiben fest.
	if w := put(`{"name":"Anders","mode":"any","allow":["172.16.9.0/24"],"deny":["1.1.1.1"]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if s, _ := a.db.GetSettings(a.db.sql); len(s.InternalRanges) != 1 || s.InternalRanges[0] != "172.16.9.0/24" {
		t.Errorf("%+v", s.InternalRanges)
	}
	lists, names, _ := a.db.loadAccessRows(a.db.sql)
	if names[id] != internalListName || lists[0].Mode != authModeAll || len(lists[0].Deny) != 0 {
		t.Errorf("%+v %v", lists[0], names)
	}
	cs, err := a.caddySettings(a.db.sql)
	if err != nil || cs.AccessRules[id].Allow[0] != "172.16.9.0/24" || cs.AccessRules[id].HasUsers {
		t.Errorf("%+v %v", cs.AccessRules, err)
	}
	// Die Einstellungen kennen die Netze nicht mehr.
	settingsBody, _ := json.Marshal(s)
	if strings.Contains(string(settingsBody), "internal_ranges") {
		t.Errorf("Einstellungen: %s", settingsBody)
	}
	for name, body := range map[string]string{
		"ohne Netze":    `{"name":"Intern","mode":"all","allow":[]}`,
		"mit Benutzer":  `{"name":"Intern","mode":"all","allow":["10.0.0.0/8"],"users":[{"username":"a","password":"langesPasswort"}]}`,
		"falsches Netz": `{"name":"Intern","mode":"all","allow":["kein"]}`,
	} {
		if w := put(body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodDelete, "/", nil)
	r.SetPathValue("id", idStr)
	w := httptest.NewRecorder()
	a.handleDeleteAccess(w, r, "admin")
	if w.Code != http.StatusBadRequest {
		t.Errorf("Löschen: %d", w.Code)
	}
	// Ein Client kann eine andere Liste nicht zur internen machen.
	r = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"Fremd","mode":"all","allow":["8.8.8.8"],"is_internal":true}`))
	w = httptest.NewRecorder()
	a.handleCreateAccess(w, r, "admin")
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if s, _ := a.db.GetSettings(a.db.sql); s.InternalRanges[0] != "172.16.9.0/24" {
		t.Errorf("%+v", s.InternalRanges)
	}
}

func TestListUsersConflictWithPlainHosts(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	if err := os.MkdirAll(filepath.Join(a.cfg.DataDir, authDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := migrateHostAccess(a.db.sql); err != nil {
		t.Fatal(err)
	}
	var internalID int64
	if err := a.db.sql.QueryRow(`SELECT id FROM access_lists WHERE name='Intern'`).Scan(&internalID); err != nil {
		t.Fatal(err)
	}
	base := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, AccessListID: internalID}
	// Eine reine IP-Liste verträgt sich mit HTTP.
	plain := base
	plain.AllowHTTP = true
	h, err := a.saveHost(context.Background(), 0, plain)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"Intern","mode":"all","users":[{"username":"anna","password":"langesPasswort"}]}`))
	r.SetPathValue("id", strconv.FormatInt(internalID, 10))
	w := httptest.NewRecorder()
	a.handleUpdateAccess(w, r, "admin")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "a.example.de") {
		t.Errorf("Benutzer trotz HTTP: %d %s", w.Code, w.Body)
	}
	if _, err := a.saveHost(context.Background(), h.ID, base); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"Intern","mode":"all","users":[{"username":"anna","password":"langesPasswort"}]}`))
	r.SetPathValue("id", strconv.FormatInt(internalID, 10))
	w = httptest.NewRecorder()
	a.handleUpdateAccess(w, r, "admin")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	withUsers := base
	withUsers.AllowHTTP = true
	if _, err := a.saveHost(context.Background(), h.ID, withUsers); err == nil {
		t.Error("Benutzer über HTTP müsste scheitern")
	}
}

func TestMigrateHostPasswords(t *testing.T) {
	a := testApp(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("altesPasswort"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.sql.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(id int, domain, user, h string, list, plain int) {
		exec(`INSERT INTO hosts(id,domains,scheme,upstream_host,upstream_port,created_at,updated_at,basic_user,basic_hash,access_list_id,allow_http) VALUES(?,?,'http','10.0.0.1',80,1,1,?,?,?,?)`, id, `["`+domain+`"]`, user, h, list, plain)
	}
	exec(`INSERT INTO access_lists(id,name,title,mode,allow,deny,session_hours,users,use_internal,created_at,updated_at) VALUES(50,'Intern','','all','["1.2.3.4"]','["5.6.7.8"]',12,'[]',1,1,1)`)
	insert(1, "offen.de", "", "", 0, 0)
	insert(2, "pw.de", "anna", string(hash), 0, 1)
	insert(3, "beides.de", "bert", string(hash), 50, 0)
	if err := migrateHostPasswords(a.db.sql); err != nil {
		t.Fatal(err)
	}
	if err := migrateInternalNetworks(a.db.sql); err != nil {
		t.Fatal(err)
	}
	lists, names, err := a.db.loadAccessRows(a.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]authList{}
	for _, l := range lists {
		byName[names[l.ID]] = l
	}
	get := func(id int64) Host {
		h, err := a.db.GetHost(a.db.sql, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if get(1).AccessListID != 0 {
		t.Error("Ohne Passwort bleibt der Host ohne Liste")
	}
	pw := byName["Passwort pw.de"]
	if h := get(2); h.AccessListID != pw.ID || h.AllowHTTP {
		t.Errorf("%+v", h)
	}
	if len(pw.Users) != 1 || pw.Users[0].Username != "anna" || bcrypt.CompareHashAndPassword([]byte(pw.Users[0].Hash), []byte("altesPasswort")) != nil {
		t.Errorf("Das alte Passwort muss gelten: %+v", pw)
	}
	// Die IP-Beschränkung bleibt zusätzlich bestehen.
	both := byName["Passwort beides.de"]
	if get(3).AccessListID != both.ID || both.Mode != authModeAll || len(both.Allow) != 5 || len(both.Deny) != 1 || len(both.Users) != 1 {
		t.Errorf("%+v", both)
	}
	before := len(lists)
	if err := migrateHostPasswords(a.db.sql); err != nil {
		t.Fatal(err)
	}
	if lists, _, _ := a.db.loadAccessRows(a.db.sql); len(lists) != before {
		t.Error("Nur einmal")
	}
}

func writeStoredCert(t *testing.T, root, authority, name string, notAfter time.Time) (string, string) {
	t.Helper()
	cert, key := testCert(t, []string{name}, notAfter, false)
	dir := filepath.Join(root, authority, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for ext, data := range map[string]string{".crt": cert, ".key": key} {
		if err := os.WriteFile(filepath.Join(dir, name+ext), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

func TestAcmeExport(t *testing.T) {
	root, export := t.TempDir(), t.TempDir()
	now := time.Now()
	a := "acme-v02.api.letsencrypt.org-directory"
	cert, key := writeStoredCert(t, root, a, "mail.example.de", now.Add(60*24*time.Hour))
	writeStoredCert(t, root, a, "geheim.example.de", now.Add(60*24*time.Hour))
	if err := os.WriteFile(filepath.Join(export, "fremd.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := exportOnce(root, export, []string{"mail.example.de", "fehlt.example.de", "../geheim.example.de", "/etc/passwd", "geheim.example.de/../..", "*.example.de", "x.internal"}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 1 || st["mail.example.de"].Fingerprint == "" || st["mail.example.de"].NotAfter == 0 {
		t.Fatalf("%+v", st)
	}
	got, _ := os.ReadFile(filepath.Join(export, "mail.example.de", acmeChainFile))
	gotKey, _ := os.ReadFile(filepath.Join(export, "mail.example.de", acmeKeyFile))
	if string(got) != cert || string(gotKey) != key {
		t.Error("Dateien stimmen nicht")
	}
	if fi, err := os.Stat(filepath.Join(export, "mail.example.de", acmeKeyFile)); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(export, "geheim.example.de")); !os.IsNotExist(err) {
		t.Error("Nicht gewünschtes Zertifikat wurde kopiert")
	}
	// Unverändert: Der Zeitstempel bleibt, die Dateien auch.
	again, err := exportOnce(root, export, []string{"mail.example.de"}, now.Add(time.Hour), false)
	if err != nil || again["mail.example.de"].UpdatedAt != st["mail.example.de"].UpdatedAt {
		t.Errorf("%+v %v", again, err)
	}
	// Erneuert: neue Dateien.
	newCert, _ := writeStoredCert(t, root, a, "mail.example.de", now.Add(90*24*time.Hour))
	renewed, err := exportOnce(root, export, []string{"mail.example.de"}, now.Add(2*time.Hour), false)
	if err != nil || renewed["mail.example.de"].Fingerprint == st["mail.example.de"].Fingerprint {
		t.Fatalf("%+v %v", renewed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(export, "mail.example.de", acmeChainFile)); string(got) != newCert {
		t.Error("Erneuertes Zertifikat fehlt")
	}
	// Bei mehreren Ausstellern gilt das längste.
	long, _ := writeStoredCert(t, root, "acme.zerossl.com-v2-dv90", "mail.example.de", now.Add(200*24*time.Hour))
	if _, err := exportOnce(root, export, []string{"mail.example.de"}, now.Add(3*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(export, "mail.example.de", acmeChainFile)); string(got) != long {
		t.Error("Längstes Zertifikat nicht gewählt")
	}
	// Zertifikate der lokalen CA sind nichts für andere Anwendungen.
	writeStoredCert(t, root, "local", "lokal.example.de", now.Add(300*24*time.Hour))
	if st, err := exportOnce(root, export, []string{"lokal.example.de"}, now, false); err != nil || len(st) != 0 {
		t.Errorf("Lokales Zertifikat: %+v %v", st, err)
	}
	// Schlüssel passt nicht: nicht ausgeben.
	_, other := testCert(t, []string{"kaputt.example.de"}, now.Add(time.Hour), false)
	writeStoredCert(t, root, a, "kaputt.example.de", now.Add(time.Hour))
	if err := os.WriteFile(filepath.Join(root, a, "kaputt.example.de", "kaputt.example.de.key"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := exportOnce(root, export, []string{"kaputt.example.de"}, now, false); err != nil || len(st) != 0 {
		t.Errorf("%+v %v", st, err)
	}
	// Entfernt: Der Ordner verschwindet, Fremdes bleibt.
	if _, err := os.Stat(filepath.Join(export, "mail.example.de")); !os.IsNotExist(err) {
		t.Error("Nicht mehr gewünschter Ordner blieb")
	}
	if _, err := os.Stat(filepath.Join(export, "fremd.txt")); err != nil {
		t.Error("Fremde Datei gelöscht")
	}
}

func TestAcmeInCaddyConfig(t *testing.T) {
	type policy struct {
		Subjects []string         `json:"subjects"`
		Issuers  []map[string]any `json:"issuers"`
	}
	build := func(hosts []Host, s Settings) (automate []string, policies []policy) {
		t.Helper()
		raw, err := BuildCaddyConfig(hosts, s, "/tmp/a")
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Apps struct {
				TLS struct {
					Certificates struct {
						Automate []string `json:"automate"`
					} `json:"certificates"`
					Automation struct {
						Policies []policy `json:"policies"`
					} `json:"automation"`
				} `json:"tls"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.Apps.TLS.Certificates.Automate, cfg.Apps.TLS.Automation.Policies
	}
	has := func(list []string, name string) int {
		n := 0
		for _, x := range list {
			if x == name {
				n++
			}
		}
		return n
	}
	const name = "mail.example.de"
	base := Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404, ACMENames: []string{name}}
	if auto, _ := build(nil, base); has(auto, name) != 1 || has(auto, legacyDefaultCertName) != 0 {
		t.Errorf("Automate: %v", auto)
	}
	// Auch wenn die Standardseite die Verbindung schließt und sonst nichts automatisiert wird.
	drop := base
	drop.DefaultAction = defaultActionDrop
	if auto, _ := build(nil, drop); has(auto, name) != 1 {
		t.Errorf("Automate bei drop: %v", auto)
	}
	// Mit Länderregel wird nur über Port 80 geprüft, das muss auch hier gelten.
	geo := base
	geo.GeoCountries = []string{"RU"}
	host := Host{Kind: kindProxy, Domains: []string{name}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}
	for _, hosts := range [][]Host{nil, {host}} {
		auto, policies := build(hosts, geo)
		if has(auto, name) != 1 {
			t.Errorf("Automate: %v", auto)
		}
		found := 0
		for _, p := range policies {
			if c := has(p.Subjects, name); c > 0 {
				found += c
				if !strings.Contains(fmt.Sprint(p.Issuers), "tls-alpn") {
					t.Errorf("Regel ohne Einschränkung: %+v", p)
				}
			}
		}
		// Steht auch bei einem gleichnamigen Host nur einmal drin.
		if found != 1 {
			t.Errorf("%d Hosts: Domain %d-mal in den Regeln: %+v", len(hosts), found, policies)
		}
	}
}

func TestAcmeAPI(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy", "caddy.json")
	if err := os.MkdirAll(filepath.Dir(a.cfg.CaddyConfig), 0o755); err != nil {
		t.Fatal(err)
	}
	a.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if !strings.HasSuffix(host, ".") {
			t.Errorf("%s: Ohne Punkt am Ende greift die Suchdomain", host)
		}
		if strings.HasPrefix(host, "kein-dns") {
			return nil, errors.New("nicht gefunden")
		}
		return []string{"203.0.113.1"}, nil
	}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.handleCreateAcme(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), "admin")
		return w
	}
	for _, bad := range []string{
		`{"domain":""}`, `{"domain":"*.example.de"}`, `{"domain":"nas.internal"}`, `{"domain":"x.local"}`, `{"domain":"../../etc"}`, `{"domain":"1.2.3.4"}`, `{"domain":"nas"}`,
		`{"domain":"kein-dns.example.de"}`, `{"domain":"a.example.de","note":"` + strings.Repeat("x", 201) + `"}`,
	} {
		if w := post(bad); w.Code != http.StatusBadRequest {
			t.Errorf("%.60s: %d", bad, w.Code)
		}
	}
	w := post(`{"domain":"Mail.Example.de","note":"Mailserver"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var c AcmeCert
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || c.Domain != "mail.example.de" {
		t.Fatalf("%+v %v", c, err)
	}
	if w := post(`{"domain":"mail.example.de"}`); w.Code != http.StatusBadRequest {
		t.Errorf("Doppelt: %d", w.Code)
	}
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(a.cfg.CaddyConfig), acmeWantedName))
	if string(raw) != `["mail.example.de"]` {
		t.Errorf("Wunschliste: %s", raw)
	}
	if s, _ := a.caddySettings(a.db.sql); len(s.ACMENames) != 1 {
		t.Errorf("%+v", s.ACMENames)
	}
	dl := func(id, file string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("id", id)
		r.SetPathValue("file", file)
		w := httptest.NewRecorder()
		a.handleDownloadAcme(w, r, "admin")
		return w
	}
	idStr := strconv.FormatInt(c.ID, 10)
	if w := dl(idStr, acmeChainFile); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "noch nicht") {
		t.Errorf("Vor der Ausstellung: %d %s", w.Code, w.Body)
	}
	dir := filepath.Join(a.acmeExportDir(), c.Domain)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for f, data := range map[string]string{acmeChainFile: "KETTE", acmeKeyFile: "SCHLUESSEL"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(data), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	w = dl(idStr, acmeKeyFile)
	if w.Code != http.StatusOK || w.Body.String() != "SCHLUESSEL" || !strings.Contains(w.Header().Get("Content-Disposition"), "mail.example.de.privkey.pem") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	for _, file := range []string{"../../pk95proxy.db", "status.json", "x"} {
		if w := dl(idStr, file); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", file, w.Code)
		}
	}
	if w := dl("999", acmeChainFile); w.Code != http.StatusNotFound {
		t.Errorf("Unbekannte ID: %d", w.Code)
	}
	if w := dl("x", acmeChainFile); w.Code != http.StatusBadRequest {
		t.Errorf("Ungültige ID: %d", w.Code)
	}
	// Status erscheint in der Liste.
	if err := os.WriteFile(filepath.Join(a.acmeExportDir(), acmeStatusName), []byte(`{"mail.example.de":{"fingerprint":"abc","not_after":123}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	a.handleListAcme(list, httptest.NewRequest(http.MethodGet, "/", nil), "admin")
	if !strings.Contains(list.Body.String(), `"fingerprint":"abc"`) || !strings.Contains(list.Body.String(), `"path":"`+dir+`"`) {
		t.Errorf("%s", list.Body)
	}
	r := httptest.NewRequest(http.MethodDelete, "/", nil)
	r.SetPathValue("id", idStr)
	del := httptest.NewRecorder()
	a.handleDeleteAcme(del, r, "admin")
	if del.Code != http.StatusOK {
		t.Fatalf("%d %s", del.Code, del.Body)
	}
	raw, _ = os.ReadFile(filepath.Join(filepath.Dir(a.cfg.CaddyConfig), acmeWantedName))
	if string(raw) != "[]" {
		t.Errorf("Wunschliste: %s", raw)
	}
}

func TestAcmeNotification(t *testing.T) {
	a, f, _ := notifyApp(t)
	enableTelegram(t, a)
	write := func(body string) {
		t.Helper()
		if err := os.MkdirAll(a.acmeExportDir(), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(a.acmeExportDir(), acmeStatusName), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"a.example.de":{"fingerprint":"1"}}`)
	a.notifyAcme(context.Background())
	if len(f.texts) != 1 || !strings.Contains(f.texts[0], "a.example.de: ausgestellt") {
		t.Fatalf("%v", f.texts)
	}
	a.notifyAcme(context.Background())
	if len(f.texts) != 1 {
		t.Errorf("Unverändert darf nichts kommen: %v", f.texts)
	}
	write(`{"a.example.de":{"fingerprint":"2"}}`)
	a.notifyAcme(context.Background())
	if len(f.texts) != 2 || !strings.Contains(f.texts[1], "erneuert") {
		t.Errorf("%v", f.texts)
	}
}

// checkJSBrackets findet fehlende Klammern. Node gibt es auf dem Server nicht, und ein Syntaxfehler in
// einem Seitenskript legt die Seite lahm. Die Installation bricht bei einem fehlgeschlagenen Test ab.
func checkJSBrackets(src string) error {
	type open struct {
		ch   byte
		line int
		tmpl bool
	}
	var stack []open
	line, i := 1, 0
	prev := byte(';')
	word := ""
	scanTemplate := func() error {
		for ; i < len(src); i++ {
			switch src[i] {
			case '\\':
				i++
			case '\n':
				line++
			case '`':
				return nil
			case '$':
				if i+1 < len(src) && src[i+1] == '{' {
					i++
					stack = append(stack, open{'}', line, true})
					return nil
				}
			}
		}
		return fmt.Errorf("Zeile %d: Template endet nicht", line)
	}
	for ; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\n':
			line++
			continue
		case c == ' ' || c == '\t' || c == '\r':
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			line++
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return fmt.Errorf("Zeile %d: Kommentar endet nicht", line)
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 3
			continue
		case c == '/' && (strings.IndexByte("(,=:[!&|?{};", prev) >= 0 || word == "return"):
			class := false
			for i++; i < len(src) && (src[i] != '/' || class); i++ {
				switch src[i] {
				case '\\':
					i++
				case '[':
					class = true
				case ']':
					class = false
				case '\n':
					return fmt.Errorf("Zeile %d: Regulärer Ausdruck endet nicht", line)
				}
			}
		case c == '"' || c == '\'':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				} else if src[i] == '\n' {
					return fmt.Errorf("Zeile %d: Text endet nicht", line)
				}
			}
		case c == '`':
			i++
			if err := scanTemplate(); err != nil {
				return err
			}
		case c == '(' || c == '[' || c == '{':
			stack = append(stack, open{map[byte]byte{'(': ')', '[': ']', '{': '}'}[c], line, false})
		case c == ')' || c == ']' || c == '}':
			if len(stack) == 0 {
				return fmt.Errorf("Zeile %d: %c ohne Gegenstück", line, c)
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.ch != c {
				return fmt.Errorf("Zeile %d: %c gefunden, %c aus Zeile %d erwartet", line, c, top.ch, top.line)
			}
			if top.tmpl {
				i++
				if err := scanTemplate(); err != nil {
					return err
				}
			}
		}
		if isWord := c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'; isWord {
			word += string(c)
		} else {
			word = ""
		}
		prev = c
	}
	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return fmt.Errorf("Zeile %d: %c fehlt", top.line, top.ch)
	}
	return nil
}

func TestWebScriptsBalanced(t *testing.T) {
	// Die Skripte der Oberfläche in web/static; PK95 Design (web/ui) kommt fertig gebaut.
	var files []string
	for _, dir := range []string{"web/static"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(path, ".js") {
				files = append(files, path)
			}
			return err
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if len(files) < 2 {
		t.Fatalf("%v", files)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkJSBrackets(string(raw)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	for src, ok := range map[string]bool{
		"f(a, [1], {b: 2});":                 true,
		"const s = `x${f(`y${z}`)})`;":       true,
		"x.replace(/[)/]\\//g, \")\"); // )": true,
		"const a = b / c; d(e / f);":         true,
		"/* ( */ f(')');":                    true,
		"h(a, h(b));\nh(a, h(b);":            false,
		"f(g);)":                             false,
		"f([);":                              false,
		"`${f(}`":                            false,
	} {
		if err := checkJSBrackets(src); (err == nil) != ok {
			t.Errorf("%q: %v", src, err)
		}
	}
}

func TestParseBlocklistFormats(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"Text":     {"# Kommentar 9.9.9.9\n203.0.113.5\n198.51.100.0/24 ; SBL1 8.8.8.8\n2001:db8::/32\n", []string{"203.0.113.5/32", "198.51.100.0/24", "2001:db8::/32"}},
		"Spamhaus": {`{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` + "\n" + `{"type":"metadata","timestamp":1794000000}`, []string{"1.10.16.0/20"}},
		"AWS":      {`{"syncToken":"1794","createDate":"2026-11-07-00-12-03","prefixes":[` + "\n" + `{"ip_prefix":"3.4.12.4/32","region":"eu-west-1","service":"AMAZON"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f14::/35"}]}`, []string{"3.4.12.4/32", "2600:1f14::/35"}},
		"CSV":      {"5.101.96.0/20,NL,NL-NH,Amsterdam,1098 XH\n", []string{"5.101.96.0/20"}},
		"Maskiert": {"5.101.96.7/20\n::ffff:9.9.9.9\n", []string{"5.101.96.0/20", "9.9.9.9/32"}},
		"Unsinn":   {"12:30:45 dead:beef 1.2.3 300.1.1.1 1.2.3.4/33 ::\n<html>abc.def</html>", nil},
		"Zu groß":  {"0.0.0.0/0\n128.0.0.0/1\n1.0.0.0/7\n2000::/3\n", nil},
		"Privat":   {"10.0.0.0/8\n192.168.1.1\n127.0.0.1\n172.16.0.0/12\nfc00::/7\nfe80::1\n", nil},
	}
	for name, c := range cases {
		list, _ := parseBlocklist([]byte(c.body))
		got := []string{}
		for _, p := range list {
			got = append(got, p.String())
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: %v, erwartet %v", name, got, c.want)
		}
	}
}

func TestSubtractRanges(t *testing.T) {
	r := func(a, b string) addrRange { return addrRange{netip.MustParseAddr(a), netip.MustParseAddr(b)} }
	in := []addrRange{r("1.0.0.0", "1.0.0.255"), r("2.0.0.0", "2.0.0.10"), r("3.0.0.0", "3.0.0.10"), r("4.0.0.0", "4.0.0.10")}
	ex := []addrRange{r("1.0.0.10", "1.0.0.20"), r("1.0.0.30", "1.0.0.30"), r("2.0.0.0", "2.0.0.10"), r("3.0.0.5", "3.0.0.20"), r("255.255.255.0", "255.255.255.255")}
	got := []string{}
	for _, x := range subtractRanges(in, ex) {
		got = append(got, x.from.String()+"-"+x.to.String())
	}
	want := "1.0.0.0-1.0.0.9,1.0.0.21-1.0.0.29,1.0.0.31-1.0.0.255,3.0.0.0-3.0.0.4,4.0.0.0-4.0.0.10"
	if strings.Join(got, ",") != want {
		t.Errorf("%v", got)
	}
	if out := subtractRanges([]addrRange{r("255.255.255.200", "255.255.255.255")}, ex[4:]); len(out) != 0 {
		t.Errorf("Ende des Adressraums: %v", out)
	}
}

func TestBlocklistRefreshAndPublish(t *testing.T) {
	var body atomic.Value
	var status atomic.Int64
	var hits atomic.Int64
	body.Store("203.0.113.5\n198.51.100.0/24\n10.0.0.0/8\n0.0.0.0/0\n192.0.2.7\n")
	status.Store(200)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
		fmt.Fprint(w, body.Load())
	}))
	t.Cleanup(srv.Close)
	a := testApp(t)
	a.blocklistHTTP = srv.Client()
	a.cfg.AgentDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(a.cfg.AgentDir, "request"), 0o755); err != nil {
		t.Fatal(err)
	}
	guard := defaultGuardConfig()
	guard.Exempt = []string{"192.0.2.7"}
	raw, _ := json.Marshal(guard)
	if err := setSetting(a.db.sql, "guard_config", string(raw)); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(a.cfg.AgentDir, "request", blocklistDataName)
	request := filepath.Join(a.cfg.AgentDir, "request", blocklistRequestName)
	ctx := context.Background()
	now := time.Now()
	sync := func(at time.Time) {
		t.Helper()
		if err := a.refreshBlocklists(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := a.publishBlocklists(); err != nil {
			t.Fatal(err)
		}
	}
	// Alles aus: kein Abruf, keine Datei, kein Auftrag.
	sync(now)
	if hits.Load() != 0 {
		t.Errorf("Abrufe ohne Schalter: %d", hits.Load())
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Error("Datei ohne eingeschaltete Liste")
	}
	cfg := BlocklistConfig{Enabled: []string{"custom-x"}, Custom: []CustomBlocklist{{ID: "custom-x", Name: "X", URL: srv.URL + "/l"}}}
	if err := saveBlocklistConfig(a.db.sql, cfg); err != nil {
		t.Fatal(err)
	}
	sync(now)
	got, err := os.ReadFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "198.51.100.0-198.51.100.255\n203.0.113.5\n" {
		t.Errorf("Inhalt: %s", got)
	}
	if _, err := os.Stat(request); err != nil {
		t.Error("Kein Auftrag für den Agenten")
	}
	// Nicht fällig: kein neuer Abruf und kein neuer Auftrag.
	if err := os.Remove(request); err != nil {
		t.Fatal(err)
	}
	before := hits.Load()
	sync(now.Add(time.Hour))
	if hits.Load() != before {
		t.Error("Abruf vor Ablauf der Frist")
	}
	if _, err := os.Stat(request); !os.IsNotExist(err) {
		t.Error("Auftrag ohne Änderung")
	}
	// Quelle kaputt oder Fehlerseite: letzte Fassung bleibt, Fehler sichtbar.
	for i, bad := range []struct {
		code int
		text string
	}{{500, "kaputt"}, {200, "<html>Wartung</html>"}} {
		status.Store(int64(bad.code))
		body.Store(bad.text)
		at := now.Add(blocklistRefresh + time.Duration(i+1)*blocklistRetry)
		sync(at)
		if again, _ := os.ReadFile(data); string(again) != string(got) {
			t.Errorf("Fall %d: Liste verändert: %s", i, again)
		}
		view, err := a.blocklistOverview()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range view["lists"].([]blocklistView) {
			if l.ID == "custom-x" {
				found = true
				if l.Error == "" || l.FetchedAt == 0 || l.Count != 3 {
					t.Errorf("Fall %d: %+v", i, l)
				}
			}
		}
		if !found {
			t.Error("Liste fehlt in der Übersicht")
		}
	}
	// Wieder gesund: neue Fassung gilt.
	status.Store(200)
	body.Store("203.0.113.9\n")
	sync(now.Add(blocklistRefresh + 4*blocklistRetry))
	if again, _ := os.ReadFile(data); string(again) != "203.0.113.9\n" {
		t.Errorf("Nach Erholung: %s", again)
	}
	// Ausschalten: Sperren weg, alte Datei weg.
	cfg.Enabled = []string{}
	if err := saveBlocklistConfig(a.db.sql, cfg); err != nil {
		t.Fatal(err)
	}
	sync(now.Add(blocklistRefresh + 5*blocklistRetry))
	if again, err := os.ReadFile(data); err != nil || len(again) != 0 {
		t.Errorf("Nach dem Ausschalten: %q %v", again, err)
	}
	if _, err := os.Stat(a.feedPath(srv.URL + "/l")); !os.IsNotExist(err) {
		t.Error("Alte Liste blieb liegen")
	}
}

func TestBlocklistRedirectAndSize(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "203.0.113.1\n") }))
	t.Cleanup(plain.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gross" {
			w.Write(bytes.Repeat([]byte("203.0.113.1\n"), maxBlocklistDownload/12+2))
			return
		}
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	a := testApp(t)
	a.blocklistHTTP = &http.Client{Transport: srv.Client().Transport, CheckRedirect: blocklistHTTPClient().CheckRedirect}
	if _, err := a.downloadFeed(context.Background(), srv.URL+"/weiter"); err == nil {
		t.Error("Weiterleitung auf HTTP akzeptiert")
	}
	if _, err := a.downloadFeed(context.Background(), srv.URL+"/gross"); err == nil {
		t.Error("Zu große Liste akzeptiert")
	}
}

func TestBlocklistAgent(t *testing.T) {
	f := newFakeAgent(t)
	ctx := context.Background()
	data := filepath.Join(f.agent.requestDir(), blocklistDataName)
	nftLoads := func() int {
		n := 0
		for _, c := range f.calls {
			if strings.HasPrefix(c, "nft -f") {
				n++
			}
		}
		return n
	}
	status := func() BlocklistStatus {
		t.Helper()
		var st BlocklistStatus
		raw, err := os.ReadFile(filepath.Join(f.agent.dir, blocklistStatusName))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	// Beim Booten ohne Datei: keine leere Tabelle.
	f.agent.runBlocklists(ctx, true)
	if nftLoads() != 0 {
		t.Errorf("%v", f.calls)
	}
	if err := os.WriteFile(data, []byte("203.0.113.5\n198.51.100.0-198.51.100.255\n9.255.255.250-10.0.0.5\n192.168.0.1-192.168.0.9\n2001:db8::1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.agent.requestDir(), blocklistRequestName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.agent.runBlocklists(ctx, false)
	if nftLoads() != 1 {
		t.Fatalf("%v", f.calls)
	}
	if _, err := os.Stat(filepath.Join(f.agent.requestDir(), blocklistRequestName)); !os.IsNotExist(err) {
		t.Error("Auftrag nicht entfernt")
	}
	if st := status(); st.Networks != 4 || st.Error != "" {
		t.Errorf("%+v", st)
	}
	rules, err := os.ReadFile(filepath.Join(f.agent.dir, "blocklists.nft"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(rules)
	for _, want := range []string{"203.0.113.5,", "198.51.100.0-198.51.100.255,", "9.255.255.250-9.255.255.255,", "2001:db8::1,", "tcp dport 443", "udp dport 443", "flush set inet pk95proxy_blocklists listed4"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q fehlt:\n%s", want, text)
		}
	}
	for _, bad := range []string{"10.0.0.", "192.168.", "dport 80", "{ 80"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q gehört nicht hinein:\n%s", bad, text)
		}
	}
	// Unverändert: nur den Zähler lesen. Beim Booten immer laden.
	f.agent.runBlocklists(ctx, false)
	if nftLoads() != 1 {
		t.Errorf("Unnötig neu geladen: %v", f.calls)
	}
	f.agent.runBlocklists(ctx, true)
	if nftLoads() != 2 {
		t.Errorf("Beim Booten nicht geladen: %v", f.calls)
	}
	// Ungültige Datei: bisheriges Regelwerk bleibt, Fehler sichtbar.
	for _, bad := range []string{"203.0.113.5\nrm -rf /\n", "1.2.3.9-1.2.3.1\n", "1.2.3.4-2001:db8::1\n", "1.2.3.4; flush ruleset\n", "fe80::1%eth0\n"} {
		if err := os.WriteFile(data, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		before := nftLoads()
		f.agent.runBlocklists(ctx, false)
		if nftLoads() != before {
			t.Errorf("%q wurde geladen", bad)
		}
		if st := status(); st.Error == "" || st.Networks != 4 {
			t.Errorf("%q: %+v", bad, st)
		}
	}
}

func TestBlocklistHTTP01Only(t *testing.T) {
	host := Host{Kind: kindProxy, Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}
	base := Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}
	raw, err := BuildCaddyConfig([]Host{host}, base, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "tls-alpn") {
		t.Error("Ohne Liste keine Einschränkung")
	}
	base.Blocklists = true
	if raw, _ = BuildCaddyConfig([]Host{host}, base, "/tmp/a"); !strings.Contains(string(raw), "tls-alpn") {
		t.Error("Mit Liste darf Caddy nicht über Port 443 prüfen lassen")
	}
}

func TestBlocklistAPI(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy", "caddy.json")
	if err := os.MkdirAll(filepath.Dir(a.cfg.CaddyConfig), 0o755); err != nil {
		t.Fatal(err)
	}
	put := func(id, body string) int {
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		a.handlePutBlocklist(w, r, "admin")
		return w.Code
	}
	if c := put("gibt-es-nicht", `{"enabled":true}`); c != http.StatusNotFound {
		t.Errorf("Unbekannte Liste: %d", c)
	}
	if c := put("all", `{"enabled":true}`); c != http.StatusOK {
		t.Fatalf("%d", c)
	}
	list := func() map[string]blocklistView {
		t.Helper()
		w := httptest.NewRecorder()
		a.handleGetBlocklists(w, httptest.NewRequest(http.MethodGet, "/", nil), "admin")
		var out struct {
			Lists []blocklistView `json:"lists"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		m := map[string]blocklistView{}
		for _, l := range out.Lists {
			m[l.ID] = l
		}
		return m
	}
	m := list()
	if !m["all"].Enabled || !m["all"].Recommended || m["firehol"].IncludedBy != "Gesamtliste" || m["firehol"].Enabled || !m["firehol"].Pending {
		t.Errorf("%+v / %+v", m["all"], m["firehol"])
	}
	if m["tor"].IncludedBy != "" || m["cloud"].IncludedBy != "" || m["aibots"].IncludedBy != "" {
		t.Error("Tor, Cloud und KI-Bots gehören nicht in die Gesamtliste")
	}
	cfg, _ := a.db.loadBlocklistConfig(a.db.sql)
	urls := strings.Join(wantedBlocklistURLs(cfg), " ")
	if !strings.Contains(urls, "firehol_level1") || !strings.Contains(urls, "spamhaus") || strings.Contains(urls, "torproject") || strings.Contains(urls, "amazonaws") {
		t.Errorf("%s", urls)
	}
	if s, _ := a.caddySettings(a.db.sql); !s.Blocklists {
		t.Error("Caddy erfährt nichts von der Liste")
	}
	add := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.handleAddBlocklist(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), "admin")
		return w
	}
	for _, bad := range []string{`{"name":"x","url":"http://example.de/l"}`, `{"name":"x","url":"ftp://example.de"}`, `{"name":"x","url":"https://"}`, `{"name":"x","url":"https://u:p@example.de/l"}`, `{"name":"","url":"https://example.de/l"}`, `{"name":"x","url":"https://lists.blocklist.de/lists/all.txt"}`} {
		if w := add(bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	w := add(`{"name":"Meine","url":"https://example.de/l.txt"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var item CustomBlocklist
	if err := json.Unmarshal(w.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	if m := list()[item.ID]; !m.Custom || !m.Enabled {
		t.Errorf("%+v", m)
	}
	del := func(id string) int {
		r := httptest.NewRequest(http.MethodDelete, "/", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		a.handleDeleteBlocklist(w, r, "admin")
		return w.Code
	}
	if c := del("firehol"); c != http.StatusNotFound {
		t.Errorf("Eingebaute Liste gelöscht: %d", c)
	}
	if c := del(item.ID); c != http.StatusOK {
		t.Errorf("%d", c)
	}
	if _, ok := list()[item.ID]; ok {
		t.Error("Liste blieb")
	}
	if c := put("all", `{"enabled":false}`); c != http.StatusOK {
		t.Fatalf("%d", c)
	}
	if s, _ := a.caddySettings(a.db.sql); s.Blocklists {
		t.Error("Einschränkung blieb")
	}
}

// Nur von Hand: PK95PROXY_LIVE_FEEDS=/pfad/regeln.nft go test -run TestBlocklistLiveFeeds
func TestBlocklistLiveFeeds(t *testing.T) {
	out := os.Getenv("PK95PROXY_LIVE_FEEDS")
	if out == "" {
		t.Skip("nur auf Wunsch")
	}
	a := testApp(t)
	all := []netip.Prefix{}
	for _, d := range blocklistCatalog {
		for _, u := range d.URLs {
			list, err := a.downloadFeed(context.Background(), u)
			if err != nil {
				t.Errorf("%s: %v", u, err)
				continue
			}
			t.Logf("%-12s %6d %s", d.ID, len(list), u)
			all = append(all, list...)
		}
	}
	v4, v6 := splitFamilies(all)
	never4, never6 := addNeverBlocked(nil, nil)
	v4, v6 = subtractRanges(v4, never4), subtractRanges(v6, never6)
	t.Logf("zusammen %d IPv4- und %d IPv6-Bereiche", len(v4), len(v6))
	if err := os.WriteFile(out, []byte(buildBlocklistRules(v4, v6)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExploitRules(t *testing.T) {
	path := regexp.MustCompile(joinRegex(exploitPathRules))
	query := regexp.MustCompile(joinRegex(exploitQueryRules))
	agent := regexp.MustCompile(joinRegex(exploitAgentRules))
	check := func(name string, re *regexp.Regexp, blocked, allowed []string) {
		for _, x := range blocked {
			if !re.MatchString(x) {
				t.Errorf("%s: %q muss blockiert werden", name, x)
			}
		}
		for _, x := range allowed {
			if re.MatchString(x) {
				t.Errorf("%s: %q darf nicht blockiert werden", name, x)
			}
		}
	}
	check("Pfad", path,
		[]string{"/.git", "/.git/", "/.git/config", "/app/.git/HEAD", "/.GIT/config", "/.env", "/.env.local", "/.env.bak", "/app/.ENV", "/.env/", "/wp-config.php", "/blog/wp-config.php", "/wp-config.php.bak", "/wp-config.php~", "/WP-CONFIG.PHP"},
		[]string{"/", "/repo.git", "/user/repo.git/info/refs", "/.gitignore", "/.github/workflows/a.yml", "/.environment", "/env", "/my.env", "/wp-config", "/wp-config.php.d/x", "/.well-known/acme-challenge/abc", "/api/webhook/3d7bb"})
	check("Abfrage", query,
		[]string{"id=1 union select 1,2(", "id=1+UNION+SELECT+version()", "a=union+all+select+1", "x=concat(1,2)", "u=http://evil.example/a.txt", "f=../../etc/passwd", "f=/a/b/", "q=%3Cscript%3Ealert(1)%3C/script%3E", "q=<SCRIPT>", "GLOBALS=1", "GLOBALS[x]=1", "_REQUEST[x]=1", "f=/proc/self/environ", "mosConfig_absolute_path=1", "a=base64_decode(x)", "q=viagra", "q=blue+pill&x=tramadol"},
		[]string{"", "page=2", "u=https://example.de/a", "redirect_uri=https%3A%2F%2Fa.de%2Fcb", "redirect_uri=http%3A%2F%2Fa.de%2Fcb", "next=/dashboard/settings", "q=unions", "q=reunion", "sort=name&dir=asc", "q=Viagra", "globals=1"})
	check("User-Agent", agent,
		[]string{"libwww-perl/6.05", "Mozilla Indy Library", "GetRight/6", "Go!Zilla", "TurnitinBot/3.0"},
		[]string{"", "Mozilla/5.0 (Macintosh)", "curl/8.14", "Home Assistant/2026.10.3", "Jellyfin-Web", "Go-http-client/1.1"})
}

func TestExploitRouteInConfig(t *testing.T) {
	host := Host{ID: 1, Kind: kindProxy, Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}
	base := Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404, AccessRules: map[int64]accessRule{7: {Allow: []string{"10.0.0.0/8"}}}}
	raw, err := BuildCaddyConfig([]Host{host}, base, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wp-config") {
		t.Error("Ab Werk muss der Filter aus sein")
	}
	host.BlockExploits = true
	host.AccessListID = 7
	raw, err = BuildCaddyConfig([]Host{host}, base, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"path_regexp", "vars_regexp", "{http.request.uri.query}", "header_regexp", "User-Agent", "libwww-perl"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q fehlt", want)
		}
	}
	if strings.Index(text, "wp-config") > strings.Index(text, `"client_ip"`) {
		t.Error("Der Filter muss vor der Zugriffsliste stehen")
	}
	// Nur für Reverse Proxys.
	dead := host
	dead.Kind = kindDead
	if raw, _ := BuildCaddyConfig([]Host{dead}, base, "/tmp/a"); strings.Contains(string(raw), "wp-config") {
		t.Error("404-Host mit Filter")
	}
}

func TestExploitSetting(t *testing.T) {
	a := testApp(t)
	in := HostInput{Domains: []string{"a.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true, BlockExploits: true}
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	id, err := a.db.SaveHost(a.db.sql, 0, in)
	if err != nil {
		t.Fatal(err)
	}
	load := func() Host {
		t.Helper()
		hosts, err := a.db.ListHosts(a.db.sql)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h.ID == id {
				return h
			}
		}
		t.Fatal("Host fehlt")
		return Host{}
	}
	if !load().BlockExploits {
		t.Error("Einstellung nicht gespeichert")
	}
	in.BlockExploits = false
	if _, err := a.db.SaveHost(a.db.sql, id, in); err != nil {
		t.Fatal(err)
	}
	if load().BlockExploits {
		t.Error("Abschalten nicht gespeichert")
	}
	dead := HostInput{Kind: kindDead, Domains: []string{"b.example.de"}, Enabled: true, BlockExploits: true}
	if err := dead.Validate(); err != nil {
		t.Fatal(err)
	}
	if dead.BlockExploits {
		t.Error("Nur Reverse Proxys kennen den Filter")
	}
}

// Ab 1.13 ohne lokale CA: Interne Namen ohne eigenes Zertifikat laufen nur über HTTP, ohne
// Weiterleitung auf HTTPS und ohne dass Caddy ein Zertifikat versucht. Mit eigenem Zertifikat wie
// eine öffentliche Domain.
func TestInternalDomainsHTTPOnly(t *testing.T) {
	s := Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404, ACMEEmail: "admin@example.com",
		CertFiles: []certFile{{Cert: "/c.pem", Key: "/k.pem", Domains: []string{"nas.internal"}}}}
	mixed := Host{Kind: kindProxy, Domains: []string{"app.example.com", "app.home.arpa"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true, TLSMin: tlsMin12}
	own := Host{Kind: kindProxy, Domains: []string{"nas.internal"}, Scheme: "http", UpstreamHost: "10.0.0.2", UpstreamPort: 80, Enabled: true, TLSMin: tlsMin12}
	raw, err := BuildCaddyConfig([]Host{mixed, own}, s, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			PKI  json.RawMessage `json:"pki"`
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match  []struct{ Host []string } `json:"match"`
						Handle []struct {
							Handler    string `json:"handler"`
							StatusCode int    `json:"status_code"`
						} `json:"handle"`
					} `json:"routes"`
					AutoHTTPS struct {
						Skip []string `json:"skip_certificates"`
					} `json:"automatic_https"`
				} `json:"servers"`
			} `json:"http"`
			TLS struct {
				Automation struct {
					Policies []struct {
						Subjects []string                  `json:"subjects"`
						Issuers  []struct{ Module string } `json:"issuers"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Apps.PKI != nil {
		t.Error("pki-App erzeugt")
	}
	for _, p := range cfg.Apps.TLS.Automation.Policies {
		for _, iss := range p.Issuers {
			if iss.Module != "acme" {
				t.Errorf("Issuer %s", iss.Module)
			}
		}
		if strings.Join(p.Subjects, ",") != "app.example.com" {
			t.Errorf("ACME für %v", p.Subjects)
		}
	}
	if skip := strings.Join(cfg.Apps.HTTP.Servers["https"].AutoHTTPS.Skip, ","); skip != "app.home.arpa,nas.internal" {
		t.Errorf("skip_certificates: %s", skip)
	}
	redirect, plain := []string{}, []string{}
	for _, r := range cfg.Apps.HTTP.Servers["http"].Routes {
		if len(r.Match) == 0 || len(r.Handle) == 0 {
			continue
		}
		if r.Handle[0].StatusCode == 308 {
			redirect = append(redirect, r.Match[0].Host...)
		} else {
			plain = append(plain, r.Match[0].Host...)
		}
	}
	if got := strings.Join(redirect, ","); got != "app.example.com,nas.internal" {
		t.Errorf("Weiterleitung auf HTTPS: %s", got)
	}
	if got := strings.Join(plain, ","); got != "app.home.arpa" {
		t.Errorf("nur HTTP: %s", got)
	}

	// Prüfung: interner Name ohne Zertifikat → "http", öffentlicher → weiter ausstehend.
	c := newHostChecker("127.0.0.1:1")
	checks := c.Check(context.Background(), []Host{mixed})
	got := map[string]string{}
	for _, d := range checks[0].Domains {
		got[d.Domain] = d.Status
	}
	if got["app.home.arpa"] != "http" || got["app.example.com"] != "pending" {
		t.Errorf("Prüfung: %v", got)
	}
}
