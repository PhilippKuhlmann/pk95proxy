package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testCoreToken = "core-token-0123456789-abcdefghijklmnopqrstuvwxyz"

type fakeCore struct {
	srv    *httptest.Server
	mu     sync.Mutex
	events []coreEvent
	auth   []string
	status int
}

func newFakeCore(t *testing.T) *fakeCore {
	t.Helper()
	f := &fakeCore{status: http.StatusAccepted}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev coreEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		if r.URL.Path != "/api/v1/events" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.status/100 == 2 {
			f.events = append(f.events, ev)
		}
		w.WriteHeader(f.status)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func coreApp(t *testing.T) (*App, *fakeCore) {
	t.Helper()
	a := testApp(t)
	f := newFakeCore(t)
	a.core = CoreConfig{Enabled: true, URL: f.srv.URL, Token: testCoreToken}
	a.cfg.AgentDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(a.cfg.AgentDir, "request"), 0o700); err != nil {
		t.Fatal(err)
	}
	return a, f
}

func call(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCoreModeAuthAndRoutes(t *testing.T) {
	a, _ := coreApp(t)
	h := a.routes()

	if w := call(h, "GET", "/core/health", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("health: %d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", "/core/manifest", "", ""); w.Code != 401 {
		t.Fatalf("manifest ohne Token: %d", w.Code)
	}
	if w := call(h, "GET", "/core/manifest", "falsch-falsch-falsch-falsch-falsch-falsch", ""); w.Code != 401 {
		t.Fatalf("manifest mit falschem Token: %d", w.Code)
	}
	w := call(h, "GET", "/core/manifest", testCoreToken, "")
	var m struct {
		ID       string         `json:"id"`
		Protocol int            `json:"protocol"`
		Menu     []coreMenuItem `json:"menu"`
		Events   []string       `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m.ID != "proxy" || m.Protocol != 1 || len(m.Menu) == 0 || m.Menu[2].Key != "hosts" {
		t.Fatalf("manifest: %d %s", w.Code, w.Body)
	}
	// Core zeigt die Seite „Aufrufe“ nur, wenn das Menü sie direkt nach den Hosts nennt.
	if got := m.Menu[3]; got != (coreMenuItem{"views", "Aufrufe", "eye"}) {
		t.Errorf("Menüeintrag nach hosts: %+v", got)
	}
	if w := call(h, "POST", "/core/backup/prepare", testCoreToken, ""); w.Code != 204 {
		t.Fatalf("backup/prepare: %d", w.Code)
	}

	// Die Admin-API nimmt den Token, aber keine Anmeldung mehr an.
	if w := call(h, "GET", "/api/hosts", testCoreToken, ""); w.Code != 200 {
		t.Fatalf("hosts mit Token: %d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", "/api/hosts", "", ""); w.Code != 401 {
		t.Fatalf("hosts ohne Token: %d", w.Code)
	}
	if w := call(h, "POST", "/api/login", "", `{"username":"admin","password":"x"}`); w.Code != 401 {
		t.Fatalf("login: %d", w.Code)
	}
	if w := call(h, "GET", "/", "", ""); w.Code != 404 || !strings.Contains(w.Body.String(), "PK95 Core") {
		t.Fatalf("Oberfläche: %d", w.Code)
	}

	// Ein zu kurzer Token öffnet die API nie.
	a.core.Token = "kurz"
	if w := call(a.routes(), "GET", "/api/hosts", "kurz", ""); w.Code != 401 {
		t.Fatalf("kurzer Token: %d", w.Code)
	}
}

func TestStandaloneKeepsWebAndIgnoresBearer(t *testing.T) {
	a := testApp(t)
	h := a.routes()
	if w := call(h, "GET", "/core/health", "", ""); w.Code == 200 && strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal("Core-Routen ohne Core-Modus")
	}
	if w := call(h, "GET", "/api/hosts", testCoreToken, ""); w.Code != 401 {
		t.Fatalf("Bearer ohne Core-Modus: %d", w.Code)
	}
}

func TestCoreModeHostEventsGoToCore(t *testing.T) {
	a, f := coreApp(t)
	ctx := context.Background()
	id, err := a.db.SaveHost(a.db.sql, 0, HostInput{Domains: []string{"a.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Ein Ausfall vor dem ersten Lauf unter Core wird nicht nachgeliefert.
	fail2(t, a, id, now.Add(-time.Hour).UnixMilli())
	a.notifyOnce(ctx, now)
	a.notifyOnce(ctx, now.Add(time.Minute))
	if len(f.events) != 0 {
		t.Fatalf("Altes Ereignis an Core: %+v", f.events)
	}

	recovered := now.Add(-time.Second).UnixMilli()
	if _, err := a.recordHealth(ctx, id, HealthResult{OK: true, Status: 200}, recovered); err != nil {
		t.Fatal(err)
	}
	// Core nicht erreichbar: Das Ereignis bleibt stehen und kommt nach der Wartezeit.
	f.status = http.StatusServiceUnavailable
	later := now.Add(notifyDebounce + time.Second)
	a.notifyOnce(ctx, later)
	if st := a.channelStatus(channelCore); !strings.Contains(st.LastError, "503") {
		t.Fatalf("Fehler nicht vermerkt: %+v", st)
	}
	f.status = http.StatusAccepted
	a.notifyOnce(ctx, later.Add(notifyBackoffMin+time.Second))
	if len(f.events) != 1 || f.events[0].Type != "host.up" || f.events[0].Severity != "info" || !strings.HasPrefix(f.events[0].Title, "a.de ist wieder erreichbar") {
		t.Fatalf("Ereignisse: %+v", f.events)
	}
	if f.auth[len(f.auth)-1] != "Bearer "+testCoreToken {
		t.Fatalf("Token: %q", f.auth)
	}
	a.notifyOnce(ctx, later.Add(time.Hour))
	if len(f.events) != 1 {
		t.Fatal("Doppelt an Core geschickt")
	}

	// Sammelnachrichten (Updates, Zertifikate, Schwachstellen) gehen als typisierte Ereignisse.
	if err := a.deliverAll(ctx, composeVulnMessage([]Vuln{{ID: "GO-2026-1", Module: "x", Version: "1"}})); err != nil {
		t.Fatal(err)
	}
	last := f.events[len(f.events)-1]
	if last.Type != "vulnerability.found" || last.Severity != "warning" || last.Title != "neue Schwachstellen" {
		t.Fatalf("Schwachstelle: %+v", last)
	}
}

func TestCoreModeUpdatesOnlyMaintenance(t *testing.T) {
	a, _ := coreApp(t)
	h := a.routes()
	if w := call(h, "POST", "/api/updates/request", testCoreToken, `{"action":"all"}`); w.Code != 409 {
		t.Fatalf("Paket-Update: %d", w.Code)
	}
	if w := call(h, "PUT", "/api/updates/policy", testCoreToken, `{"os":"all","caddy":true,"panel":true}`); w.Code != 409 {
		t.Fatalf("Richtlinie: %d", w.Code)
	}
	if w := call(h, "POST", "/api/updates/request", testCoreToken, `{"action":"geoip"}`); w.Code != 202 {
		t.Fatalf("GeoIP: %d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", "/api/updates", testCoreToken, ""); !strings.Contains(w.Body.String(), `"core_mode":true`) {
		t.Fatalf("Ansicht: %s", w.Body)
	}

	// Der Agent verwirft im Core-Modus Paket-Aufträge, auch wenn sie direkt abgelegt werden.
	ag := &agent{core: true, dir: t.TempDir(), now: time.Now, run: func(context.Context, []string, string, ...string) (string, error) {
		t.Fatal("Agent hat einen Befehl ausgeführt")
		return "", nil
	}}
	if err := os.MkdirAll(ag.requestDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ag.requestDir(), "request"), []byte("all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ag.handleRequest(context.Background())
	ag.scheduled(context.Background())
}

func TestContainerHelpers(t *testing.T) {
	dir := t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	group := filepath.Join(dir, "group")
	_ = os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nproxypanel:x:999:998::/var/lib/proxypanel:/usr/sbin/nologin\n"), 0o600)
	_ = os.WriteFile(group, []byte("caddy:x:997:proxypanel\nproxypanel:x:998:\nproxypanel-certs:x:996:caddy,proxypanel\n"), 0o600)
	uid, gid, err := lookupPasswd(passwd, "proxypanel")
	if err != nil || uid != 999 || gid != 998 {
		t.Fatalf("passwd: %d %d %v", uid, gid, err)
	}
	if _, _, err := lookupPasswd(passwd, "fehlt"); err == nil {
		t.Fatal("unbekannter Benutzer gefunden")
	}
	groups, _ := lookupGroups(group, "proxypanel")
	if len(groups) != 2 || groups[0] != 997 || groups[1] != 996 {
		t.Fatalf("Gruppen: %v", groups)
	}

	now := time.Now()
	mmdb := filepath.Join(dir, "geoip.mmdb")
	if !geoipDue(mmdb, time.Time{}, now) {
		t.Fatal("fehlende Datenbank nicht fällig")
	}
	if geoipDue(mmdb, now.Add(-time.Hour), now) {
		t.Fatal("Wiederholung ohne Pause")
	}
	_ = os.WriteFile(mmdb, []byte("x"), 0o600)
	if geoipDue(mmdb, time.Time{}, now) {
		t.Fatal("frische Datenbank fällig")
	}
	old := now.Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(mmdb, old, old)
	if !geoipDue(mmdb, time.Time{}, now) {
		t.Fatal("alte Datenbank nicht fällig")
	}

	// Je Art läuft höchstens ein Agent-Aufruf.
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	j := &jobRunner{running: map[string]bool{}, exec: func(string) error {
		mu.Lock()
		calls++
		mu.Unlock()
		<-release
		return nil
	}}
	done := make(chan struct{})
	if !j.start("bans", func(error) { close(done) }) || j.start("bans", nil) {
		t.Fatal("doppelter Aufruf gestartet")
	}
	close(release)
	<-done
	if calls != 1 {
		t.Fatalf("Aufrufe: %d", calls)
	}
}

// Core zeigt „installiert x → neu y“ aus /core/manifest: Dort muss genau die Version stehen,
// die der Image-Bau per -ldflags setzt (auch im OCI-Label), ohne eigene Vorgabe.
func TestCoreManifestReportsBuildVersion(t *testing.T) {
	a, _ := coreApp(t)
	defer func(v string) { version = v }(version)
	for _, v := range []string{version, "1.2.3", "main"} {
		version = v
		h := a.routes()
		var m struct {
			Version string `json:"version"`
		}
		w := call(h, "GET", "/core/manifest", testCoreToken, "")
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m.Version != v {
			t.Fatalf("manifest bei %q: %d %s", v, w.Code, w.Body)
		}
		w = call(h, "GET", "/core/health", "", "")
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m.Version != v {
			t.Fatalf("health bei %q: %d %s", v, w.Code, w.Body)
		}
	}
}
