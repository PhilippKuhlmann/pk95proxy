package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// PK95_DEMO gilt mit 1/true/yes/on, aber nie unter Core.
func TestDemoModeSwitch(t *testing.T) {
	for _, tc := range []struct {
		demo, core string
		want       bool
	}{
		{"", "", false}, {"1", "", true}, {"true", "", true}, {"YES", "", true}, {"on", "", true},
		{"0", "", false}, {"nein", "", false}, {"1", "1", false},
	} {
		t.Setenv("PK95_DEMO", tc.demo)
		t.Setenv("PK95_CORE_MODE", tc.core)
		if got := demoMode(); got != tc.want {
			t.Errorf("PK95_DEMO=%q PK95_CORE_MODE=%q: %v", tc.demo, tc.core, got)
		}
	}
}

func loginPageBody(h http.Handler) string {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	return w.Body.String()
}

// Die Demo startet, alle Seiten und Abfragen laden, die Sperren greifen, keine Verbindung geht
// nach außen und im Datenvolume landet nichts.
func TestDemoModeEndToEnd(t *testing.T) {
	// Datenvolume zum Nachsehen: Die Demo darf es nicht anfassen.
	volume, agentVolume := t.TempDir(), t.TempDir()
	oldData, oldAgent := defaultDataDir, defaultAgentDir
	defaultDataDir, defaultAgentDir = volume, agentVolume
	// Die Sperre nach außen ist global: danach wieder aus.
	tr := http.DefaultTransport.(*http.Transport)
	oldDial := tr.DialContext
	t.Cleanup(func() {
		defaultDataDir, defaultAgentDir = oldData, oldAgent
		tr.DialContext = oldDial
		netGuard.mu.Lock()
		netGuard.on, netGuard.refused = false, nil
		netGuard.mu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	app, err := startDemo(ctx, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		time.Sleep(300 * time.Millisecond) // Hintergrunddienste beenden, bevor die Datenbank schließt
		app.db.Close()
	})
	h := app.routes()

	// Anmeldeseite mit Hinweis, Anmeldung demo / pk95-demo-2026, kein Admin-Konto.
	if page := loginPageBody(h); !strings.Contains(page, "data-demo-login") || !strings.Contains(page, demoPassword) {
		t.Fatal("Anmeldeseite ohne Demo-Hinweis")
	}
	c, csrf := loginPage(t, h)
	if w := postLogin(h, c, csrf, "admin", demoPassword, nil); w.Code == http.StatusSeeOther {
		t.Error("Admin-Konto in der Demo")
	}
	c, csrf = loginPage(t, h)
	w := postLogin(h, c, csrf, demoUser, demoPassword, nil)
	s := cookieNamed(w, sessionCookie)
	if w.Code != http.StatusSeeOther || s == nil {
		t.Fatalf("Anmeldung demo: %d %s", w.Code, w.Body)
	}
	token := s.Value

	// Jede Seite mit Banner, ohne Aufforderung zum Passwortwechsel.
	for _, p := range append(uiPages(), accountPage) {
		r := get(h, p.Path, token)
		body := r.Body.String()
		if r.Code != 200 || !strings.Contains(body, "data-demo-banner") {
			t.Errorf("Seite %s: %d, Banner %v", p.Path, r.Code, strings.Contains(body, "data-demo-banner"))
		}
		if strings.Contains(body, `href="/settings#passwort"`) {
			t.Errorf("Seite %s fordert zum Passwortwechsel auf", p.Path)
		}
	}
	// Alle Abfragen der Oberfläche.
	for _, path := range []string{"/api/me", "/api/stats?range=24h", "/api/stats?range=7d", "/api/stats?range=30d", "/api/requests",
		"/api/requests/clients", "/api/hosts", "/api/hosts/checks", "/api/hosts/daily", "/api/hosts/visitors?host=nextcloud.muster.example&date=" + time.Now().Format("2006-01-02"), "/api/health",
		"/api/streams", "/api/access-lists", "/api/certificates", "/api/acme-certs", "/api/error-pages", "/api/settings",
		"/api/status", "/api/updates", "/api/security", "/api/blocklists", "/api/waf/status", "/api/waf/stats", "/api/waf/events",
		"/api/waf/profiles", "/api/waf/groups", "/api/waf/settings", "/api/notifications", "/world.json"} {
		if r := get(h, path, token); r.Code != 200 {
			t.Errorf("%s: %d %s", path, r.Code, r.Body)
		}
	}
	var hosts []Host
	if err := json.Unmarshal(get(h, "/api/hosts", token).Body.Bytes(), &hosts); err != nil || len(hosts) != 11 {
		t.Fatalf("Hosts der Muster GmbH: %v %d", err, len(hosts))
	}
	for _, host := range hosts {
		if !strings.HasSuffix(host.Domains[0], ".muster.example") {
			t.Errorf("Host %s", host.Domains[0])
		}
	}

	// Gesperrt mit 403 und der Meldung für den Toast; die Passkey-Liste ist leer.
	locked := func(name string, r *httptest.ResponseRecorder) {
		t.Helper()
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), msgDemo) {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/password", map[string]string{"current": demoPassword, "new": "ein-anderes-passwort-2026"}},
		{"POST", "/api/notifications/test", map[string]string{"channel": "telegram"}},
		{"POST", "/api/notifications/telegram/chats", map[string]string{"token": "x"}},
		{"POST", "/api/blocklists", map[string]string{"name": "Liste", "url": "https://blocklist.example.com/list.txt"}},
		{"GET", "/account/passkeys/options", nil},
		{"POST", "/account/passkeys", map[string]any{"name": "MacBook"}},
		{"DELETE", "/account/passkeys/abc", nil},
		{"POST", "/account/confirm", map[string]string{"password": demoPassword}},
		{"GET", "/login/passkey/options", nil},
	} {
		locked(tc.method+" "+tc.path, pkRequest(h, tc.method, tc.path, tc.body, withSession(token)))
	}
	if r := pkRequest(h, "GET", "/account/passkeys", nil, withSession(token)); r.Code != 200 || strings.TrimSpace(r.Body.String()) != "[]" {
		t.Errorf("Passkey-Liste: %d %s", r.Code, r.Body)
	}
	var acme int64
	_ = app.db.sql.QueryRow(`SELECT id FROM acme_certs ORDER BY id LIMIT 1`).Scan(&acme)
	if acme == 0 {
		t.Fatal("keine Let's-Encrypt-Zertifikate in der Demo")
	}
	id := strconv.FormatInt(acme, 10)
	locked("privater Schlüssel", pkRequest(h, "GET", "/api/acme-certs/"+id+"/"+acmeKeyFile, nil, withSession(token)))
	if r := pkRequest(h, "GET", "/api/acme-certs/"+id+"/"+acmeChainFile, nil, withSession(token)); r.Code != 200 {
		t.Errorf("Zertifikatskette: %d", r.Code)
	}
	// Die Sperre nach Fehlversuchen bleibt an.
	for i := 0; i < 12; i++ {
		c, csrf := loginPage(t, h)
		w = postLogin(h, c, csrf, demoUser, "falsch", func(r *http.Request) { r.RemoteAddr = "203.0.113.50:4000" })
	}
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("Sperre nach Fehlversuchen: %d", w.Code)
	}

	// Hintergrund wie im Betrieb: eine Minute Zugriffe ins Log, Prüfung der Upstreams mit Attrappe.
	g := newDemoTraffic(time.Now(), time.Local)
	if err := writeDemoMinute(ctx, app, g, unixMinute(time.Now())-1); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		if host.Kind == "proxy" && host.Enabled {
			if err := app.checkHost(ctx, host); err != nil {
				t.Errorf("Prüfung %s: %v", host.Domains[0], err)
			}
		}
	}
	time.Sleep(2 * time.Second) // Einlesen, Verdichtung und die übrigen Dienste laufen lassen

	// Nichts ging nach außen.
	if refused := refusedDials(); len(refused) > 0 {
		t.Errorf("Verbindungen nach außen versucht: %v", refused)
	}
	// Die Sperre selbst wirkt, auch für HTTP-Clients ohne eigenen Transport.
	if _, err := http.Get("http://192.0.2.1/"); !errors.Is(err, errDemoOffline) {
		t.Errorf("Verbindung nach außen nicht gesperrt: %v", err)
	}
	// Im Datenvolume liegt nichts.
	for _, dir := range []string{volume, agentVolume} {
		if entries, _ := os.ReadDir(dir); len(entries) > 0 {
			var names []string
			for _, e := range entries {
				names = append(names, filepath.Join(dir, e.Name()))
			}
			t.Errorf("im Datenvolume angelegt: %v", names)
		}
	}
}

// Ohne PK95_DEMO fehlen Hinweis und Banner, und gesperrt ist nichts davon.
func TestNoDemoOutsideDemo(t *testing.T) {
	_, h := uiApp(t)
	if strings.Contains(loginPageBody(h), "data-demo-login") {
		t.Error("Demo-Hinweis außerhalb der Demo")
	}
	token := login(t, h)
	if r := get(h, "/", token); strings.Contains(r.Body.String(), "data-demo-banner") {
		t.Error("Demo-Banner außerhalb der Demo")
	}
	r := pkRequest(h, "POST", "/api/password", map[string]string{"current": "falsch", "new": "ein-anderes-passwort-2026"}, withSession(token))
	if strings.Contains(r.Body.String(), msgDemo) {
		t.Errorf("Passwort außerhalb der Demo gesperrt: %d %s", r.Code, r.Body)
	}
}
