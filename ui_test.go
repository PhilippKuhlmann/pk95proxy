package main

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const uiTestPassword = "beispiel-passwort-123"

// uiApp: Panel ohne Core mit einem Benutzer admin.
func uiApp(t *testing.T) (*App, http.Handler) {
	t.Helper()
	a := testApp(t)
	a.limiter = newLoginLimiter()
	hash, err := bcrypt.GenerateFromPassword([]byte(uiTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.sql.Exec(`INSERT INTO users(username,pw_hash) VALUES('admin',?)`, string(hash)); err != nil {
		t.Fatal(err)
	}
	return a, a.routes()
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfInput = regexp.MustCompile(`name="csrf_token" value="([A-Za-z0-9_-]+)"`)

// loginPage holt das Formular und liefert Cookie und verstecktes Feld.
func loginPage(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	if w.Code != 200 {
		t.Fatalf("GET /login: %d", w.Code)
	}
	m := csrfInput.FindStringSubmatch(w.Body.String())
	c := cookieNamed(w, loginCSRFCookie)
	if m == nil || c == nil || c.Value != m[1] {
		t.Fatalf("Anmeldeformular ohne CSRF-Feld/Cookie: %v %v", m, c)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/login" {
		t.Errorf("CSRF-Cookie: %+v", c)
	}
	return c, m[1]
}

func postLogin(h http.Handler, c *http.Cookie, csrf, user, pass string, mod func(*http.Request)) *httptest.ResponseRecorder {
	form := url.Values{"username": {user}, "password": {pass}, "csrf_token": {csrf}}
	r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.com")
	if c != nil {
		r.AddCookie(c)
	}
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// login meldet admin über das Formular an und liefert das Sitzungs-Token.
func login(t *testing.T, h http.Handler) string {
	t.Helper()
	c, csrf := loginPage(t, h)
	w := postLogin(h, c, csrf, "admin", uiTestPassword, nil)
	s := cookieNamed(w, sessionCookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || s == nil {
		t.Fatalf("Anmeldung: %d %s", w.Code, w.Body)
	}
	return s.Value
}

func get(h http.Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	if token != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestUILoginForm(t *testing.T) {
	_, h := uiApp(t)

	// Ohne Sitzung führen alle Seiten zur Anmeldung.
	for _, p := range uiPages() {
		if w := get(h, p.Path, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("%s ohne Sitzung: %d %s", p.Path, w.Code, w.Header().Get("Location"))
		}
	}

	c, csrf := loginPage(t, h)

	// Ohne CSRF-Cookie oder mit falschem Feld gibt es keine Sitzung.
	if w := postLogin(h, nil, csrf, "admin", uiTestPassword, nil); w.Code != http.StatusForbidden || cookieNamed(w, sessionCookie) != nil {
		t.Fatalf("ohne CSRF-Cookie: %d", w.Code)
	}
	if w := postLogin(h, c, strings.Repeat("0", len(csrf)), "admin", uiTestPassword, nil); w.Code != http.StatusForbidden {
		t.Fatalf("falsches CSRF-Feld: %d", w.Code)
	}
	// Formular einer fremden Seite.
	if w := postLogin(h, c, csrf, "admin", uiTestPassword, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.net") }); w.Code != http.StatusForbidden {
		t.Fatalf("fremde Herkunft: %d", w.Code)
	}

	w := postLogin(h, c, csrf, "admin", "falsch", nil)
	if w.Code != http.StatusUnauthorized || cookieNamed(w, sessionCookie) != nil || !strings.Contains(w.Body.String(), "Benutzername oder Passwort falsch.") {
		t.Fatalf("falsches Passwort: %d", w.Code)
	}
	// Der Benutzername bleibt stehen, das Passwort nicht.
	if !strings.Contains(w.Body.String(), `value="admin"`) || strings.Contains(w.Body.String(), "falsch\"") {
		t.Error("Formular nach Fehler")
	}
	if w := postLogin(h, c, csrf, "niemand", uiTestPassword, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unbekannter Benutzer: %d", w.Code)
	}

	w = postLogin(h, c, csrf, "admin", uiTestPassword, func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") })
	s := cookieNamed(w, sessionCookie)
	if w.Code != http.StatusSeeOther || s == nil {
		t.Fatalf("Anmeldung: %d %s", w.Code, w.Body)
	}
	if !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || !s.Secure || s.Path != "/" {
		t.Errorf("Sitzungs-Cookie: %+v", s)
	}
	if old := cookieNamed(w, loginCSRFCookie); old == nil || old.MaxAge >= 0 {
		t.Error("CSRF-Cookie der Anmeldung wird nicht gelöscht")
	}
	// Angemeldet führt /login zur Übersicht.
	if w := get(h, "/login", s.Value); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Errorf("/login mit Sitzung: %d", w.Code)
	}
}

func TestUILoginLimiter(t *testing.T) {
	_, h := uiApp(t)
	c, csrf := loginPage(t, h)
	for i := 0; i < maxLoginFails; i++ {
		postLogin(h, c, csrf, "admin", "falsch", nil)
	}
	// Nach zu vielen Fehlversuchen hilft auch das richtige Passwort nicht.
	w := postLogin(h, c, csrf, "admin", uiTestPassword, nil)
	if w.Code != http.StatusTooManyRequests || cookieNamed(w, sessionCookie) != nil {
		t.Fatalf("Sperre: %d", w.Code)
	}
}

func TestUIPagesRender(t *testing.T) {
	a, h := uiApp(t)
	token := login(t, h)
	csrf := csrfFor(token)
	for _, p := range uiPages() {
		w := get(h, p.Path, token)
		body := w.Body.String()
		if w.Code != 200 {
			t.Errorf("%s: %d", p.Path, w.Code)
			continue
		}
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self' 'unsafe-eval'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: CSP %q", p.Path, csp)
		}
		for _, want := range []string{
			`<meta name="csrf-token" content="` + csrf + `">`,
			"<title>" + p.Label + " · PK95 Proxy</title>",
			`/js/pages/` + p.Key + `.js`,
			`action="/logout"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: %q fehlt", p.Path, want)
			}
		}
		// Kein Inline-Script und kein style-Attribut: beides verbietet die CSP.
		if regexp.MustCompile(`<script(\s[^>]*)?>[^<\s]`).MatchString(body) || regexp.MustCompile(`\sstyle="`).MatchString(body) {
			t.Errorf("%s: Inline-Script oder style-Attribut", p.Path)
		}
		// Das Token selbst und sein gespeicherter Hash erscheinen nie in der Seite.
		if strings.Contains(body, token) || strings.Contains(body, hashToken(token)) {
			t.Errorf("%s: Sitzungs-Token in der Seite", p.Path)
		}
	}
	if w := get(h, "/gibt-es-nicht", token); w.Code != 404 {
		t.Errorf("unbekannte Seite: %d", w.Code)
	}
	if w := get(h, "/index.html", token); w.Code != http.StatusMovedPermanently {
		t.Errorf("/index.html: %d", w.Code)
	}

	// Hinweis auf das Startpasswort, solange die Datei existiert.
	if err := os.WriteFile(a.initialPasswordPath(), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(get(h, "/", token).Body.String(), "/settings#passwort") {
		t.Error("Hinweis auf das Startpasswort fehlt")
	}
	// Die Einstellungsseite zeigt den Hinweis selbst beim Passwortfeld, ohne Link des Rahmens.
	if settings := get(h, "/settings", token).Body.String(); strings.Contains(settings, `href="/settings#passwort"`) || !strings.Contains(settings, `id="passwort"`) {
		t.Error("Hinweis auf der Einstellungsseite")
	}
}

func TestUICSRFOnAPI(t *testing.T) {
	_, h := uiApp(t)
	token := login(t, h)
	send := func(method, path, csrf string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		if csrf != "" {
			r.Header.Set(csrfHeader, csrf)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := send("GET", "/api/hosts", ""); c != 200 {
		t.Fatalf("GET ohne CSRF: %d", c)
	}
	if c := send("POST", "/api/hosts", ""); c != http.StatusForbidden {
		t.Fatalf("POST ohne CSRF: %d", c)
	}
	if c := send("DELETE", "/api/hosts/1", csrfFor("anderes-token")); c != http.StatusForbidden {
		t.Fatalf("DELETE mit fremdem CSRF: %d", c)
	}
	// Mit passendem Token kommt die Anfrage durch (und scheitert erst an der Prüfung der Eingabe).
	if c := send("POST", "/api/hosts", csrfFor(token)); c == http.StatusForbidden || c == http.StatusUnauthorized {
		t.Fatalf("POST mit CSRF: %d", c)
	}
	// Die frühere JSON-Anmeldung gibt es ohne Core nicht mehr.
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"admin","password":"`+uiTestPassword+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if cookieNamed(w, sessionCookie) != nil || w.Code == 200 {
		t.Fatalf("/api/login: %d", w.Code)
	}
}

func TestUILogout(t *testing.T) {
	a, h := uiApp(t)
	token := login(t, h)
	logout := func(csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/logout", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := logout(""); w.Code != http.StatusForbidden {
		t.Fatalf("Abmelden ohne CSRF: %d", w.Code)
	}
	if get(h, "/", token).Code != 200 {
		t.Fatal("Sitzung nach abgewiesenem Abmelden weg")
	}
	w := logout(csrfFor(token))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("Abmelden: %d", w.Code)
	}
	if c := cookieNamed(w, sessionCookie); c == nil || c.MaxAge >= 0 {
		t.Error("Sitzungs-Cookie bleibt")
	}
	var n int
	_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n)
	if n != 0 || get(h, "/", token).Code != http.StatusSeeOther {
		t.Fatalf("Sitzung nach Abmelden noch gültig (%d)", n)
	}
}

func TestUIExpiredSession(t *testing.T) {
	a, h := uiApp(t)
	token := login(t, h)
	if _, err := a.db.sql.Exec(`UPDATE sessions SET expires=?`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if w := get(h, "/hosts", token); w.Code != http.StatusSeeOther {
		t.Fatalf("abgelaufene Sitzung: %d", w.Code)
	}
}

// Unter Core gibt es weder Seiten noch Anmeldung: Core zeigt die Oberfläche.
func TestUICoreModeHasNoWeb(t *testing.T) {
	a, _ := coreApp(t)
	h := a.routes()
	for _, path := range []string{"/", "/login", "/hosts", "/ui/pk95.css", "/js/common.js"} {
		if w := call(h, "GET", path, "", ""); w.Code != 404 || !strings.Contains(w.Body.String(), "PK95 Core") {
			t.Errorf("%s unter Core: %d", path, w.Code)
		}
	}
	if w := call(h, "POST", "/login", "", ""); w.Code == http.StatusSeeOther {
		t.Error("Formular-Anmeldung unter Core")
	}
}

func TestUIStaticAssets(t *testing.T) {
	_, h := uiApp(t)
	for _, path := range []string{"/ui/pk95.css", "/ui/pk95.js", "/ui/theme.js", "/ui/logos/proxy.svg", "/js/common.js", "/world.json"} {
		if w := get(h, path, ""); w.Code != 200 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range uiPages() {
		if _, err := fs.Stat(sub, "js/pages/"+p.Key+".js"); err != nil {
			t.Errorf("Skript der Seite %s fehlt", p.Key)
		}
	}
}

// Die Grafik neben der Anmeldung: hell und dunkel, ohne Anmeldung abrufbar und als SVG ausgeliefert.
func TestUILoginDrawing(t *testing.T) {
	_, h := uiApp(t)
	page := get(h, "/login", "")
	for _, path := range []string{"/ui/plans/proxy.svg", "/ui/plans/proxy-dark.svg"} {
		if n := strings.Count(page.Body.String(), `<img src="`+path+`"`); n != 1 {
			t.Errorf("Anmeldeseite: %d × %s", n, path)
		}
		w := get(h, path, "")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(w.Body.String(), "<svg") {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'self';") {
		t.Errorf("CSP der Anmeldeseite gelockert: %s", csp)
	}
	// Nur die eigenen Grafiken, nicht die der anderen Apps aus dem UI-Kit.
	plans, err := fs.ReadDir(webFS, "web/ui/plans")
	if err != nil || len(plans) != 2 {
		t.Errorf("Grafiken: %v %v", plans, err)
	}
}

// Das UI-Kit kommt fertig gebaut; Klassen, die pk95.css nicht kennt, wirken nicht.
// Geprüft werden die gerenderten Seiten: class="..." und die Zweige von :class-Ausdrücken.
func TestUIClassesExistInKit(t *testing.T) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	css, err := fs.ReadFile(sub, "ui/pk95.css")
	if err != nil {
		t.Fatal(err)
	}
	selectors := cssClassNames(string(css))
	seen := map[string]bool{}
	check := func(where, list string) {
		for _, c := range strings.Fields(list) {
			if !selectors[c] && !seen[c] {
				seen[c] = true
				t.Errorf("%s: Klasse %q fehlt in pk95.css", where, c)
			}
		}
	}
	for k, v := range uiClasses {
		check("uiClasses["+k+"]", v)
	}
	static := regexp.MustCompile(`\sclass="([^"]*)"`)
	bound := regexp.MustCompile(`\s:class="([^"]*)"`)
	branch := regexp.MustCompile(`(?:[?:]|\|\|)\s*'([^']*)'|'([^']*)'\s*:`)
	scan := func(where, body string) {
		for _, m := range static.FindAllStringSubmatch(body, -1) {
			check(where, m[1])
		}
		for _, m := range bound.FindAllStringSubmatch(strings.ReplaceAll(body, "&#39;", "'"), -1) {
			for _, q := range branch.FindAllStringSubmatch(m[1], -1) {
				// Einzelne Wörter ohne Bindestrich sind dort meist Argumente wie pf.dot(up ? 'good' : 'bad').
				for _, c := range strings.Fields(q[1] + " " + q[2]) {
					if strings.ContainsAny(c, "-:") || selectors[c] {
						check(where+" :class", c)
					}
				}
			}
		}
	}

	_, h := uiApp(t)
	scan("/login", get(h, "/login", "").Body.String())
	token := login(t, h)
	for _, p := range uiPages() {
		scan(p.Path, get(h, p.Path, token).Body.String())
	}
	// Klassen, die Seitenskripte als Text zurückgeben (pf.dot, pf.segment, ...).
	quoted := regexp.MustCompile(`'((?:[a-z!-][\w:/.\[\]()%-]*\s?)+)'`)
	_ = fs.WalkDir(sub, "js", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(sub, path)
		for _, m := range quoted.FindAllStringSubmatch(string(b), -1) {
			if looksLikeClasses(m[1]) {
				check(path, m[1])
			}
		}
		return nil
	})
}

// looksLikeClasses: Text aus Tailwind-Klassen, nicht etwa eine Meldung oder ein Schlüssel.
func looksLikeClasses(s string) bool {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	utility := regexp.MustCompile(`^(?:[a-z-]+:)*-?(?:bg|text|border|ring|rounded|px|py|p|m|mx|my|mt|mb|ml|mr|h|w|size|gap|flex|grid|font|shadow|opacity|fill|stroke|translate|inline|block|hidden|animate|divide|tabular)(?:-|$)`)
	for _, f := range fields {
		// Namen von SVG-Attributen, die Diagramme per setAttribute setzen.
		switch f {
		case "text", "text-anchor", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "font-size", "font-weight", "fill-opacity", "stroke-opacity", "dominant-baseline":
			return false
		}
		if !utility.MatchString(f) {
			return false
		}
	}
	return true
}

// cssClassNames sammelt alle Klassennamen aus den Selektoren (Tailwind-Escapes aufgelöst).
func cssClassNames(css string) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < len(css); i++ {
		if css[i] != '.' || (i > 0 && (css[i-1] >= '0' && css[i-1] <= '9')) {
			continue
		}
		var b strings.Builder
		j := i + 1
		for j < len(css) {
			ch := css[j]
			if ch == '\\' && j+1 < len(css) {
				b.WriteByte(css[j+1])
				j += 2
				continue
			}
			if ch == '-' || ch == '_' || ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= 0x80 {
				b.WriteByte(ch)
				j++
				continue
			}
			break
		}
		if b.Len() > 0 {
			out[b.String()] = true
		}
		i = j - 1
	}
	return out
}
