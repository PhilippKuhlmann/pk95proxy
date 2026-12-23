package main

import (
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The old UI kit and what belongs to it: its files, Tailwind classes, Alpine attributes.
var (
	oldKitFiles  = []string{"pk95.css", "pk95.js", "icons.json", "common.js"}
	alpineAttr   = regexp.MustCompile(`\s(x-[a-z]+(?:[.:][a-z.-]+)?|:[a-z-]+|@[a-z]+(?:\.[a-z.]+)?)=|Alpine|\$store|\$wire`)
	hexColour    = regexp.MustCompile(`#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}(?:[0-9a-fA-F]{2})?)?\b`)
	classAttr    = regexp.MustCompile(`class(?:Name)?\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	templateExpr = regexp.MustCompile(`\$\{[^}]*\}|\{\{[^}]*\}\}`)
)

// designClass: a class of PK95 Design (pk, pk-…), of web/static/proxy.css (px-…) or one of the two
// plain names the design's blocks use (a red entry of pk-menu, a blue confirm icon).
func designClass(c string) bool {
	return c == "pk" || strings.HasPrefix(c, "pk-") || strings.HasPrefix(c, "px-") || c == "red" || c == "blue"
}

// checkDesignOnly reports what of the old kit or which colour as a hex value is in text.
func checkDesignOnly(t *testing.T, where, text string) {
	t.Helper()
	for _, m := range classAttr.FindAllStringSubmatch(text, -1) {
		for _, c := range strings.Fields(templateExpr.ReplaceAllString(m[1]+" "+m[2], " ")) {
			if regexp.MustCompile(`^[a-z][a-z0-9_-]*$`).MatchString(c) && !designClass(c) {
				t.Errorf("%s: Klasse %q ist nicht aus PK95 Design", where, c)
			}
		}
	}
	if m := alpineAttr.FindString(text); m != "" {
		t.Errorf("%s: Alpine ist zurück: %q", where, m)
	}
	if m := hexColour.FindString(text); m != "" {
		t.Errorf("%s: Farbe als Hexwert: %q", where, m)
	}
	for _, old := range oldKitFiles {
		if strings.Contains(text, old) {
			t.Errorf("%s nennt %s des alten Kits", where, old)
		}
	}
}

// TestUIDesignOnly: the pages in PK95 Design use it alone, without the old UI kit (pk95.css,
// pk95.js, icons.json, common.js, Tailwind classes, Alpine) and without colours as hex values.
// The pages in legacyPages (ui_web.go) still have the old kit and are skipped; a converted page
// leaves that list, and once it is empty the old kit itself must be gone.
func TestUIDesignOnly(t *testing.T) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	// web/ui is the package of PK95 Design and nothing else.
	for _, want := range []string{"ui/pk95-ui.js", "ui/pk95-ui.css", "ui/components.css", "ui/tokens.css", "ui/fonts.css", "ui/icons.svg", "ui/theme.js", "ui/logos/proxy.svg"} {
		if _, err := fs.Stat(sub, want); err != nil {
			t.Errorf("%s von PK95 Design fehlt", want)
		}
	}
	for _, old := range oldKitFiles {
		if _, err := fs.Stat(sub, "ui/"+old); err == nil {
			t.Errorf("ui/%s des alten Kits liegt noch in web/ui", old)
		}
	}
	if logos, _ := fs.ReadDir(sub, "ui/logos"); len(logos) != 1 {
		t.Errorf("web/ui/logos: nur das Logo von Proxy, nicht %d Dateien", len(logos))
	}

	// legacyPages: only real pages, and the old kit only while one of them is left.
	known := map[string]bool{"login": true, accountPage.Key: true}
	for _, p := range uiPages() {
		known[p.Key] = true
	}
	for key := range legacyPages {
		if !known[key] {
			t.Errorf("legacyPages: %q ist keine Seite", key)
		}
	}
	if len(legacyPages) == 0 {
		for _, dir := range []string{"legacy", "js"} {
			if _, err := fs.Stat(sub, dir); err == nil {
				t.Errorf("web/%s: Keine Seite braucht das alte Kit mehr, es muss weg", dir)
			}
		}
	}

	// The files of the pages in PK95 Design ...
	files := []string{"templates/layout.html", "templates/error.html"}
	if !legacyPages["login"] {
		files = append(files, "templates/login.html")
	}
	for _, p := range append(uiPages(), accountPage) {
		if !legacyPages[p.Key] {
			files = append(files, "templates/pages/"+p.Key+".html")
		}
	}
	partials, _ := fs.Glob(sub, "templates/partials/*.html")
	files = append(files, partials...)
	_ = fs.WalkDir(sub, "static", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	for _, f := range files {
		b, err := fs.ReadFile(sub, f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		checkDesignOnly(t, "web/"+f, string(b))
	}

	// ... and what they render.
	a, h := uiApp(t)
	a.demo = true
	h = a.routes()
	pages := map[string]string{}
	if !legacyPages["login"] {
		pages["/login"] = get(h, "/login", "").Body.String()
	}
	token := login(t, h)
	for _, p := range append(uiPages(), accountPage) {
		if legacyPages[p.Key] {
			continue
		}
		w := get(h, p.Path, token)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", p.Path, w.Code)
		}
		pages[p.Path] = w.Body.String()
	}
	for _, path := range slices.Sorted(maps.Keys(pages)) {
		checkDesignOnly(t, path, pages[path])
	}
}

// errorPageCheck: the error page code in PK95 Design with its German text.
func errorPageCheck(t *testing.T, name string, w *httptest.ResponseRecorder, code int, text string) {
	t.Helper()
	body := w.Body.String()
	if w.Code != code || !strings.Contains(body, fmt.Sprintf(`data-error-page="%d"`, code)) || !strings.Contains(body, text) ||
		!strings.Contains(body, `class="pk-sheet"`) || !strings.Contains(body, `<html lang="de">`) {
		t.Errorf("%s: %d, erwartet die Seite %d mit %q:\n%.600s", name, w.Code, code, text, body)
	}
	if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-eval") {
		t.Errorf("%s: Kopfzeilen %v", name, w.Header())
	}
	checkDesignOnly(t, name, body)
}

func htmlRequest(method, path string, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Accept", "text/html,application/xhtml+xml")
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// 404: a page that does not exist; the API keeps answering JSON, a script gets plain text.
func TestUIErrorPage404(t *testing.T) {
	_, h := uiApp(t)
	errorPageCheck(t, "404", serve(h, htmlRequest("GET", "/gibt-es-nicht", "")), http.StatusNotFound, "Diese Seite gibt es nicht")
	token := login(t, h)
	r := htmlRequest("GET", "/hosts/gibt-es-nicht", "")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	errorPageCheck(t, "404 angemeldet", serve(h, r), http.StatusNotFound, "Zur Übersicht")
	for _, path := range []string{"/api/gibt-es-nicht", "/core/manifest"} {
		w := serve(h, htmlRequest("GET", path, ""))
		if w.Code != http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s: %d %s %s", path, w.Code, w.Header().Get("Content-Type"), w.Body)
		}
	}
	if w := get(h, "/gibt-es-nicht", ""); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "pk-sheet") {
		t.Errorf("ohne Accept: %d", w.Code)
	}
}

// 419: a form that has run out, here the logout with an old token.
func TestUIErrorPage419(t *testing.T) {
	_, h := uiApp(t)
	token := login(t, h)
	r := htmlRequest("POST", "/logout", "csrf_token=alt")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	errorPageCheck(t, "419", serve(h, r), 419, "Formular abgelaufen")
	if get(h, "/", token).Code != http.StatusOK {
		t.Error("die Sitzung ist nach dem abgewiesenen Abmelden weg")
	}
}

// 429: too many failed logins; the button counts down until the next try.
func TestUIErrorPage429(t *testing.T) {
	_, h := uiApp(t)
	c, csrf := loginPage(t, h)
	for range maxLoginFails {
		postLogin(h, c, csrf, "admin", "falsch", nil)
	}
	w := postLogin(h, c, csrf, "admin", uiTestPassword, func(r *http.Request) { r.Header.Set("Accept", "text/html") })
	errorPageCheck(t, "429", w, http.StatusTooManyRequests, "Zu viele Versuche")
	if !regexp.MustCompile(`data-pk-wait="(8\d\d|9\d\d)"`).MatchString(w.Body.String()) || !strings.Contains(w.Body.String(), "in 15 Minuten") {
		t.Errorf("429 ohne Countdown: %s", w.Body)
	}
	if cookieNamed(w, sessionCookie) != nil {
		t.Error("Sitzung trotz Sperre")
	}
}

// 403: a login form of another site.
func TestUIErrorPage403(t *testing.T) {
	_, h := uiApp(t)
	c, csrf := loginPage(t, h)
	w := postLogin(h, c, csrf, "admin", uiTestPassword, func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example.net")
		r.Header.Set("Accept", "text/html")
	})
	errorPageCheck(t, "403", w, http.StatusForbidden, "fremden Seite")
	if cookieNamed(w, sessionCookie) != nil {
		t.Error("Sitzung trotz fremder Herkunft")
	}
	// The API keeps its JSON answer.
	r := httptest.NewRequest("POST", "/api/hosts", strings.NewReader(`{}`))
	r.Header.Set("Origin", "https://evil.example.net")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "text/html")
	if w := serve(h, r); w.Code != http.StatusForbidden || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Errorf("API: %d %s", w.Code, w.Body)
	}
}

// 500: a page that cannot be drawn.
func TestUIErrorPage500(t *testing.T) {
	tpl, err := webUI()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	tpl.errorPage(w, httptest.NewRequest("GET", "/", nil), http.StatusInternalServerError, "")
	errorPageCheck(t, "500", w, http.StatusInternalServerError, "Da ist etwas schiefgelaufen")
	if !strings.Contains(w.Body.String(), `href=""`) {
		t.Error("500: „Neu laden“ lädt nicht dieselbe Seite")
	}
}
