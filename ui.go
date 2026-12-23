// Own web interface without PK95 Core, in PK95 Design: the design package lies unchanged in web/ui
// (served under /ui/), the pages are Go templates in web/templates, Proxy's own CSS and JS in
// web/static (ui_web.go). Each page loads its data in the browser from the own API (/api/…) with
// px.api() from web/static/proxy.js. Pages not yet converted (legacyPages) still use the old UI kit
// in web/legacy. Under Core there is no such interface (coreWebOff), Core renders the pages.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	// loginCSRFCookie: Token für das Anmeldeformular, solange es noch keine Sitzung gibt.
	loginCSRFCookie = "pk95proxy_login"
	csrfField       = "csrf_token"
	csrfHeader      = "X-CSRF-Token"
	uiTagline       = "Reverse Proxy mit automatischem TLS, Zugriffsschutz und Statistik."
)

// uiPage ist ein Eintrag der Seitenleiste. Titel, Reihenfolge und Symbole wie unter Core
// (coreManifest), damit beide Oberflächen gleich aussehen.
type uiPage struct {
	Key, Label, Icon, Path string
}

func uiPages() []uiPage {
	menu := coreManifest()["menu"].([]coreMenuItem)
	pages := make([]uiPage, 0, len(menu))
	for _, m := range menu {
		path := "/" + m.Key
		if m.Key == "overview" {
			path = "/"
		}
		pages = append(pages, uiPage{Key: m.Key, Label: m.Label, Icon: m.Icon, Path: path})
	}
	return pages
}

// uiView sind die Daten für Seitenrahmen und Seite.
type uiView struct {
	Page     uiPage
	Pages    []uiPage
	Version  string
	User     string
	Initials string
	CSRF     string
	// Script: the page's own script (/static/pages/<key>.js with its version), empty without one.
	Script template.URL
	// MustChangePassword: Das Startpasswort ist noch aktiv.
	MustChangePassword bool
	// Demo: Demo-Modus (PK95_DEMO), zeigt das Banner aus dem UI-Kit.
	Demo bool
}

type loginView struct {
	Version, CSRF, Username, Error, Tagline string
	Remember, Passkeys                      bool
	// Demo: Hinweis mit Benutzer und Passwort der Demo.
	Demo bool
}

// accountPage: /account mit den Passkeys, im Benutzermenü statt in der Seitenleiste.
var accountPage = uiPage{Key: "account", Label: "Passkeys", Icon: "key", Path: "/account"}

// csrfFor leitet das CSRF-Token aus dem Sitzungs-Token ab. Es ist nicht umkehrbar und
// unterscheidet sich vom gespeicherten Hash (hashToken), verrät also nichts über die Sitzung.
func csrfFor(sessionToken string) string {
	sum := sha256.Sum256([]byte("pk95-csrf\x00" + sessionToken))
	return hex.EncodeToString(sum[:])
}

func tokenEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// requestCSRF liest das Token aus dem Kopf X-CSRF-Token oder dem Formularfeld csrf_token.
func requestCSRF(r *http.Request) string {
	if v := r.Header.Get(csrfHeader); v != "" {
		return v
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return r.PostFormValue(csrfField)
	}
	return ""
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func secureRequest(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// session liefert Benutzer und Token einer gültigen Sitzung.
func (a *App) session(r *http.Request) (user, token string, ok bool) {
	value, found := cookieValue(r, sessionCookie, legacySessionCookie)
	if !found {
		return "", "", false
	}
	err := a.db.sql.QueryRow(`SELECT username FROM sessions WHERE token_hash=? AND expires>?`, hashToken(value), time.Now().Unix()).Scan(&user)
	if err != nil {
		return "", "", false
	}
	return user, value, true
}

// trustedProxies: Absender, deren X-Forwarded-For gilt (PK95_TRUSTED_PROXIES, IPs oder CIDRs,
// durch Komma oder Leerzeichen getrennt). Ohne Angabe nur der eigene Rechner (Caddy vor der
// Oberfläche, etwa für PK95_UI_URL).
var trustedProxies = parseTrustedProxies(os.Getenv("PK95_TRUSTED_PROXIES"))

func parseTrustedProxies(raw string) []netip.Prefix {
	if strings.TrimSpace(raw) == "" {
		return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	}
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(f); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			log.Printf("PK95_TRUSTED_PROXIES: %q ist keine IP und kein CIDR, ignoriert", f)
		}
	}
	return out
}

func trustedProxy(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP ist die Besucheradresse, etwa für die Sperre nach Fehlversuchen. Kommt die Anfrage von
// einem vertrauenswürdigen Proxy (PK95_TRUSTED_PROXIES, sonst dem eigenen Rechner), zählt der
// hinterste Eintrag in X-Forwarded-For, der nicht selbst ein solcher Proxy ist; sonst sperrten
// 8 Fehlversuche die Adresse des Proxys für alle. Von anderen Absendern wird der Kopf nie gelesen.
func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !trustedProxy(addr) {
		return ip
	}
	client := addr.Unmap()
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = hop.Unmap()
		if !trustedProxy(client) {
			break
		}
	}
	return client.String()
}

// uiRoutes: Oberfläche, Anmeldung und Abmeldung. Nur ohne Core.
func (a *App) uiRoutes(mux *routeTable, webRoot fs.FS) {
	tpl, err := webUI()
	if err != nil {
		panic(err)
	}
	for _, prefix := range assetDirs {
		mux.Handle("GET /"+prefix+"/", tpl.assets)
	}
	mux.Handle("GET /world.json", cacheAssets(http.FileServerFS(webRoot)))

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := a.session(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		a.renderLogin(w, r, tpl, http.StatusOK, "", "")
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) { a.handleLoginForm(w, r, tpl) })
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) { a.handleLogoutForm(w, r, tpl) })
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) { a.renderPage(w, r, tpl, accountPage) })
	a.passkeyRoutes(mux)

	for _, p := range uiPages() {
		page := p
		pattern := "GET " + page.Path
		if page.Path == "/" {
			pattern = "GET /{$}"
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { a.renderPage(w, r, tpl, page) })
	}
	// Adresse der früheren Oberfläche.
	mux.HandleFunc("GET /index.html", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusMovedPermanently)
	})
	// Everything else: the 404 page for a browser, JSON for the API.
	mux.HandleFunc("GET /", tpl.notFound)
}

func initials(user string) string {
	out := ""
	for _, r := range user {
		out += string(r)
		if utf8.RuneCountInString(out) == 2 {
			break
		}
	}
	return strings.ToUpper(out)
}

func (a *App) renderLogin(w http.ResponseWriter, r *http.Request, tpl *uiTemplates, status int, username, msg string) {
	a.renderLoginView(w, r, tpl, status, loginView{Username: username, Error: msg, Remember: r.PostFormValue("remember") == "1"})
}

func (a *App) renderLoginView(w http.ResponseWriter, r *http.Request, tpl *uiTemplates, status int, view loginView) {
	token, err := randomToken()
	if err != nil {
		http.Error(w, "Zufallszahlen nicht verfügbar", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: loginCSRFCookie, Value: token, Path: "/login", MaxAge: 3600,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secureRequest(r),
	})
	view.Version, view.CSRF, view.Tagline, view.Demo = version, token, uiTagline, a.demo
	// "Mit Passkey anmelden" only where passkeys can work: set up, over HTTPS, not in the demo
	view.Passkeys = !a.demo && a.passkeys != nil && a.passkeys.wa != nil && secureRequest(r)
	var buf bytes.Buffer
	if err := tpl.login.ExecuteTemplate(&buf, "login", view); err != nil {
		log.Printf("Anmeldeseite: %v", err)
		tpl.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	pageHeaders(w, false)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (a *App) handleLoginForm(w http.ResponseWriter, r *http.Request, tpl *uiTemplates) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || !tokenEqual(c.Value, r.PostFormValue(csrfField)) {
		a.renderLogin(w, r, tpl, http.StatusForbidden, username, "Die Anmeldeseite war abgelaufen, bitte noch einmal anmelden.")
		return
	}
	ip := clientIP(r)
	if wait := a.limiter.wait(ip); wait > 0 {
		tpl.lockedPage(w, r, wait)
		return
	}
	password := r.PostFormValue("password")
	var hash string
	err = a.db.sql.QueryRow(`SELECT pw_hash FROM users WHERE username=?`, username).Scan(&hash)
	found := err == nil
	if !found {
		hash = string(dummyHash)
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || !found {
		a.limiter.fail(ip)
		a.renderLogin(w, r, tpl, http.StatusUnauthorized, username, "Benutzername oder Passwort ist falsch.")
		return
	}
	a.limiter.reset(ip)
	if err := a.startSession(w, r, username, r.PostFormValue("remember") == "1", true); err != nil {
		log.Printf("Anmeldung: %v", err)
		a.renderLogin(w, r, tpl, http.StatusInternalServerError, username, "Die Anmeldung ist fehlgeschlagen.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookie, Path: "/login", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// startSession meldet an. remember („Angemeldet bleiben“): 30 Tage, sonst endet das Cookie mit dem
// Browser (die Sitzung gilt dann höchstens sessionLifetime). byPassword: Die Anmeldung mit Passwort
// zählt als Bestätigung für das Hinzufügen und Entfernen von Passkeys, die mit Passkey nicht.
func (a *App) startSession(w http.ResponseWriter, r *http.Request, username string, remember, byPassword bool) error {
	token, err := randomToken()
	if err != nil {
		return err
	}
	now := time.Now()
	lifetime := sessionLifetime
	if remember {
		lifetime = rememberLifetime
	}
	expires := now.Add(lifetime)
	confirmed := int64(0)
	if byPassword {
		confirmed = now.Unix()
	}
	if _, err := a.db.sql.Exec(`INSERT INTO sessions(token_hash,username,expires,pw_confirmed) VALUES(?,?,?,?)`,
		hashToken(token), username, expires.Unix(), confirmed); err != nil {
		return err
	}
	cookie := &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secureRequest(r),
	}
	if remember {
		cookie.MaxAge = int(rememberLifetime / time.Second)
		cookie.Expires = expires
	}
	http.SetCookie(w, cookie)
	return nil
}

func (a *App) handleLogoutForm(w http.ResponseWriter, r *http.Request, tpl *uiTemplates) {
	if _, token, ok := a.session(r); ok {
		if !tokenEqual(csrfFor(token), requestCSRF(r)) {
			tpl.errorPage(w, r, 419, "")
			return
		}
		_, _ = a.db.sql.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(token))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: legacySessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// formPath: Anmeldung und Abmeldung kommen als Formular, nicht als JSON.
func formPath(r *http.Request) bool {
	return r.URL.Path == "/login" || r.URL.Path == "/logout"
}
