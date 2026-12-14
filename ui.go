// Eigene Oberfläche ohne PK95 Core, im Design von Core: Das UI-Kit von Core liegt unter web/ui
// (ausgeliefert unter /ui/), die Seiten sind Go-Templates in web/templates. Jede Seite holt ihre
// Daten im Browser über die eigene API (/api/…) mit pk95.api(). Unter Core gibt es diese
// Oberfläche nicht (coreWebOff), dort rendert Core die Seiten.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	// MustChangePassword: Das Startpasswort ist noch aktiv.
	MustChangePassword bool
	// Demo: Demo-Modus (PK95_DEMO), zeigt das Banner aus dem UI-Kit.
	Demo bool
}

type loginView struct {
	Version, CSRF, Username, Error, Tagline string
	Remember                                bool
	// Demo: Hinweis mit Benutzer und Passwort der Demo.
	Demo bool
}

// accountPage: /account mit den Passkeys, im Benutzermenü statt in der Seitenleiste.
var accountPage = uiPage{Key: "account", Label: "Passkeys", Icon: "key", Path: "/account"}

// uiTemplates hält pro Seite einen fertigen Satz aus Rahmen und Seite.
type uiTemplates struct {
	pages map[string]*template.Template
	login *template.Template
}

// uiClasses: Klassen der Blade-Komponenten aus Core (resources/views/components), damit die
// Seiten dieselben Flächen, Knöpfe und Felder zeigen. Nur Klassen, die pk95.css enthält.
var uiClasses = map[string]string{
	"btn":       "items-center justify-center gap-1.5 rounded-lg font-DINPro-bold shadow-xs transition-colors focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-gray-800",
	"md":        "inline-flex px-4 py-2 text-sm",
	"sm":        "inline-flex px-3 py-1.5 text-xs",
	"blue":      "bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500",
	"red":       "bg-red-600 text-white hover:bg-red-700 focus:ring-red-500",
	"gray":      "bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600",
	"panel":     "rounded-xl border border-gray-200 bg-white shadow-xs dark:border-gray-700 dark:bg-gray-800",
	"p-normal":  "p-5",
	"p-eng":     "p-4",
	"p-weit":    "p-10",
	"input":     "rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500 mt-1 w-full",
	"select":    "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500 mt-1",
	"textarea":  "w-full min-w-0 resize-y font-mono text-xs leading-relaxed rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500 mt-1",
	"label":     "block font-medium text-sm text-gray-900 dark:text-gray-100",
	"field":     "flex min-w-0 flex-col",
	"hilfe":     "mt-1 block text-xs text-gray-500 dark:text-gray-400",
	"checkbox":  "mt-0.5 rounded border-gray-300 text-cerulean-600 focus:ring-cerulean-500 dark:border-gray-600 dark:bg-gray-700",
	"thead":     "border-b border-gray-200 text-xs uppercase tracking-wide text-gray-500 dark:border-gray-700 dark:text-gray-400",
	"tbody":     "divide-y divide-gray-100 dark:divide-gray-700",
	"section":   "flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-4 mt-6 dark:border-gray-700",
	"sectionT":  "text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400",
	"h2":        "font-DINPro-bold text-gray-900 dark:text-gray-100",
	"muted":     "text-gray-500 dark:text-gray-400",
	"callout":   "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-700/60 dark:bg-amber-900/20",
	"calloutH":  "font-DINPro-bold text-amber-900 dark:text-amber-200",
	"calloutT":  "text-sm text-amber-800 dark:text-amber-300",
	"info":      "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-cerulean-200 bg-cerulean-50 hover:border-cerulean-400 dark:bg-cerulean-900/10 dark:border-cerulean-800 dark:hover:border-cerulean-600",
	"infoH":     "font-DINPro-bold text-cerulean-900 dark:text-cerulean-200",
	"infoT":     "text-sm text-cerulean-700 dark:text-cerulean-400",
	"switch":    "relative inline-flex h-6 w-11 shrink-0 items-center rounded-md p-[3px] transition-colors focus:outline-hidden focus:ring-2 focus:ring-cerulean-500 focus:ring-offset-2 dark:focus:ring-offset-gray-800",
	"knob":      "inline-block size-4.5 rounded-sm bg-white transition-transform",
	"header":    "flex flex-wrap w-full items-center justify-between gap-3 px-3 pt-4 pb-1",
	"h1":        "flex flex-wrap items-center gap-3 text-2xl font-CoconPro text-gray-900 dark:text-gray-100",
	"modalFoot": "max-sm:min-h-11",
}

func loadUITemplates(webRoot fs.FS) (*uiTemplates, error) {
	icons := map[string]string{}
	raw, err := fs.ReadFile(webRoot, "ui/icons.json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &icons); err != nil {
		return nil, fmt.Errorf("icons.json: %w", err)
	}
	funcs := template.FuncMap{
		// icon zeichnet ein Symbol des UI-Kits (Heroicons outline) wie die Blade-Komponente x-icon.
		"icon": func(name, class string) (template.HTML, error) {
			d, ok := icons[name]
			if !ok {
				return "", fmt.Errorf("unbekanntes Symbol %q", name)
			}
			return template.HTML(`<svg class="` + template.HTMLEscapeString(class) +
				`" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="` +
				template.HTMLEscapeString(d) + `" /></svg>`), nil
		},
		// cls liefert die Klassen der Core-Komponenten (x-panel, x-input.button, ...), mehrere Namen werden verbunden.
		"cls": func(names ...string) (string, error) {
			out := make([]string, 0, len(names))
			for _, n := range names {
				c, ok := uiClasses[n]
				if !ok {
					return "", fmt.Errorf("unbekannte Klasse %q", n)
				}
				out = append(out, c)
			}
			return strings.Join(out, " "), nil
		},
		// dict baut Argumente für Bausteine aus templates/partials.
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, fmt.Errorf("dict: ungerade Zahl an Argumenten")
			}
			m := make(map[string]any, len(kv)/2)
			for i := 0; i < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict: Schlüssel %v ist kein Text", kv[i])
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
	}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	t := &uiTemplates{pages: map[string]*template.Template{}}
	for _, p := range append(uiPages(), accountPage) {
		pt, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := pt.ParseFS(webRoot, "templates/pages/"+p.Key+".html"); err != nil {
			return nil, fmt.Errorf("Seite %s: %w", p.Key, err)
		}
		t.pages[p.Key] = pt
	}
	if t.login, err = template.New("login.html").Funcs(funcs).ParseFS(webRoot, "templates/login.html"); err != nil {
		return nil, err
	}
	return t, nil
}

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
func (a *App) uiRoutes(mux *http.ServeMux, webRoot fs.FS) {
	tpl, err := loadUITemplates(webRoot)
	if err != nil {
		panic(err)
	}
	assets := cacheAssets(http.FileServerFS(webRoot))
	for _, prefix := range []string{"/ui/", "/js/"} {
		mux.Handle("GET "+prefix, assets)
	}
	mux.Handle("GET /world.json", assets)

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := a.session(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		a.renderLogin(w, r, tpl, http.StatusOK, "", "")
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) { a.handleLoginForm(w, r, tpl) })
	mux.HandleFunc("POST /logout", a.handleLogoutForm)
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

// pageHeaders: Das Alpine im UI-Kit wertet Ausdrücke mit Function() aus und braucht darum
// 'unsafe-eval'. Nur für die HTML-Seiten; die API behält die strenge Regel aus securityHeaders.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// Mit no-referrer schicken Browser bei Formularen "Origin: null", sameOrigin wiese sie ab.
	h.Set("Referrer-Policy", "same-origin")
}

func (a *App) renderPage(w http.ResponseWriter, r *http.Request, tpl *uiTemplates, page uiPage) {
	user, token, ok := a.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	_, err := os.Stat(a.initialPasswordPath())
	view := uiView{
		Page: page, Pages: uiPages(), Version: version, User: user, Initials: initials(user),
		CSRF: csrfFor(token), MustChangePassword: err == nil && !a.demo, Demo: a.demo,
	}
	pageHeaders(w)
	if err := tpl.pages[page.Key].ExecuteTemplate(w, "layout.html", view); err != nil {
		log.Printf("Seite %s: %v", page.Key, err)
	}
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
	pageHeaders(w)
	w.WriteHeader(status)
	view.Version, view.CSRF, view.Tagline, view.Demo = version, token, uiTagline, a.demo
	if err := tpl.login.Execute(w, view); err != nil {
		log.Printf("Anmeldeseite: %v", err)
	}
}

func (a *App) handleLoginForm(w http.ResponseWriter, r *http.Request, tpl *uiTemplates) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || !tokenEqual(c.Value, r.PostFormValue(csrfField)) {
		a.renderLogin(w, r, tpl, http.StatusForbidden, username, "Die Anmeldeseite war abgelaufen, bitte noch einmal anmelden.")
		return
	}
	ip := clientIP(r)
	if a.limiter.blocked(ip) {
		a.renderLogin(w, r, tpl, http.StatusTooManyRequests, username, "Zu viele Fehlversuche, bitte in 15 Minuten erneut versuchen.")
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
		a.renderLogin(w, r, tpl, http.StatusUnauthorized, username, "Benutzername oder Passwort falsch.")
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

func (a *App) handleLogoutForm(w http.ResponseWriter, r *http.Request) {
	if _, token, ok := a.session(r); ok {
		if !tokenEqual(csrfFor(token), requestCSRF(r)) {
			http.Error(w, "Ungültiges CSRF-Token", http.StatusForbidden)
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
