package main

// Zugriffslisten mit eigener Login-Seite. Caddy kann das nicht selbst: Es kennt nur den Dialog des
// Browsers. Vor jeder Anfrage an einen geschützten Host fragt es darum diesen Dienst.
//
// Der Dienst ist bewusst vom Panel getrennt. Er lauscht nur auf Loopback, kennt keine Verwaltungsfunktion
// und sieht aus der Datenbank nichts außer den Listen. Die Login-Seite kommt so ohne das Panel ins Internet.
// Fällt er aus, liefert Caddy 502: Geschützte Hosts bleiben dann zu.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	authListen     = "127.0.0.1:8081"
	authDirName    = "auth"
	authConfigName = "config.json"
	authSecretName = "secret"
	authCookie     = "__Host-pk95proxy_auth"
	authPathPrefix = "/.pk95proxy-auth/"
	authLoginPath  = authPathPrefix + "login"
	authLogoutPath = authPathPrefix + "logout"

	authModeAll = "all"
	authModeAny = "any"

	headerAuthList = "X-Pp-List"
	headerAuthIP   = "X-Pp-Client-Ip"
	// Scheme of the visitor's request, set by Caddy. Configurations from before 1.18 do not send
	// it; then the request counts as HTTPS as before.
	headerAuthScheme = "X-Pp-Scheme"

	authMaxForm = 64 << 10
	// bcrypt ist absichtlich teuer. Mehr gleichzeitige Prüfungen würden den Proxy bremsen.
	authBcryptSlots = 4
)

type authUser struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
	Version  int    `json:"version"`
}

type authList struct {
	ID           int64      `json:"id"`
	Title        string     `json:"title"`
	Mode         string     `json:"mode"`
	Allow        []string   `json:"allow"`
	Deny         []string   `json:"deny"`
	SessionHours int        `json:"session_hours"`
	Users        []authUser `json:"users"`
	IsInternal   bool       `json:"is_internal"`
}

type authConfig struct {
	Lists         []authList `json:"lists"`
	ForbiddenHTML string     `json:"forbidden_html"`
}

type compiledList struct {
	authList
	allow, deny []netip.Prefix
	users       map[string]authUser
}

type authDecision int

const (
	authAllow authDecision = iota
	authNeedLogin
	authDeny
)

func containsAddr(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// decide ist die Regel der Liste. Gesperrte Adressen kommen nie durch, auch nicht mit Passwort.
func (l *compiledList) decide(ip netip.Addr, hasSession bool) authDecision {
	if !ip.IsValid() {
		return authDeny
	}
	ip = ip.Unmap().WithZone("")
	if containsAddr(l.deny, ip) {
		return authDeny
	}
	allowed := containsAddr(l.allow, ip)
	hasUsers := len(l.users) > 0
	if l.Mode == authModeAny {
		switch {
		case allowed || (hasSession && hasUsers):
			return authAllow
		case hasUsers:
			return authNeedLogin
		}
		return authDeny
	}
	// Beides nötig: Bei falscher Adresse wird gar kein Login angeboten.
	if len(l.allow) > 0 && !allowed {
		return authDeny
	}
	if !hasUsers || hasSession {
		return authAllow
	}
	return authNeedLogin
}

// --- Sitzung -------------------------------------------------------------

type authSession struct {
	List    int64  `json:"l"`
	User    string `json:"u"`
	Version int    `json:"v"`
	Host    string `json:"h"`
	Expires int64  `json:"e"`
}

func signSession(secret []byte, s authSession) string {
	raw, _ := json.Marshal(s)
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func readSession(secret []byte, token string) (authSession, bool) {
	var s authSession
	body, sig, ok := strings.Cut(token, ".")
	if !ok {
		return s, false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return s, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	if !hmac.Equal(got, mac.Sum(nil)) {
		return s, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return s, false
	}
	return s, true
}

// --- Dienst --------------------------------------------------------------

type authServer struct {
	secret  []byte
	lists   atomic.Pointer[map[int64]*compiledList]
	denied  atomic.Pointer[string]
	limiter *loginLimiter
	slots   chan struct{}
	now     func() time.Time
	dummy   []byte
}

func newAuthServer(secret []byte) *authServer {
	s := &authServer{secret: secret, limiter: newLoginLimiter(), slots: make(chan struct{}, authBcryptSlots), now: time.Now, dummy: dummyHash}
	empty := map[int64]*compiledList{}
	s.lists.Store(&empty)
	page := ""
	s.denied.Store(&page)
	return s
}

func (s *authServer) load(cfg authConfig) {
	next := make(map[int64]*compiledList, len(cfg.Lists))
	for _, l := range cfg.Lists {
		c := &compiledList{authList: l, allow: parsePrefixes(l.Allow), deny: parsePrefixes(l.Deny), users: map[string]authUser{}}
		for _, u := range l.Users {
			c.users[u.Username] = u
		}
		next[l.ID] = c
	}
	s.lists.Store(&next)
	s.denied.Store(&cfg.ForbiddenHTML)
}

func (s *authServer) listFor(r *http.Request) *compiledList {
	id, err := strconv.ParseInt(r.Header.Get(headerAuthList), 10, 64)
	if err != nil {
		return nil
	}
	return (*s.lists.Load())[id]
}

func clientAddr(r *http.Request) netip.Addr {
	a, err := netip.ParseAddr(r.Header.Get(headerAuthIP))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

func requestHost(r *http.Request) string { return strings.ToLower(hostnameOf(r.Host)) }

// sessionOf prüft das Cookie. Ein neues Passwort oder ein gelöschter Benutzer beendet alle Sitzungen.
func (s *authServer) sessionOf(r *http.Request, l *compiledList) bool {
	value, found := cookieValue(r, authCookie, legacyAuthCookie)
	if !found {
		return false
	}
	sess, ok := readSession(s.secret, value)
	if !ok || sess.List != l.ID || sess.Host != requestHost(r) || sess.Expires <= s.now().Unix() {
		return false
	}
	u, ok := l.users[sess.User]
	return ok && u.Version == sess.Version
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

const authPageCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func (s *authServer) writeDenied(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	page := *s.denied.Load()
	if !wantsHTML(r) || page == "" {
		http.Error(w, "Kein Zugriff", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(page))
}

// safeNext lässt nur Pfade auf demselben Host zu, sonst ließe sich der Login für Phishing nutzen.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") || strings.ContainsAny(next, "\r\n\t") || strings.HasPrefix(next, authPathPrefix) {
		return "/"
	}
	return next
}

func (s *authServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	l := s.listFor(r)
	if l == nil {
		s.writeDenied(w, r)
		return
	}
	switch l.decide(clientAddr(r), s.sessionOf(r, l)) {
	case authAllow:
		w.WriteHeader(http.StatusNoContent)
	case authDeny:
		s.writeDenied(w, r)
	default:
		method := r.Header.Get("X-Forwarded-Method")
		if (method == http.MethodGet || method == http.MethodHead) && wantsHTML(r) {
			w.Header().Set("Cache-Control", "no-store")
			target := authLoginPath + "?next=" + url.QueryEscape(safeNext(r.Header.Get("X-Forwarded-Uri")))
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		// Ohne WWW-Authenticate: Sonst öffnen Browser bei Hintergrund-Anfragen ihren Dialog.
		http.Error(w, "Anmeldung erforderlich", http.StatusUnauthorized)
	}
}

var authLoginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>
:root { --page:#f5f5f7; --card:#fff; --ink:#1d1d1f; --muted:#6e6e73; --line:rgba(0,0,0,.16); --accent:#0071e3; --ring:rgba(0,113,227,.2); --err:#c5000f; --err-bg:rgba(255,59,48,.1); }
@media (prefers-color-scheme: dark) { :root { --page:#000; --card:#1c1c1e; --ink:#f5f5f7; --muted:#98989d; --line:rgba(255,255,255,.18); --accent:#0a84ff; --ring:rgba(10,132,255,.25); --err:#ff7b72; --err-bg:rgba(255,69,58,.18); } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; padding:24px 16px; background:var(--page); color:var(--ink); font:15px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif; -webkit-font-smoothing:antialiased; }
form { width:100%; max-width:380px; display:grid; gap:16px; background:var(--card); border-radius:22px; padding:32px; }
h1 { margin:0; font-size:24px; font-weight:700; letter-spacing:-.02em; text-align:center; text-wrap:balance; }
.host { margin:-10px 0 0; color:var(--muted); font-size:13px; text-align:center; overflow-wrap:anywhere; }
label { display:grid; gap:4px; font-size:13px; font-weight:500; }
input { font:inherit; font-size:16px; color:var(--ink); background:transparent; border:1px solid var(--line); border-radius:10px; padding:9px 11px; width:100%; }
input:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px var(--ring); }
button { font:inherit; font-weight:600; color:#fff; background:#0071e3; border:0; border-radius:980px; padding:11px 16px; cursor:pointer; }
button:hover { filter:brightness(1.08); }
button:focus-visible { outline:3px solid var(--accent); outline-offset:2px; }
.error { margin:0; color:var(--err); background:var(--err-bg); border-radius:10px; padding:9px 12px; font-size:14px; }
.note { margin:0; color:var(--muted); font-size:14px; text-align:center; }
</style>
</head>
<body>
<form method="post" action="{{.Action}}">
<h1>{{.Title}}</h1>
<p class="host">{{.Host}}</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
{{if .NoTLS}}<p class="note">Anmeldung nur über HTTPS. Diese Adresse hat kein Zertifikat, das Passwort ginge unverschlüsselt durchs Netz.</p>
{{else if .Logout}}<p class="note">{{if .LoggedIn}}Du bist angemeldet.{{else}}Du bist abgemeldet.{{end}}</p>
{{if .LoggedIn}}<button type="submit">Abmelden</button>{{end}}
{{else}}<input type="hidden" name="next" value="{{.Next}}">
<label>Benutzername<input type="text" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></label>
<label>Passwort<input type="password" name="password" autocomplete="current-password" required></label>
<button type="submit">Anmelden</button>
{{end}}</form>
</body>
</html>
`))

type authPageData struct {
	Title, Host, Action, Next, Error string
	Logout, LoggedIn                 bool
	// NoTLS: plain HTTP, no password form. The session cookie needs HTTPS anyway.
	NoTLS bool
}

// plainHTTP: the visitor reached the host without TLS (an internal name without a certificate).
func plainHTTP(r *http.Request) bool { return r.Header.Get(headerAuthScheme) == "http" }

func (s *authServer) renderPage(w http.ResponseWriter, code int, d authPageData) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", authPageCSP)
	h.Set("X-Frame-Options", "DENY")
	// Nicht no-referrer: Browser senden dann beim Absenden "Origin: null", und sameOriginForm lehnt ab.
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(code)
	_ = authLoginTemplate.Execute(w, d)
}

func listTitle(l *compiledList) string {
	if l.Title != "" {
		return l.Title
	}
	return "Anmeldung"
}

// sameOriginForm weist Formulare fremder Seiten ab, sonst ließe sich jemand in ein fremdes Konto einloggen.
func sameOriginForm(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func (s *authServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	l := s.listFor(r)
	if l == nil {
		s.writeDenied(w, r)
		return
	}
	ip := clientAddr(r)
	has := s.sessionOf(r, l)
	decision := l.decide(ip, has)
	if decision == authDeny {
		s.writeDenied(w, r)
		return
	}
	page := authPageData{Title: listTitle(l), Host: requestHost(r), Action: authLoginPath}
	// No password over plain HTTP, neither as a form nor as a submitted one.
	if plainHTTP(r) {
		page.NoTLS = true
		s.renderPage(w, http.StatusForbidden, page)
		return
	}
	if r.Method != http.MethodPost {
		page.Next = safeNext(r.URL.Query().Get("next"))
		// Schon drin: Keine Login-Seite zeigen. Bei "eine Bedingung genügt" reicht auch die Adresse.
		if decision == authAllow {
			http.Redirect(w, r, page.Next, http.StatusSeeOther)
			return
		}
		s.renderPage(w, http.StatusOK, page)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, authMaxForm)
	if err := r.ParseForm(); err != nil || !sameOriginForm(r) {
		http.Error(w, "Ungültige Anfrage", http.StatusBadRequest)
		return
	}
	page.Next = safeNext(r.PostForm.Get("next"))
	limitKey := ip.String()
	if s.limiter.blocked(limitKey) {
		page.Error = "Zu viele Fehlversuche, bitte in 15 Minuten erneut versuchen."
		s.renderPage(w, http.StatusTooManyRequests, page)
		return
	}
	user, ok := l.users[r.PostForm.Get("username")]
	hash := []byte(user.Hash)
	if !ok {
		// Gleicher Aufwand wie bei einem echten Konto, die Antwortzeit verrät keine Benutzernamen.
		hash = s.dummy
	}
	select {
	case s.slots <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	err := bcrypt.CompareHashAndPassword(hash, []byte(r.PostForm.Get("password")))
	<-s.slots
	if err != nil || !ok {
		s.limiter.fail(limitKey)
		page.Error = "Benutzername oder Passwort falsch."
		s.renderPage(w, http.StatusUnauthorized, page)
		return
	}
	s.limiter.reset(limitKey)
	expires := s.now().Add(time.Duration(l.SessionHours) * time.Hour)
	token := signSession(s.secret, authSession{List: l.ID, User: user.Username, Version: user.Version, Host: requestHost(r), Expires: expires.Unix()})
	http.SetCookie(w, &http.Cookie{Name: authCookie, Value: token, Path: "/", Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, page.Next, http.StatusSeeOther)
}

func (s *authServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	l := s.listFor(r)
	if l == nil {
		s.writeDenied(w, r)
		return
	}
	page := authPageData{Title: listTitle(l), Host: requestHost(r), Action: authLogoutPath, Logout: true}
	if r.Method != http.MethodPost {
		page.LoggedIn = s.sessionOf(r, l)
		s.renderPage(w, http.StatusOK, page)
		return
	}
	if !sameOriginForm(r) {
		http.Error(w, "Ungültige Anfrage", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: authCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: legacyAuthCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	s.renderPage(w, http.StatusOK, page)
}

func (s *authServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/verify", s.handleVerify)
	mux.HandleFunc(authLoginPath, s.handleLogin)
	mux.HandleFunc(authLogoutPath, s.handleLogout)
	return mux
}

// loadOrCreateSecret liest den Schlüssel für die Sitzungen. Geht er verloren, müssen sich alle neu anmelden.
func loadOrCreateSecret(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if len(raw) >= 32 {
			return raw, nil
		}
		return nil, errors.New("Schlüsseldatei ist zu kurz")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return raw, writeFileAtomic(path, raw, 0o600)
}

// runAuthService ist der Einstieg für "pk95proxy auth".
func runAuthService(args []string) {
	dataDir := defaultDataDir
	if len(args) == 1 {
		dataDir = args[0]
	}
	dir := filepath.Join(dataDir, authDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("Anmeldedienst: %v", err)
	}
	secret, err := loadOrCreateSecret(filepath.Join(dir, authSecretName))
	if err != nil {
		log.Fatalf("Anmeldedienst: %v", err)
	}
	srv := newAuthServer(secret)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	watch := &fileWatch{path: filepath.Join(dir, authConfigName)}
	reload := func() {
		if !watch.changed() {
			return
		}
		raw, err := readUntrusted(watch.path, 16<<20)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("Anmeldedienst: %v", err)
			}
			return
		}
		var cfg authConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			log.Printf("Anmeldedienst: Konfiguration ungültig: %v", err)
			return
		}
		srv.load(cfg)
	}
	reload()
	go func() {
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				reload()
			}
		}
	}()
	httpSrv := &http.Server{Handler: srv.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
	}()
	ln, err := net.Listen("tcp", authListen)
	if err != nil {
		log.Fatalf("Anmeldedienst: %v", err)
	}
	log.Printf("Anmeldedienst lauscht auf %s", authListen)
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
