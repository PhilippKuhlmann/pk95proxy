package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie   = "pk95proxy_session"
	sessionLifetime = 7 * 24 * time.Hour
	minPasswordLen  = 12
)

// Vergleichswert, damit ein unbekannter Benutzername nicht schneller scheitert.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("pk95proxy-dummy"), bcrypt.DefaultCost)

func (a *App) initialPasswordPath() string {
	return filepath.Join(a.cfg.DataDir, "initial-admin-password")
}

// ensureAdmin legt beim ersten Start das Konto "admin" mit Zufallspasswort an.
func (a *App) ensureAdmin() error {
	var n int
	if err := a.db.sql.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	password := base64.RawURLEncoding.EncodeToString(raw)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.initialPasswordPath(), []byte(password+"\n"), 0o600); err != nil {
		return err
	}
	_, err = a.db.sql.Exec(`INSERT INTO users(username,pw_hash) VALUES('admin',?)`, string(hash))
	if err == nil {
		log.Printf("Admin-Konto angelegt, Startpasswort liegt in %s", a.initialPasswordPath())
	}
	return err
}

// --- Routing -------------------------------------------------------------

// routeTable ist ein ServeMux, der sich seine Routen merkt: Der Test der Demo geht sie alle durch
// und findet so auch neue.
type routeTable struct {
	*http.ServeMux
	patterns []string
}

func (t *routeTable) Handle(pattern string, h http.Handler) {
	t.patterns = append(t.patterns, pattern)
	t.ServeMux.Handle(pattern, h)
}

func (t *routeTable) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	t.Handle(pattern, http.HandlerFunc(h))
}

func (a *App) routes() http.Handler {
	table := a.routeTable()
	h := sameOrigin(table)
	if !a.core.Enabled {
		h = sameOriginPage(table)
	}
	if a.demo {
		h = demoReadOnly(table, h)
	}
	return securityHeaders(h)
}

// routeTable: alle Routen, noch ohne die Prüfungen aus routes.
func (a *App) routeTable() *routeTable {
	mux := &routeTable{ServeMux: http.NewServeMux()}
	if a.core.Enabled {
		// Core-Modus: Anmeldung nur noch über den Token von Core, keine eigene Oberfläche.
		a.coreRoutes(mux)
		mux.HandleFunc("POST /api/login", coreWebOff)
	}
	// Ohne Core meldet man sich über das Formular unter /login an (ui.go).
	mux.Handle("POST /api/logout", a.auth(a.handleLogout))
	mux.Handle("GET /api/me", a.auth(a.handleMe))
	mux.Handle("POST /api/password", a.auth(a.handlePassword))
	mux.Handle("GET /api/hosts", a.auth(a.handleListHosts))
	mux.Handle("POST /api/hosts", a.auth(a.handleCreateHost))
	mux.Handle("PUT /api/hosts/{id}", a.auth(a.handleUpdateHost))
	mux.Handle("DELETE /api/hosts/{id}", a.auth(a.handleDeleteHost))
	mux.Handle("GET /api/hosts/checks", a.auth(a.handleHostChecks))
	mux.Handle("GET /api/health", a.auth(a.handleHealth))
	mux.Handle("GET /api/notifications", a.auth(a.handleGetNotify))
	mux.Handle("PUT /api/notifications", a.auth(a.handlePutNotify))
	mux.Handle("POST /api/notifications/test", a.auth(a.handleNotifyTest))
	mux.Handle("POST /api/notifications/telegram/chats", a.auth(a.handleTelegramChats))
	mux.Handle("GET /api/security", a.auth(a.handleGetSecurity))
	mux.Handle("PUT /api/security/countries", a.auth(a.handlePutSecurity))
	mux.Handle("PUT /api/security/guard", a.auth(a.handlePutGuard))
	mux.Handle("POST /api/security/guard/scan", a.auth(a.handleGuardScan))
	mux.Handle("POST /api/security/bans", a.auth(a.handleAddBan))
	mux.Handle("DELETE /api/security/bans", a.auth(a.handleDeleteBan))
	mux.Handle("PUT /api/security/hide-server", a.auth(a.handlePutHideServer))
	mux.Handle("GET /api/blocklists", a.auth(a.handleGetBlocklists))
	mux.Handle("POST /api/blocklists", a.auth(a.handleAddBlocklist))
	mux.Handle("PUT /api/blocklists/{id}", a.auth(a.handlePutBlocklist))
	mux.Handle("DELETE /api/blocklists/{id}", a.auth(a.handleDeleteBlocklist))
	mux.Handle("GET /api/acme-certs", a.auth(a.handleListAcme))
	mux.Handle("POST /api/acme-certs", a.auth(a.handleCreateAcme))
	mux.Handle("DELETE /api/acme-certs/{id}", a.auth(a.handleDeleteAcme))
	mux.Handle("GET /api/acme-certs/{id}/{file}", a.auth(a.handleDownloadAcme))
	mux.Handle("GET /api/certificates", a.auth(a.handleGetCerts))
	mux.Handle("POST /api/certificates", a.auth(a.handleUploadCert))
	mux.Handle("DELETE /api/certificates/{id}", a.auth(a.handleDeleteCert))
	mux.Handle("GET /api/streams", a.auth(a.handleListStreams))
	mux.Handle("POST /api/streams", a.auth(a.handleCreateStream))
	mux.Handle("PUT /api/streams/{id}", a.auth(a.handleUpdateStream))
	mux.Handle("DELETE /api/streams/{id}", a.auth(a.handleDeleteStream))
	mux.Handle("GET /api/access-lists", a.auth(a.handleListAccess))
	mux.Handle("POST /api/access-lists", a.auth(a.handleCreateAccess))
	mux.Handle("PUT /api/access-lists/{id}", a.auth(a.handleUpdateAccess))
	mux.Handle("DELETE /api/access-lists/{id}", a.auth(a.handleDeleteAccess))
	mux.Handle("GET /api/updates", a.auth(a.handleGetUpdates))
	mux.Handle("POST /api/updates/request", a.auth(a.handleUpdateRequest))
	mux.Handle("PUT /api/updates/policy", a.auth(a.handlePutPolicy))
	mux.Handle("GET /api/error-pages", a.auth(a.handleGetErrorPages))
	mux.Handle("PUT /api/error-pages", a.auth(a.handlePutErrorPages))
	mux.Handle("GET /api/error-pages/preview/{group}", a.auth(a.handlePreviewErrorPage))
	mux.Handle("GET /api/settings", a.auth(a.handleGetSettings))
	mux.Handle("PUT /api/settings", a.auth(a.handlePutSettings))
	mux.Handle("GET /api/stats", a.auth(a.handleStats))
	mux.Handle("GET /api/requests", a.auth(a.handleRequests))
	mux.Handle("GET /api/requests/clients", a.auth(a.handleRequestClients))
	mux.Handle("GET /api/hosts/daily", a.auth(a.handleHostsDaily))
	mux.Handle("GET /api/hosts/visitors", a.auth(a.handleHostsVisitors))
	mux.Handle("GET /api/hosts/{id}/waf", a.auth(a.handleGetHostWaf))
	mux.Handle("PUT /api/hosts/{id}/waf", a.auth(a.handlePutHostWaf))
	mux.Handle("POST /api/hosts/{id}/waf/exceptions", a.auth(a.handleAddWafExclusion))
	mux.Handle("DELETE /api/hosts/{id}/waf/exceptions/{exid}", a.auth(a.handleDeleteWafExclusion))
	mux.Handle("GET /api/waf/status", a.auth(a.handleWafStatus))
	mux.Handle("GET /api/waf/profiles", a.auth(a.handleWafProfiles))
	mux.Handle("GET /api/waf/groups", a.auth(a.handleWafGroups))
	mux.Handle("GET /api/waf/settings", a.auth(a.handleGetWafSettings))
	mux.Handle("PUT /api/waf/settings", a.auth(a.handlePutWafSettings))
	mux.Handle("POST /api/waf/settings/exceptions", a.auth(a.handleAddCentralException))
	mux.Handle("DELETE /api/waf/settings/exceptions/{exid}", a.auth(a.handleDeleteCentralException))
	mux.Handle("GET /api/waf/events", a.auth(a.handleWafEvents))
	mux.Handle("GET /api/waf/stats", a.auth(a.handleWafStats))
	mux.Handle("GET /api/status", a.auth(a.handleStatus))

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	if a.core.Enabled {
		mux.HandleFunc("/", coreWebOff)
	} else {
		a.uiRoutes(mux, sub)
	}
	return mux
}

// cacheAssets lässt große, unveränderliche Dateien im Browser liegen: die Karte und die Schriften.
func cacheAssets(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ui/fonts/") || r.URL.Path == "/world.json" {
			w.Header().Set("Cache-Control", "public, max-age=604800")
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin weist schreibende Anfragen fremder Seiten ab (zusätzlich zu SameSite=Strict).
func sameOrigin(next http.Handler) http.Handler { return checkOrigin(next, nil) }

// sameOriginPage: sameOrigin, but a refused form of the own web interface (login, logout) gets the
// 403 page of the interface instead of JSON (refusedForm).
func sameOriginPage(next http.Handler) http.Handler { return checkOrigin(next, refusedForm) }

func checkOrigin(next http.Handler, page func(http.ResponseWriter, *http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Host != r.Host {
					if page == nil || !formPath(r) || !page(w, r) {
						writeError(w, http.StatusForbidden, "Anfrage von fremder Seite abgewiesen")
					}
					return
				}
			}
			if ct := r.Header.Get("Content-Type"); r.ContentLength != 0 && !strings.HasPrefix(ct, "application/json") && !formPath(r) {
				writeError(w, http.StatusUnsupportedMediaType, "Es wird JSON erwartet")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeErr unterscheidet Eingabefehler (Text für den Nutzer) von internen Fehlern.
func writeErr(w http.ResponseWriter, err error) {
	var v validationError
	switch {
	case errors.As(err, &v):
		writeError(w, http.StatusBadRequest, v.msg)
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "Nicht gefunden")
	case errors.Is(err, context.Canceled):
		// Client hat die Anfrage abgebrochen.
	default:
		log.Printf("Fehler: %v", err)
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige Anfrage")
		return false
	}
	return true
}

// --- Anmeldung -----------------------------------------------------------

// loginLimiter bremst Passwort-Raten pro Quell-IP.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginAttempts
}

type loginAttempts struct {
	fails int
	until time.Time
}

const (
	maxLoginFails = 8
	loginLockout  = 15 * time.Minute
)

func newLoginLimiter() *loginLimiter { return &loginLimiter{entries: map[string]*loginAttempts{}} }

// limiterKey: one entry per IPv4 address and per IPv6 /64, the smallest network a provider hands
// out. Otherwise each address of the same network would get its own attempts.
func limiterKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

func (l *loginLimiter) blocked(ip string) bool {
	ip = limiterKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil {
		return false
	}
	if time.Now().After(e.until) {
		delete(l.entries, ip)
		return false
	}
	return e.fails >= maxLoginFails
}

// wait: how long ip still has to wait before the next login, 0 when it may try now.
func (l *loginLimiter) wait(ip string) time.Duration {
	if !l.blocked(ip) {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.entries[limiterKey(ip)]; e != nil {
		return time.Until(e.until)
	}
	return 0
}

func (l *loginLimiter) fail(ip string) {
	ip = limiterKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 10000 {
		l.entries = map[string]*loginAttempts{}
	}
	e := l.entries[ip]
	if e == nil {
		e = &loginAttempts{}
		l.entries[ip] = e
	}
	e.fails++
	e.until = time.Now().Add(loginLockout)
}

func (l *loginLimiter) reset(ip string) {
	ip = limiterKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type authedHandler func(w http.ResponseWriter, r *http.Request, user string)

func (a *App) auth(next authedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.core.Enabled {
			if a.core.validToken(r) {
				next(w, r, "pk95core")
				return
			}
			writeError(w, http.StatusUnauthorized, "Ungültiger Token")
			return
		}
		user, token, ok := a.session(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Bitte anmelden")
			return
		}
		// Jede schreibende Anfrage der Oberfläche trägt das CSRF-Token der Sitzung (pk95.api).
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !tokenEqual(csrfFor(token), requestCSRF(r)) {
			writeError(w, http.StatusForbidden, "Ungültiges CSRF-Token, bitte die Seite neu laden")
			return
		}
		next(w, r, user)
	})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request, _ string) {
	if token, ok := cookieValue(r, sessionCookie, legacySessionCookie); ok {
		_, _ = a.db.sql.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(token))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: legacySessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleMe(w http.ResponseWriter, _ *http.Request, user string) {
	_, err := os.Stat(a.initialPasswordPath())
	writeJSON(w, http.StatusOK, map[string]any{"username": user, "must_change_password": err == nil})
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request, user string) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.New) < minPasswordLen || len(in.New) > 72 {
		writeError(w, http.StatusBadRequest, "Das neue Passwort muss 12 bis 72 Zeichen lang sein")
		return
	}
	var hash string
	if err := a.db.sql.QueryRow(`SELECT pw_hash FROM users WHERE username=?`, user).Scan(&hash); err != nil {
		writeErr(w, err)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Current)) != nil {
		writeError(w, http.StatusBadRequest, "Das aktuelle Passwort stimmt nicht")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(in.New), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, err)
		return
	}
	if _, err := a.db.sql.Exec(`UPDATE users SET pw_hash=? WHERE username=?`, string(newHash), user); err != nil {
		writeErr(w, err)
		return
	}
	// Andere Sitzungen beenden; die aktuelle bleibt angemeldet.
	if token, ok := cookieValue(r, sessionCookie, legacySessionCookie); ok {
		_, _ = a.db.sql.Exec(`DELETE FROM sessions WHERE username=? AND token_hash<>?`, user, hashToken(token))
	}
	_ = os.Remove(a.initialPasswordPath())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Hosts ---------------------------------------------------------------

func (a *App) handleListHosts(w http.ResponseWriter, _ *http.Request, _ string) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.fillWafModes(a.db.sql, hosts); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (a *App) handleHostChecks(w http.ResponseWriter, r *http.Request, _ string) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	checks := a.checks.Check(r.Context(), hosts)
	// Kopie: Das Ergebnis liegt im Cache des Checkers und wird dort weiterverwendet.
	out := make([]HostCheck, len(checks))
	for i, c := range checks {
		state, err := a.db.loadHealthState(a.db.sql, c.HostID)
		if err != nil {
			writeErr(w, err)
			return
		}
		c.UpstreamKnown, c.UpstreamUp, c.Upstream = state.Known, state.Up && state.Fails == 0, state.Error
		out[i] = c
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleHealth(w http.ResponseWriter, r *http.Request, _ string) {
	report, err := a.healthReport(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *App) saveHost(ctx context.Context, id int64, in HostInput) (Host, error) {
	if err := in.Validate(); err != nil {
		return Host{}, err
	}
	var saved Host
	err := a.applyChange(ctx, func(tx *sql.Tx) error {
		hosts, err := a.db.ListHosts(tx)
		if err != nil {
			return err
		}
		if err := checkDomainConflicts(hosts, id, in.Domains); err != nil {
			return err
		}
		if in.Kind == kindStatus {
			proxies := map[int64]bool{}
			for _, h := range hosts {
				proxies[h.ID] = h.Kind == kindProxy
			}
			for _, sid := range in.StatusHosts {
				if !proxies[sid] {
					return invalid("Ein ausgewählter Dienst existiert nicht mehr oder ist kein Reverse Proxy")
				}
			}
		}
		if in.AccessListID != 0 {
			var users string
			err := tx.QueryRow(`SELECT users FROM access_lists WHERE id=?`, in.AccessListID).Scan(&users)
			if errors.Is(err, sql.ErrNoRows) {
				return invalid("Die gewählte Zugriffsliste existiert nicht mehr")
			}
			if err != nil {
				return err
			}
			// Mit Anmeldung: braucht HTTPS, sonst ginge das Passwort unverschlüsselt durchs Netz.
			if users != "[]" {
				if in.AllowHTTP {
					return invalid("Diese Zugriffsliste hat Benutzer und braucht HTTPS, sonst ginge das Passwort unverschlüsselt durchs Netz")
				}
				settings, err := a.caddySettings(tx)
				if err != nil {
					return err
				}
				if d := httpOnlyDomain(in.Domains, settings.CertFiles); d != "" {
					return invalid("Diese Zugriffsliste hat Benutzer und braucht HTTPS. %s hat kein Zertifikat, das Passwort ginge unverschlüsselt durchs Netz", d)
				}
			}
		}
		if id != 0 {
			cur, err := a.db.GetHost(tx, id)
			if err != nil {
				return err
			}
			// Neues Ziel oder deaktiviert: Der alte Zustand sagt nichts mehr aus.
			if !in.Enabled || in.Kind != kindProxy || cur.Scheme != in.Scheme || cur.UpstreamHost != in.UpstreamHost || cur.UpstreamPort != in.UpstreamPort {
				if _, err := tx.Exec(`DELETE FROM health_state WHERE host_id=?`, id); err != nil {
					return err
				}
			}
		}
		newID, err := a.db.SaveHost(tx, id, in)
		if err != nil {
			return err
		}
		// Neue Reverse Proxys starten mit new_host_mode und den zentralen Einstellungen; HostInput kennt dafür kein Feld.
		if id == 0 && in.Kind == kindProxy && a.wafAvailable() {
			c := defaultWafConfig(a.db.loadWafSettings(tx).NewHostMode)
			c.Inherit = true
			if err := a.db.saveWafSettings(tx, newID, c, time.Now()); err != nil {
				return err
			}
		}
		saved, err = a.db.GetHost(tx, newID)
		if err != nil {
			return err
		}
		one := []Host{saved}
		if err := a.fillWafModes(tx, one); err != nil {
			return err
		}
		saved = one[0]
		return nil
	})
	if err == nil {
		a.kickHealth()
		a.kickStatusPages()
	}
	return saved, err
}

func (a *App) handleCreateHost(w http.ResponseWriter, r *http.Request, _ string) {
	var in HostInput
	if !readJSON(w, r, &in) {
		return
	}
	h, err := a.saveHost(r.Context(), 0, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, h)
}

func (a *App) handleUpdateHost(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	var in HostInput
	if !readJSON(w, r, &in) {
		return
	}
	h, err := a.saveHost(r.Context(), id, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (a *App) handleDeleteHost(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM hosts WHERE id=?`, `DELETE FROM health_state WHERE host_id=?`, `DELETE FROM health_checks WHERE host_id=?`, `DELETE FROM health_events WHERE host_id=?`,
			`DELETE FROM waf_hosts WHERE host_id=?`, `DELETE FROM waf_exclusions WHERE host_id=?`} {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.kickStatusPages()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Einstellungen und Status --------------------------------------------

func (a *App) handleGetSettings(w http.ResponseWriter, _ *http.Request, _ string) {
	s, err := a.db.GetSettings(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *App) handlePutSettings(w http.ResponseWriter, r *http.Request, _ string) {
	var s Settings
	if !readJSON(w, r, &s) {
		return
	}
	if err := s.Validate(); err != nil {
		writeErr(w, err)
		return
	}
	err := a.applyChange(r.Context(), func(tx *sql.Tx) error { return a.db.SaveSettings(tx, s) })
	if err != nil {
		writeErr(w, err)
		return
	}
	a.logPublishAuth()
	writeJSON(w, http.StatusOK, s)
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request, _ string) {
	var rows int64
	var oldest, newest sql.NullInt64
	_ = a.db.sql.QueryRowContext(r.Context(), `SELECT COALESCE(MAX(id)-MIN(id)+1,0), MIN(ts), MAX(ts) FROM requests`).Scan(&rows, &oldest, &newest)
	var size int64
	if fi, err := os.Stat(dbPath(a.cfg.DataDir)); err == nil {
		size = fi.Size()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"caddy_ok":  a.caddy.Healthy(r.Context()),
		"rows":      rows,
		"oldest_ts": oldest.Int64,
		"newest_ts": newest.Int64,
		"db_bytes":  size,
		"geoip":     a.geo.reader != nil,
	})
}

// --- Statistik -----------------------------------------------------------

func (a *App) handleStats(w http.ResponseWriter, r *http.Request, _ string) {
	f, err := statsFilterFrom(r.URL.Query())
	if err != nil {
		writeErr(w, err)
		return
	}
	s, err := a.computeStats(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func statsFilterFrom(q url.Values) (StatsFilter, error) {
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		return StatsFilter{}, err
	}
	f := StatsFilter{Range: q.Get("range"), Host: q.Get("host"), HideBots: q.Get("hide_bots") == "1",
		Client: client, ExcludeClients: joinClients(exclude)}
	if f.Range == "" {
		f.Range = "24h"
	}
	return f, nil
}

// handleRequestClients nennt die Client-Namen im Zeitraum mit Anzahl (Auswahl für den Client-Filter).
func (a *App) handleRequestClients(w http.ResponseWriter, r *http.Request, _ string) {
	f, err := statsFilterFrom(r.URL.Query())
	if err != nil {
		writeErr(w, err)
		return
	}
	l, err := a.listClients(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// parseTimeRange liest from und to (ms, from inklusiv, to exklusiv) wie in /api/hosts/daily. Fehlt
// eines, ist der Zeitraum dort offen.
func parseTimeRange(q url.Values) (from, to int64, err error) {
	for _, p := range []struct {
		name string
		v    *int64
	}{{"from", &from}, {"to", &to}} {
		raw := q.Get(p.name)
		if raw == "" {
			continue
		}
		if *p.v, err = strconv.ParseInt(raw, 10, 64); err != nil || *p.v <= 0 {
			return 0, 0, invalid("%s muss ein Zeitpunkt in Millisekunden sein", p.name)
		}
	}
	if from > 0 && to > 0 && to <= from {
		return 0, 0, invalid("to muss nach from liegen")
	}
	return from, to, nil
}

func (a *App) handleRequests(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	from, to, err := parseTimeRange(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	rows, err := a.listRequests(r.Context(), RequestFilter{
		Host: q.Get("host"), IP: q.Get("ip"), Country: q.Get("country"), Status: q.Get("status"), Query: q.Get("q"),
		Proto: q.Get("proto"), Path: q.Get("path"), Referer: q.Get("referer"),
		HideBots: q.Get("hide_bots") == "1", Client: client, ExcludeClients: exclude,
		Before: before, After: after, From: from, To: to, Limit: limit,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}
