package main

// Passkeys der eigenständigen Oberfläche wie in PK95 Core v1.38.0 (ui-kit/README.md → „Passkeys“):
// Anmeldung unter /login, Liste unter /account. Das Verhalten im Browser steckt in pk95.js
// (pk95PasskeyLogin, pk95Passkeys). Schlüssel, Challenges und Credentials werden nie geloggt.

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

const (
	passkeyChallengeTTL = 5 * time.Minute
	// Hinzufügen und Entfernen brauchen ein Passwort, das in dieser Zeit bestätigt wurde.
	passwordConfirmTTL = 15 * time.Minute
	// „Angemeldet bleiben“ (remember=1).
	rememberLifetime = 30 * 24 * time.Hour
	passkeyNameMax   = 60
	// Obergrenze offener Challenges: Die Anmeldeseite legt sie ohne Anmeldung an.
	passkeyMaxChallenges = 1000
	passkeyUIURLEnv      = "PK95_UI_URL"
)

const (
	msgPasskeysOff     = "Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL)."
	msgPasskeysHTTP    = "Passkeys gehen nur über die HTTPS-Adresse der Oberfläche."
	msgConfirmPassword = "Bitte bestätige zuerst dein Passwort."
	msgWrongPassword   = "Das Passwort ist falsch."
	msgTooMany         = "Zu viele Fehlversuche, bitte in 15 Minuten erneut versuchen."
	msgLoginExpired    = "Die Anmeldeseite war abgelaufen, bitte die Seite neu laden."
	msgPasskeyInvalid  = "Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an."
	msgChallengeGone   = "Die Anfrage ist abgelaufen. Bitte versuche es noch einmal."
)

// passkeyService hält die WebAuthn-Einstellungen und die offenen Challenges.
type passkeyService struct {
	wa *webauthn.WebAuthn // nil: keine Passkeys (PK95_UI_URL fehlt oder ist ungültig)
	// allowHTTP: nur die Demo unter http://localhost (Browser erlauben Passkeys dort ohne HTTPS).
	allowHTTP bool

	mu         sync.Mutex
	challenges map[string]passkeyChallenge
	now        func() time.Time
}

type passkeyChallenge struct {
	data    webauthn.SessionData
	expires time.Time
}

// newPasskeyService liest die Adresse der Oberfläche. Ohne sie oder mit einer ungültigen gibt es
// keine Passkeys; der Fehler sagt warum.
func newPasskeyService(rawURL string) (*passkeyService, error) {
	s := &passkeyService{challenges: map[string]passkeyChallenge{}, now: time.Now}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return s, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return s, fmt.Errorf("%s muss die HTTPS-Adresse der Oberfläche sein, z. B. https://proxy.example.com", passkeyUIURLEnv)
	}
	wa, err := newWebAuthn(u.Hostname(), "https://"+u.Host)
	if err != nil {
		return s, fmt.Errorf("%s: %w", passkeyUIURLEnv, err)
	}
	s.wa = wa
	return s, nil
}

// newDemoPasskeys: Passkeys für die Demo unter http://localhost:<Port>. Im Betrieb gibt es diese
// Ausnahme nicht, dort gilt nur PK95_UI_URL mit HTTPS.
func newDemoPasskeys(listen string) (*passkeyService, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	wa, err := newWebAuthn("localhost", "http://localhost:"+port)
	if err != nil {
		return nil, err
	}
	return &passkeyService{wa: wa, allowHTTP: true, challenges: map[string]passkeyChallenge{}, now: time.Now}, nil
}

// newWebAuthn: Relying Party „PK95 Proxy“, auffindbare Passkeys, Nutzerprüfung bevorzugt, ohne Attestation.
func newWebAuthn(rpID, origin string) (*webauthn.WebAuthn, error) {
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyChallengeTTL, TimeoutUVD: passkeyChallengeTTL}
	return webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         "PK95 Proxy",
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
}

// put merkt sich eine Challenge; false, wenn schon zu viele offen sind.
func (s *passkeyService) put(key string, data *webauthn.SessionData) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, c := range s.challenges {
		if now.After(c.expires) {
			delete(s.challenges, k)
		}
	}
	if _, replace := s.challenges[key]; !replace && len(s.challenges) >= passkeyMaxChallenges {
		return false
	}
	s.challenges[key] = passkeyChallenge{data: *data, expires: now.Add(passkeyChallengeTTL)}
	return true
}

// take gibt eine Challenge genau einmal heraus.
func (s *passkeyService) take(key string) (webauthn.SessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenges[key]
	delete(s.challenges, key)
	if !ok || s.now().After(c.expires) {
		return webauthn.SessionData{}, false
	}
	return c.data, true
}

// off antwortet 404, wenn es hier keine Passkeys gibt: ohne PK95_UI_URL oder über reines HTTP.
func (s *passkeyService) off(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case s == nil || s.wa == nil:
		writeError(w, http.StatusNotFound, msgPasskeysOff)
	case !s.allowHTTP && !secureRequest(r):
		writeError(w, http.StatusNotFound, msgPasskeysHTTP)
	default:
		return false
	}
	return true
}

// --- Speicher -----------------------------------------------------------

// passkeyUser ist der Benutzer der Oberfläche mit seinen Passkeys.
type passkeyUser struct {
	name   string
	handle []byte
	creds  []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// passkeyItem ist ein Eintrag der Liste auf /account.
type passkeyItem struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Authenticator string `json:"authenticator"`
	CreatedAt     int64  `json:"created_at"`
	LastUsedAt    int64  `json:"last_used_at"`
}

func passkeyID(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// userHandle liefert den festen, zufälligen Benutzer-Handle und legt ihn beim ersten Mal an.
func (d *DB) userHandle(username string) ([]byte, error) {
	var handle []byte
	err := d.sql.QueryRow(`SELECT handle FROM passkey_users WHERE username=?`, username).Scan(&handle)
	if err == nil {
		return handle, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	handle = make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	if _, err := d.sql.Exec(`INSERT OR IGNORE INTO passkey_users(username,handle) VALUES(?,?)`, username, handle); err != nil {
		return nil, err
	}
	err = d.sql.QueryRow(`SELECT handle FROM passkey_users WHERE username=?`, username).Scan(&handle)
	return handle, err
}

func (d *DB) passkeyUser(username string) (*passkeyUser, error) {
	handle, err := d.userHandle(username)
	if err != nil {
		return nil, err
	}
	u := &passkeyUser{name: username, handle: handle}
	rows, err := d.sql.Query(`SELECT credential FROM passkeys WHERE username=? ORDER BY created_at, id`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, fmt.Errorf("gespeicherter Passkey nicht lesbar: %w", err)
		}
		u.creds = append(u.creds, c)
	}
	return u, rows.Err()
}

// userByHandle findet den Benutzer zum Handle aus der Antwort des Browsers.
func (d *DB) userByHandle(handle []byte) (*passkeyUser, error) {
	var username string
	if err := d.sql.QueryRow(`SELECT username FROM passkey_users WHERE handle=?`, handle).Scan(&username); err != nil {
		return nil, err
	}
	var exists int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM users WHERE username=?`, username).Scan(&exists); err != nil || exists == 0 {
		return nil, sql.ErrNoRows
	}
	return d.passkeyUser(username)
}

func (d *DB) listPasskeys(username string) ([]passkeyItem, error) {
	rows, err := d.sql.Query(`SELECT id, name, credential, created_at, last_used_at FROM passkeys WHERE username=? ORDER BY created_at, id`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []passkeyItem{}
	for rows.Next() {
		var it passkeyItem
		var raw string
		if err := rows.Scan(&it.ID, &it.Name, &raw, &it.CreatedAt, &it.LastUsedAt); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if json.Unmarshal([]byte(raw), &c) == nil {
			it.Authenticator = authenticatorName(c.Authenticator.AAGUID)
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

func (d *DB) addPasskey(username, name string, c *webauthn.Credential, now time.Time) (passkeyItem, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return passkeyItem{}, err
	}
	it := passkeyItem{ID: passkeyID(c.ID), Name: name, Authenticator: authenticatorName(c.Authenticator.AAGUID), CreatedAt: now.Unix()}
	_, err = d.sql.Exec(`INSERT INTO passkeys(id, username, name, credential, created_at) VALUES(?,?,?,?,?)`, it.ID, username, name, string(raw), it.CreatedAt)
	return it, err
}

// usedPasskey speichert Zähler und Flags nach einer Anmeldung.
func (d *DB) usedPasskey(c *webauthn.Credential, now time.Time) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = d.sql.Exec(`UPDATE passkeys SET credential=?, last_used_at=? WHERE id=?`, string(raw), now.Unix(), passkeyID(c.ID))
	return err
}

func (d *DB) deletePasskey(username, id string) (bool, error) {
	res, err := d.sql.Exec(`DELETE FROM passkeys WHERE id=? AND username=?`, id, username)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// --- Anmeldung -----------------------------------------------------------

// loginChallengeKey bindet die Challenge an das Formular-Token der Anmeldeseite (es gibt noch keine Sitzung).
func loginChallengeKey(r *http.Request) (string, bool) {
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	return "login:" + hashToken(c.Value), true
}

func (a *App) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if a.passkeys.off(w, r) {
		return
	}
	key, ok := loginChallengeKey(r)
	if !ok {
		writeError(w, http.StatusForbidden, msgLoginExpired)
		return
	}
	assertion, data, err := a.passkeys.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		log.Printf("Passkey-Anmeldung: %v", err)
		writeError(w, http.StatusInternalServerError, "Die Anmeldung mit Passkey ist gerade nicht möglich.")
		return
	}
	if !a.passkeys.put(key, data) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen. Bitte warte einen Moment.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"options": assertion.Response})
}

func (a *App) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if a.passkeys.off(w, r) {
		return
	}
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || !tokenEqual(c.Value, r.Header.Get(csrfHeader)) {
		writeError(w, http.StatusForbidden, msgLoginExpired)
		return
	}
	ip := clientIP(r)
	if a.limiter.blocked(ip) {
		writeError(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	var in struct {
		Credential json.RawMessage `json:"credential"`
		Remember   bool            `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Credential) == 0 {
		a.limiter.fail(ip)
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyInvalid)
		return
	}
	data, ok := a.passkeys.take("login:" + hashToken(c.Value))
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, msgChallengeGone)
		return
	}
	user, cred, err := a.validatePasskeyLogin(data, in.Credential)
	if err != nil {
		a.limiter.fail(ip)
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyInvalid)
		return
	}
	if err := a.db.usedPasskey(cred, time.Now()); err != nil {
		log.Printf("Passkey-Anmeldung: %v", err)
	}
	a.limiter.reset(ip)
	if err := a.startSession(w, r, user, in.Remember, false); err != nil {
		log.Printf("Anmeldung: %v", err)
		writeError(w, http.StatusInternalServerError, "Die Anmeldung ist fehlgeschlagen.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookie, Path: "/login", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// validatePasskeyLogin prüft Herkunft, RP-ID, Challenge, Signatur und Zähler.
func (a *App) validatePasskeyLogin(data webauthn.SessionData, raw json.RawMessage) (string, *webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return "", nil, err
	}
	var name string
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := a.db.userByHandle(userHandle)
		if err != nil {
			return nil, err
		}
		name = u.name
		return u, nil
	}
	_, cred, err := a.passkeys.wa.ValidatePasskeyLogin(handler, data, parsed)
	if err != nil {
		return "", nil, err
	}
	// Zähler nicht höher als zuletzt: Der Schlüssel wurde womöglich kopiert.
	if cred.Authenticator.CloneWarning {
		return "", nil, errors.New("Signaturzähler nicht gestiegen")
	}
	return name, cred, nil
}

// --- /account ------------------------------------------------------------

type accountHandler func(w http.ResponseWriter, r *http.Request, user, token string)

// account: Passkey-Pfad (404 ohne Passkeys), Sitzung (401) und CSRF-Token bei Änderungen (403).
func (a *App) account(next accountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.passkeys.off(w, r) {
			return
		}
		user, token, ok := a.session(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Bitte anmelden")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !tokenEqual(csrfFor(token), requestCSRF(r)) {
			writeError(w, http.StatusForbidden, "Ungültiges CSRF-Token, bitte die Seite neu laden")
			return
		}
		next(w, r, user, token)
	}
}

// confirmed: Passwort in den letzten 15 Minuten bestätigt (Anmeldung mit Passwort zählt), sonst 423.
func (a *App) confirmed(w http.ResponseWriter, token string) bool {
	var at int64
	err := a.db.sql.QueryRow(`SELECT pw_confirmed FROM sessions WHERE token_hash=?`, hashToken(token)).Scan(&at)
	if err == nil && at > 0 && time.Since(time.Unix(at, 0)) <= passwordConfirmTTL {
		return true
	}
	writeError(w, http.StatusLocked, msgConfirmPassword)
	return false
}

func (a *App) handleListPasskeys(w http.ResponseWriter, _ *http.Request, user, _ string) {
	items, err := a.db.listPasskeys(user)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (a *App) handlePasskeyRegisterOptions(w http.ResponseWriter, _ *http.Request, user, token string) {
	if !a.confirmed(w, token) {
		return
	}
	u, err := a.db.passkeyUser(user)
	if err != nil {
		writeErr(w, err)
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for i := range u.creds {
		exclude = append(exclude, u.creds[i].Descriptor())
	}
	creation, data, err := a.passkeys.wa.BeginRegistration(u, webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		writeErr(w, err)
		return
	}
	if !a.passkeys.put("reg:"+hashToken(token), data) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen. Bitte warte einen Moment.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"options": creation.Response})
}

func (a *App) handleAddPasskey(w http.ResponseWriter, r *http.Request, user, token string) {
	if !a.confirmed(w, token) {
		return
	}
	var in struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Die Anfrage ist ungültig.")
		return
	}
	name := strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(name); n < 1 || n > passkeyNameMax || strings.ContainsAny(name, "\r\n\t") {
		writeError(w, http.StatusUnprocessableEntity, "Bitte einen Namen mit 1 bis 60 Zeichen angeben.")
		return
	}
	data, ok := a.passkeys.take("reg:" + hashToken(token))
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, msgChallengeGone)
		return
	}
	u, err := a.db.passkeyUser(user)
	if err != nil {
		writeErr(w, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.")
		return
	}
	cred, err := a.passkeys.wa.CreateCredential(u, data, parsed)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.")
		return
	}
	for _, c := range u.creds {
		if bytes.Equal(c.ID, cred.ID) {
			writeError(w, http.StatusUnprocessableEntity, "Auf diesem Gerät gibt es schon einen Passkey für dein Konto.")
			return
		}
	}
	item, err := a.db.addPasskey(user, name, cred, time.Now())
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Diesen Passkey gibt es schon.")
		return
	}
	log.Printf("Passkeys: %s hat einen Passkey hinzugefügt (%s)", user, name)
	writeJSON(w, http.StatusCreated, item)
}

func (a *App) handleDeletePasskey(w http.ResponseWriter, r *http.Request, user, token string) {
	if !a.confirmed(w, token) {
		return
	}
	found, err := a.db.deletePasskey(user, r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Diesen Passkey gibt es nicht.")
		return
	}
	log.Printf("Passkeys: %s hat einen Passkey entfernt", user)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleConfirmPassword(w http.ResponseWriter, r *http.Request, user, token string) {
	ip := clientIP(r)
	if a.limiter.blocked(ip) {
		writeError(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	var hash string
	if err := a.db.sql.QueryRow(`SELECT pw_hash FROM users WHERE username=?`, user).Scan(&hash); err != nil {
		hash = string(dummyHash)
	}
	if in.Password == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		a.limiter.fail(ip)
		writeError(w, http.StatusUnprocessableEntity, msgWrongPassword)
		return
	}
	a.limiter.reset(ip)
	if _, err := a.db.sql.Exec(`UPDATE sessions SET pw_confirmed=? WHERE token_hash=?`, time.Now().Unix(), hashToken(token)); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// passkeyRoutes: nur ohne Core, wie die übrige Oberfläche.
func (a *App) passkeyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /login/passkey/options", a.handlePasskeyLoginOptions)
	mux.HandleFunc("POST /login/passkey", a.handlePasskeyLogin)
	mux.HandleFunc("GET /account/passkeys", a.account(a.handleListPasskeys))
	mux.HandleFunc("GET /account/passkeys/options", a.account(a.handlePasskeyRegisterOptions))
	mux.HandleFunc("POST /account/passkeys", a.account(a.handleAddPasskey))
	mux.HandleFunc("DELETE /account/passkeys/{id}", a.account(a.handleDeletePasskey))
	mux.HandleFunc("POST /account/confirm", a.account(a.handleConfirmPassword))
}

// authenticatorName nennt bekannte Passkey-Anbieter nach ihrer AAGUID, sonst "".
func authenticatorName(aaguid []byte) string {
	if len(aaguid) != 16 {
		return ""
	}
	h := fmt.Sprintf("%x-%x-%x-%x-%x", aaguid[0:4], aaguid[4:6], aaguid[6:8], aaguid[8:10], aaguid[10:16])
	return knownAuthenticators[h]
}

// Aus der öffentlichen Liste passkey-authenticator-aaguids, nur verbreitete Anbieter.
var knownAuthenticators = map[string]string{
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud-Schlüsselbund",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "iCloud-Schlüsselbund",
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Passwortmanager",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome auf dem Mac",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
	"b84e4048-15dc-4dd0-8640-f4f60813c8af": "NordPass",
	"0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6": "Keeper",
	"fdb141b2-5d84-443e-8a35-4698c205a502": "KeePassXC",
	"50726f74-6f6e-5061-7373-50726f746f6e": "Proton Pass",
}
