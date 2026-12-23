package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"golang.org/x/crypto/bcrypt"
)

const testUIURL = "https://proxy.example.com"

var b64 = base64.RawURLEncoding

// testAuthenticator spielt einen Passkey (P-256, Attestation "none") wie ein Browser mit Gerät.
type testAuthenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte
	count  uint32
	aaguid []byte
	origin string
	rpID   string
}

func newTestAuthenticator(t *testing.T) *testAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	aaguid, _ := hex.DecodeString("fbfc3007154e4ecc8c0b6e020557d7bd") // iCloud-Schlüsselbund
	return &testAuthenticator{key: key, id: id, aaguid: aaguid, origin: testUIURL, rpID: "proxy.example.com"}
}

func (k *testAuthenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *testAuthenticator) authData(flags byte, extra []byte) []byte {
	rp := sha256.Sum256([]byte(k.rpID))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	return append(out, extra...)
}

// register beantwortet die Optionen von GET /account/passkeys/options.
func (k *testAuthenticator) register(t *testing.T, options map[string]any) json.RawMessage {
	t.Helper()
	user := options["user"].(map[string]any)
	handle, err := b64.DecodeString(user["id"].(string))
	if err != nil {
		t.Fatalf("user.id: %v", err)
	}
	k.handle = handle
	pub, err := k.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256), XCoord: pub[1:33], YCoord: pub[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	attested := append(append([]byte{}, k.aaguid...), byte(len(k.id)>>8), byte(len(k.id)))
	attested = append(append(attested, k.id...), cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(0x45, attested)})
	if err != nil {
		t.Fatal(err)
	}
	return k.response(map[string]any{
		"clientDataJSON":    b64.EncodeToString(k.clientData("webauthn.create", options["challenge"].(string))),
		"attestationObject": b64.EncodeToString(att),
		"transports":        []string{"internal"},
	})
}

// login beantwortet die Optionen von GET /login/passkey/options mit dem Zähler count.
func (k *testAuthenticator) login(t *testing.T, options map[string]any, count uint32) json.RawMessage {
	t.Helper()
	k.count = count
	cd := k.clientData("webauthn.get", options["challenge"].(string))
	ad := k.authData(0x05, nil)
	sum := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.response(map[string]any{
		"clientDataJSON":    b64.EncodeToString(cd),
		"authenticatorData": b64.EncodeToString(ad),
		"signature":         b64.EncodeToString(sig),
		"userHandle":        b64.EncodeToString(k.handle),
	})
}

func (k *testAuthenticator) response(resp map[string]any) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": resp, "clientExtensionResults": map[string]any{}, "authenticatorAttachment": "platform",
	})
	return b
}

// pkRequest: Anfrage über HTTPS (wie hinter Caddy), Rumpf als JSON.
func pkRequest(h http.Handler, method, path string, body any, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, path, rd)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Accept", "application/json")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, m := range mods {
		m(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// withSession: Sitzungs-Cookie und CSRF-Token wie pk95.js.
func withSession(token string) func(*http.Request) {
	return func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		r.Header.Set(csrfHeader, csrfFor(token))
	}
}

// withLoginPage: Formular-Cookie der Anmeldeseite und das Token im Kopf.
func withLoginPage(c *http.Cookie, csrf string) func(*http.Request) {
	return func(r *http.Request) {
		r.AddCookie(c)
		r.Header.Set(csrfHeader, csrf)
	}
}

func decodeOptions(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("Optionen: %d %s", w.Code, w.Body)
	}
	var out struct {
		Options map[string]any `json:"options"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Options["challenge"] == nil {
		t.Fatalf("Optionen: %v %s", err, w.Body)
	}
	return out.Options
}

func wantStatus(t *testing.T, what string, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("%s: %d statt %d: %s", what, w.Code, code, w.Body)
	}
	if code >= 400 && !strings.Contains(w.Body.String(), `"error"`) {
		t.Fatalf("%s: ohne error: %s", what, w.Body)
	}
}

func passkeyApp(t *testing.T) (*App, http.Handler) {
	t.Helper()
	a, _ := uiApp(t)
	pk, err := newPasskeyService(testUIURL)
	if err != nil {
		t.Fatal(err)
	}
	a.passkeys = pk
	return a, a.routes()
}

// passkeyLogin meldet mit Passkey an und liefert Antwort und Sitzungs-Token.
func passkeyLogin(t *testing.T, h http.Handler, k *testAuthenticator, count uint32, remember bool) (*httptest.ResponseRecorder, string) {
	t.Helper()
	c, csrf := loginPage(t, h)
	opts := decodeOptions(t, pkRequest(h, "GET", "/login/passkey/options", nil, withLoginPage(c, csrf)))
	if allow, ok := opts["allowCredentials"].([]any); ok && len(allow) > 0 {
		t.Errorf("allowCredentials nicht leer: %v", allow)
	}
	w := pkRequest(h, "POST", "/login/passkey", map[string]any{"credential": k.login(t, opts, count), "remember": remember}, withLoginPage(c, csrf))
	token := ""
	if s := cookieNamed(w, sessionCookie); s != nil {
		token = s.Value
	}
	return w, token
}

func TestPasskeysOffWithoutURL(t *testing.T) {
	_, h := uiApp(t) // ohne PK95_UI_URL
	token := login(t, h)
	c, csrf := loginPage(t, h)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/login/passkey/options"}, {"POST", "/login/passkey"},
		{"GET", "/account/passkeys"}, {"GET", "/account/passkeys/options"}, {"POST", "/account/passkeys"},
		{"DELETE", "/account/passkeys/abc"}, {"POST", "/account/confirm"},
	} {
		w := pkRequest(h, tc.method, tc.path, map[string]any{}, withLoginPage(c, csrf), withSession(token))
		wantStatus(t, tc.method+" "+tc.path, w, http.StatusNotFound)
		if !strings.Contains(w.Body.String(), "PK95_UI_URL") {
			t.Errorf("%s %s: Grund fehlt: %s", tc.method, tc.path, w.Body)
		}
	}
	// /account selbst zeigt die Seite, die dann sagt, warum es keine Passkeys gibt.
	if w := get(h, "/account", token); w.Code != 200 || !strings.Contains(w.Body.String(), `data-passkeys`) {
		t.Errorf("GET /account: %d", w.Code)
	}

	// Mit Adresse, aber über reines HTTP: ebenfalls 404.
	_, h = passkeyApp(t)
	r := httptest.NewRequest("GET", "/login/passkey/options", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	wantStatus(t, "über HTTP", w, http.StatusNotFound)

	for _, bad := range []string{"http://proxy.example.com", "https://proxy.example.com/panel", "proxy.example.com", "https://"} {
		if s, err := newPasskeyService(bad); err == nil || s.wa != nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	if s, err := newPasskeyService(""); err != nil || s.wa != nil {
		t.Errorf("leer: %v", err)
	}
}

func TestPasskeysFlow(t *testing.T) {
	a, h := passkeyApp(t)
	token := login(t, h) // Passwort-Anmeldung: Passwort gilt als bestätigt

	// Sitzung (401) und CSRF (403).
	wantStatus(t, "ohne Sitzung", pkRequest(h, "GET", "/account/passkeys", nil), http.StatusUnauthorized)
	wantStatus(t, "ohne CSRF", pkRequest(h, "POST", "/account/passkeys", map[string]any{}, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}), http.StatusForbidden)

	w := pkRequest(h, "GET", "/account/passkeys", nil, withSession(token))
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("leere Liste: %d %s", w.Code, w.Body)
	}

	// Hinzufügen: Name nötig (422), Challenge nur einmal.
	k := newTestAuthenticator(t)
	opts := decodeOptions(t, pkRequest(h, "GET", "/account/passkeys/options", nil, withSession(token)))
	if rp := opts["rp"].(map[string]any); rp["id"] != "proxy.example.com" || rp["name"] != "PK95 Proxy" {
		t.Errorf("rp: %v", rp)
	}
	if sel := opts["authenticatorSelection"].(map[string]any); sel["residentKey"] != "required" || sel["userVerification"] != "preferred" {
		t.Errorf("authenticatorSelection: %v", sel)
	}
	if att, _ := opts["attestation"].(string); att != "" && att != "none" {
		t.Errorf("attestation: %v", att)
	}
	cred := k.register(t, opts)
	wantStatus(t, "ohne Namen", pkRequest(h, "POST", "/account/passkeys", map[string]any{"name": " ", "credential": cred}, withSession(token)), http.StatusUnprocessableEntity)
	wantStatus(t, "Name zu lang", pkRequest(h, "POST", "/account/passkeys", map[string]any{"name": strings.Repeat("x", 61), "credential": cred}, withSession(token)), http.StatusUnprocessableEntity)
	w = pkRequest(h, "POST", "/account/passkeys", map[string]any{"name": "MacBook", "credential": cred}, withSession(token))
	wantStatus(t, "hinzufügen", w, http.StatusCreated)
	wantStatus(t, "Challenge zweimal", pkRequest(h, "POST", "/account/passkeys", map[string]any{"name": "MacBook", "credential": cred}, withSession(token)), http.StatusUnprocessableEntity)

	// Falsche Herkunft wird abgewiesen.
	evil := newTestAuthenticator(t)
	evil.origin = "https://evil.example.com"
	opts2 := decodeOptions(t, pkRequest(h, "GET", "/account/passkeys/options", nil, withSession(token)))
	if ex, _ := opts2["excludeCredentials"].([]any); len(ex) != 1 || ex[0].(map[string]any)["id"] != b64.EncodeToString(k.id) {
		t.Errorf("excludeCredentials: %v", opts2["excludeCredentials"])
	}
	wantStatus(t, "fremde Herkunft", pkRequest(h, "POST", "/account/passkeys", map[string]any{"name": "X", "credential": evil.register(t, opts2)}, withSession(token)), http.StatusUnprocessableEntity)

	var list []passkeyItem
	w = pkRequest(h, "GET", "/account/passkeys", nil, withSession(token))
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 {
		t.Fatalf("Liste: %v %s", err, w.Body)
	}
	if p := list[0]; p.ID != b64.EncodeToString(k.id) || p.Name != "MacBook" || p.Authenticator != "iCloud-Schlüsselbund" || p.CreatedAt == 0 || p.LastUsedAt != 0 {
		t.Errorf("Eintrag: %+v", p)
	}

	// Anmelden mit Passkey, „Angemeldet bleiben“: 30 Tage.
	w, pkToken := passkeyLogin(t, h, k, 5, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"redirect":"/"`) || pkToken == "" {
		t.Fatalf("Passkey-Anmeldung: %d %s", w.Code, w.Body)
	}
	if s := cookieNamed(w, sessionCookie); s.MaxAge != int(rememberLifetime/time.Second) || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || !s.Secure {
		t.Errorf("Sitzungs-Cookie: %+v", s)
	}
	if got := get(h, "/", pkToken); got.Code != 200 {
		t.Errorf("Sitzung nach Passkey-Anmeldung: %d", got.Code)
	}
	w = pkRequest(h, "GET", "/account/passkeys", nil, withSession(pkToken))
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if list[0].LastUsedAt == 0 {
		t.Error("last_used_at nicht gesetzt")
	}

	// Zähler nicht gestiegen: abgewiesen (möglicherweise kopierter Schlüssel).
	w, _ = passkeyLogin(t, h, k, 5, false)
	wantStatus(t, "gleicher Zähler", w, http.StatusUnprocessableEntity)

	// Dieselbe Antwort noch einmal: Die Challenge ist verbraucht.
	c, csrf := loginPage(t, h)
	opts = decodeOptions(t, pkRequest(h, "GET", "/login/passkey/options", nil, withLoginPage(c, csrf)))
	answer := k.login(t, opts, 9)
	wantStatus(t, "erste Antwort", pkRequest(h, "POST", "/login/passkey", map[string]any{"credential": answer}, withLoginPage(c, csrf)), http.StatusOK)
	c, csrf = loginPage(t, h)
	wantStatus(t, "Antwort zweimal", pkRequest(h, "POST", "/login/passkey", map[string]any{"credential": answer}, withLoginPage(c, csrf)), http.StatusUnprocessableEntity)
	// Ohne das Token der Anmeldeseite: 403.
	wantStatus(t, "ohne Formular-Token", pkRequest(h, "POST", "/login/passkey", map[string]any{"credential": answer}), http.StatusForbidden)

	// Unbekannter Passkey: 422.
	unknown := newTestAuthenticator(t)
	unknown.handle = []byte("unbekannt")
	w, _ = passkeyLogin(t, h, unknown, 1, false)
	wantStatus(t, "unbekannter Passkey", w, http.StatusUnprocessableEntity)

	// Nach Passkey-Anmeldung ist das Passwort nicht bestätigt: 423, dann /account/confirm.
	wantStatus(t, "Optionen ohne Bestätigung", pkRequest(h, "GET", "/account/passkeys/options", nil, withSession(pkToken)), http.StatusLocked)
	wantStatus(t, "Entfernen ohne Bestätigung", pkRequest(h, "DELETE", "/account/passkeys/"+list[0].ID, nil, withSession(pkToken)), http.StatusLocked)
	w = pkRequest(h, "POST", "/account/confirm", map[string]string{"password": "falsch"}, withSession(pkToken))
	wantStatus(t, "falsches Passwort", w, http.StatusUnprocessableEntity)
	if !strings.Contains(w.Body.String(), "Das Passwort ist falsch.") {
		t.Errorf("Text: %s", w.Body)
	}
	wantStatus(t, "Passwort bestätigen", pkRequest(h, "POST", "/account/confirm", map[string]string{"password": uiTestPassword}, withSession(pkToken)), http.StatusNoContent)
	wantStatus(t, "unbekannte ID", pkRequest(h, "DELETE", "/account/passkeys/abc", nil, withSession(pkToken)), http.StatusNotFound)

	// Bestätigung älter als 15 Minuten: wieder 423.
	if _, err := a.db.sql.Exec(`UPDATE sessions SET pw_confirmed=? WHERE token_hash=?`, time.Now().Add(-16*time.Minute).Unix(), hashToken(pkToken)); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "Bestätigung abgelaufen", pkRequest(h, "DELETE", "/account/passkeys/"+list[0].ID, nil, withSession(pkToken)), http.StatusLocked)
	wantStatus(t, "erneut bestätigen", pkRequest(h, "POST", "/account/confirm", map[string]string{"password": uiTestPassword}, withSession(pkToken)), http.StatusNoContent)
	wantStatus(t, "entfernen", pkRequest(h, "DELETE", "/account/passkeys/"+list[0].ID, nil, withSession(pkToken)), http.StatusNoContent)

	// Entfernt: Die Anmeldung damit scheitert.
	w, _ = passkeyLogin(t, h, k, 20, false)
	wantStatus(t, "entfernter Passkey", w, http.StatusUnprocessableEntity)

	// Fehlversuche zählen zur Sperre (429), auch für /account/confirm.
	for i := 0; i < maxLoginFails; i++ {
		pkRequest(h, "POST", "/account/confirm", map[string]string{"password": "falsch"}, withSession(pkToken))
	}
	wantStatus(t, "gesperrt", pkRequest(h, "POST", "/account/confirm", map[string]string{"password": uiTestPassword}, withSession(pkToken)), http.StatusTooManyRequests)
	c, csrf = loginPage(t, h)
	wantStatus(t, "gesperrt beim Passkey", pkRequest(h, "POST", "/login/passkey", map[string]any{"credential": answer}, withLoginPage(c, csrf)), http.StatusTooManyRequests)
}

func TestPasskeyChallengeSingleUseAndExpiry(t *testing.T) {
	s, err := newPasskeyService(testUIURL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	_, data, err := s.wa.BeginDiscoverableLogin()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.put("a", data)
	if _, ok := s.take("a"); !ok {
		t.Fatal("Challenge fehlt")
	}
	if _, ok := s.take("a"); ok {
		t.Fatal("Challenge zweimal")
	}
	_ = s.put("b", data)
	now = now.Add(passkeyChallengeTTL + time.Second)
	if _, ok := s.take("b"); ok {
		t.Fatal("abgelaufene Challenge angenommen")
	}
	// Abgelaufene werden beim nächsten Eintrag aufgeräumt.
	_ = s.put("c", data)
	_ = s.put("d", data)
	now = now.Add(passkeyChallengeTTL + time.Second)
	_ = s.put("e", data)
	if len(s.challenges) != 1 {
		t.Errorf("nicht aufgeräumt: %d", len(s.challenges))
	}
	// Obergrenze: weitere neue Challenges werden abgelehnt, ersetzen geht.
	for i := len(s.challenges); i < passkeyMaxChallenges; i++ {
		if !s.put(fmt.Sprint("k", i), data) {
			t.Fatalf("abgelehnt bei %d", i)
		}
	}
	if s.put("neu", data) {
		t.Error("Obergrenze überschritten")
	}
	if !s.put("e", data) {
		t.Error("Ersetzen abgelehnt")
	}
}

// „Angemeldet bleiben“ beim Passwort: 30 Tage; ohne endet das Cookie mit dem Browser.
func TestRememberMe(t *testing.T) {
	a, h := uiApp(t)
	for _, remember := range []bool{false, true} {
		c, csrf := loginPage(t, h)
		form := url.Values{"username": {"admin"}, "password": {uiTestPassword}, "csrf_token": {csrf}}
		if remember {
			form.Set("remember", "1")
		}
		r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		s := cookieNamed(w, sessionCookie)
		if w.Code != http.StatusSeeOther || s == nil {
			t.Fatalf("Anmeldung: %d", w.Code)
		}
		var expires, confirmed int64
		if err := a.db.sql.QueryRow(`SELECT expires, pw_confirmed FROM sessions WHERE token_hash=?`, hashToken(s.Value)).Scan(&expires, &confirmed); err != nil {
			t.Fatal(err)
		}
		left := time.Until(time.Unix(expires, 0))
		if confirmed == 0 {
			t.Error("Passwort-Anmeldung zählt nicht als Bestätigung")
		}
		if remember {
			if s.MaxAge != int(rememberLifetime/time.Second) || left < rememberLifetime-time.Minute {
				t.Errorf("remember: Max-Age %d, gilt noch %s", s.MaxAge, left)
			}
		} else if s.MaxAge != 0 || !s.Expires.IsZero() || left > sessionLifetime {
			t.Errorf("ohne remember: Max-Age %d, Expires %v, gilt noch %s", s.MaxAge, s.Expires, left)
		}
	}

	// Nach einem Fehlversuch bleibt der Haken gesetzt.
	c, csrf := loginPage(t, h)
	form := url.Values{"username": {"admin"}, "password": {"falsch"}, "csrf_token": {csrf}, "remember": {"1"}}
	r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `name="remember" value="1" checked`) {
		t.Error("Haken nach Fehlversuch verloren")
	}
}

// Anmeldeseite (site/seiten/anmeldung.html) und Benutzermenü: „Mit Passkey anmelden“ unter dem
// Formular, nur wo Passkeys gehen (eingerichtet, über HTTPS, nicht in der Demo).
func TestLoginAndAccountMarkup(t *testing.T) {
	a, h := passkeyApp(t)
	loginBody := func() string {
		r := httptest.NewRequest("GET", "/login", nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	body := loginBody()
	for _, want := range []string{`autocomplete="username"`, `name="remember" value="1"`, "Angemeldet bleiben", "Anmelden",
		"data-passkey-login", "Mit Passkey anmelden", ">oder<", "/static/passkeys.js?v="} {
		if !strings.Contains(body, want) {
			t.Errorf("Anmeldeseite ohne %q", want)
		}
	}
	if i, j := strings.Index(body, "</form>"), strings.Index(body, "Mit Passkey anmelden"); i < 0 || j < i {
		t.Error("Passkey-Block steht nicht unter dem Formular")
	}
	// Über reines HTTP, ohne eingerichtete Passkeys und in der Demo gibt es den Knopf nicht.
	for name, app := range map[string]func() http.Handler{
		"HTTP": func() http.Handler { return h },
		"aus":  func() http.Handler { _, h2 := uiApp(t); return h2 },
		"Demo": func() http.Handler { a.demo = true; return a.routes() },
	} {
		r := httptest.NewRequest("GET", "/login", nil)
		if name != "HTTP" {
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		w := httptest.NewRecorder()
		app().ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "Mit Passkey anmelden") || strings.Contains(w.Body.String(), "passkeys.js") {
			t.Errorf("%s: Anmeldeseite mit Passkey-Knopf", name)
		}
	}
	a.demo = false
	h = a.routes()
	token := login(t, h)
	page := get(h, "/", token).Body.String()
	if !strings.Contains(page, `href="/account"`) || !strings.Contains(page, "Passkeys") {
		t.Error("Benutzermenü ohne Passkeys")
	}
	acc := get(h, "/account", token)
	if acc.Code != 200 || !strings.Contains(acc.Body.String(), "<title>Passkeys · PK95 Proxy</title>") || strings.Contains(acc.Body.String(), "/js/pages/account.js") {
		t.Errorf("GET /account: %d", acc.Code)
	}
	if w := get(h, "/account", ""); w.Code != http.StatusSeeOther {
		t.Errorf("/account ohne Sitzung: %d", w.Code)
	}
}

// Hinter Caddy auf demselben Rechner zählt die Adresse aus X-Forwarded-For, von außen nie.
func TestClientIPBehindLocalCaddy(t *testing.T) {
	for _, tc := range []struct{ remote, xff, want string }{
		{"127.0.0.1:5000", "203.0.113.7", "203.0.113.7"},
		{"127.0.0.1:5000", "198.51.100.1, 203.0.113.7", "203.0.113.7"},
		{"[::1]:5000", "2001:db8::5", "2001:db8::5"},
		{"127.0.0.1:5000", "", "127.0.0.1"},
		{"127.0.0.1:5000", "kein-ip", "127.0.0.1"},
		{"192.0.2.9:5000", "203.0.113.7", "192.0.2.9"},
	} {
		r := httptest.NewRequest("GET", "/login", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := clientIP(r); got != tc.want {
			t.Errorf("%s / %q: %s statt %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}

// Die Origin-Prüfung nimmt die Adresse aus PK95_UI_URL, nie Host oder X-Forwarded-Host der Anfrage.
func TestPasskeyOriginFromUIURL(t *testing.T) {
	_, h := passkeyApp(t)
	token := login(t, h)
	otherHost := func(r *http.Request) {
		r.Host = "intern.example.net:8090"
		r.Header.Set("X-Forwarded-Host", "intern.example.net")
	}
	// Antwort mit der Herkunft aus PK95_UI_URL: angenommen, egal welcher Host anfragt.
	k := newTestAuthenticator(t)
	opts := decodeOptions(t, pkRequest(h, "GET", "/account/passkeys/options", nil, withSession(token), otherHost))
	wantStatus(t, "Herkunft aus PK95_UI_URL", pkRequest(h, "POST", "/account/passkeys",
		map[string]any{"name": "MacBook", "credential": k.register(t, opts)}, withSession(token), otherHost), http.StatusCreated)
	// Antwort mit dem Host der Anfrage als Herkunft: abgewiesen, bei Registrierung und Anmeldung.
	spoof := newTestAuthenticator(t)
	spoof.origin = "https://intern.example.net"
	opts = decodeOptions(t, pkRequest(h, "GET", "/account/passkeys/options", nil, withSession(token), otherHost))
	wantStatus(t, "Herkunft = Host der Anfrage", pkRequest(h, "POST", "/account/passkeys",
		map[string]any{"name": "X", "credential": spoof.register(t, opts)}, withSession(token), otherHost), http.StatusUnprocessableEntity)
	k.origin = "https://intern.example.net"
	c, csrf := loginPage(t, h)
	opts = decodeOptions(t, pkRequest(h, "GET", "/login/passkey/options", nil, withLoginPage(c, csrf), otherHost))
	wantStatus(t, "Anmeldung mit Herkunft = Host der Anfrage", pkRequest(h, "POST", "/login/passkey",
		map[string]any{"credential": k.login(t, opts, 3)}, withLoginPage(c, csrf), otherHost), http.StatusUnprocessableEntity)
}

// „Angemeldet bleiben“ übersteht einen Neustart: Die Sitzung liegt in der Datenbank im Datenvolume,
// gespeichert ist nur der SHA-256-Hash des Cookies. Abgelaufene räumt die stündliche Wartung weg.
func TestRememberedSessionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, dbFileName)
	start := func() (*App, http.Handler) {
		db, err := OpenDB(path)
		if err != nil {
			t.Fatal(err)
		}
		a := &App{cfg: Config{DataDir: dir, AccessLog: filepath.Join(dir, "access.log")}, db: db, cache: newStatsCache(), limiter: newLoginLimiter()}
		return a, a.routes()
	}

	a, h := start()
	hash, err := bcrypt.GenerateFromPassword([]byte(uiTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.sql.Exec(`INSERT INTO users(username,pw_hash) VALUES('admin',?)`, string(hash)); err != nil {
		t.Fatal(err)
	}
	c, csrf := loginPage(t, h)
	form := url.Values{"username": {"admin"}, "password": {uiTestPassword}, "csrf_token": {csrf}, "remember": {"1"}}
	r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	s := cookieNamed(w, sessionCookie)
	if s == nil || s.MaxAge != int(rememberLifetime/time.Second) {
		t.Fatalf("Anmeldung mit remember: %d %+v", w.Code, s)
	}
	// Nur der Hash steht in der Datenbank, nie der Wert des Cookies.
	var stored string
	if err := a.db.sql.QueryRow(`SELECT token_hash FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(s.Value))
	if stored != hex.EncodeToString(sum[:]) || strings.Contains(stored, s.Value) {
		t.Errorf("gespeichert ist nicht der SHA-256-Hash: %s", stored)
	}
	a.db.Close()

	// Neustart: neue App, dieselbe Datenbank.
	a, h = start()
	defer a.db.Close()
	if w := get(h, "/", s.Value); w.Code != 200 {
		t.Fatalf("Sitzung nach Neustart: %d", w.Code)
	}

	// Wartung: abgelaufene Sitzungen fallen weg, gültige bleiben.
	if _, err := a.db.sql.Exec(`INSERT INTO sessions(token_hash,username,expires) VALUES('abgelaufen','admin',?)`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	a.prune(context.Background())
	var n int
	_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM sessions WHERE token_hash='abgelaufen'`).Scan(&n)
	if n != 0 {
		t.Error("abgelaufene Sitzung nicht weggeräumt")
	}
	if w := get(h, "/", s.Value); w.Code != 200 {
		t.Errorf("gültige Sitzung nach der Wartung: %d", w.Code)
	}
}

// Seit Core v1.38.3 steht der Passkey nur unten („Mit Passkey anmelden“), nicht mehr als Vorschlag
// im Feld Benutzername: kein "webauthn" im autocomplete, keine Conditional UI in pk95.js.
func TestPasskeyOnlyBelowForm(t *testing.T) {
	_, h := passkeyApp(t)
	r := httptest.NewRequest("GET", "/login", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	field := regexp.MustCompile(`<input[^>]*id="username"[^>]*>`).FindString(w.Body.String())
	if field == "" {
		t.Fatal("Feld Benutzername fehlt")
	}
	if strings.Contains(field, "webauthn") || !strings.Contains(field, `autocomplete="username"`) {
		t.Errorf("Feld Benutzername: %s", field)
	}
	if !strings.Contains(w.Body.String(), "Mit Passkey anmelden") {
		t.Error("Passkey-Knopf unter dem Formular fehlt")
	}
	js := httptest.NewRecorder()
	h.ServeHTTP(js, httptest.NewRequest("GET", "/static/passkeys.js", nil))
	if js.Code != 200 {
		t.Fatalf("passkeys.js: %d", js.Code)
	}
	for _, banned := range []string{"conditional", "mediation", "useBrowserAutofill"} {
		if strings.Contains(js.Body.String(), banned) {
			t.Errorf("passkeys.js startet die Conditional UI (%s)", banned)
		}
	}
}

// PK95_TRUSTED_PROXIES: X-Forwarded-For gilt nur von den genannten Proxys; Proxys in der Kette werden übersprungen.
func TestTrustedProxies(t *testing.T) {
	old := trustedProxies
	t.Cleanup(func() { trustedProxies = old })
	trustedProxies = parseTrustedProxies("192.0.2.10, 198.51.100.0/24 ::1 kein-cidr")
	if len(trustedProxies) != 3 {
		t.Fatalf("Liste: %v", trustedProxies)
	}
	for _, tc := range []struct{ remote, xff, want string }{
		{"192.0.2.10:5000", "203.0.113.7", "203.0.113.7"},
		{"192.0.2.10:5000", "203.0.113.7, 198.51.100.4", "203.0.113.7"},
		{"198.51.100.4:5000", "2001:db8::5", "2001:db8::5"},
		{"192.0.2.11:5000", "203.0.113.7", "192.0.2.11"},
		{"127.0.0.1:5000", "203.0.113.7", "127.0.0.1"},
		{"[::1]:5000", "203.0.113.8", "203.0.113.8"},
		{"192.0.2.10:5000", "", "192.0.2.10"},
	} {
		r := httptest.NewRequest("GET", "/login", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := clientIP(r); got != tc.want {
			t.Errorf("%s / %q: %s statt %s", tc.remote, tc.xff, got, tc.want)
		}
	}
	if def := parseTrustedProxies(""); len(def) != 2 || !def[0].Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("Standard: %v", def)
	}
}
