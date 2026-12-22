package main

// Findings of the code review from 2026-12-22, points 2 to 7.

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Point 2: a client that disconnects while Caddy loads the change must not leave the database
// behind Caddy.
func TestApplyChangeSurvivesCancelledRequest(t *testing.T) {
	var mu sync.Mutex
	var last string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			last = string(raw)
			mu.Unlock()
			cancel()
			time.Sleep(200 * time.Millisecond)
		}
	}))
	defer caddy.Close()
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy", "caddy.json")

	err := a.applyChange(ctx, func(tx *sql.Tx) error {
		_, err := a.db.SaveHost(tx, 0, HostInput{Kind: kindProxy, Enabled: true, Domains: []string{"neu.example.com"},
			Scheme: "http", UpstreamHost: "192.0.2.5", UpstreamPort: 80})
		return err
	})
	hosts, lerr := a.db.ListHosts(a.db.sql)
	if lerr != nil {
		t.Fatal(lerr)
	}
	mu.Lock()
	inCaddy := strings.Contains(last, "neu.example.com")
	mu.Unlock()
	file, _ := os.ReadFile(a.cfg.CaddyConfig)
	inFile := strings.Contains(string(file), "neu.example.com")
	if inDB := len(hosts) == 1; inDB != inCaddy || inDB != inFile || (err == nil) != inDB {
		t.Errorf("err=%v Datenbank=%v Caddy=%v Datei=%v", err, inDB, inCaddy, inFile)
	}
}

// Point 6: failed logins count per IPv6 /64, not per address.
func TestLoginLimiterGroupsIPv6(t *testing.T) {
	l := newLoginLimiter()
	for i := range maxLoginFails {
		l.fail("2001:db8:0:1::" + strconv.Itoa(i+1))
	}
	if !l.blocked("2001:db8:0:1::ffff") || !l.blocked("2001:db8:0:1:1:2:3:4") {
		t.Error("andere Adresse desselben /64 nicht gesperrt")
	}
	if l.blocked("2001:db8:0:2::1") {
		t.Error("anderes /64 gesperrt")
	}
	l.reset("2001:db8:0:1::1")
	if l.blocked("2001:db8:0:1::ffff") {
		t.Error("Zurücksetzen gilt nicht für das ganze /64")
	}
	for range maxLoginFails {
		l.fail("192.0.2.1")
	}
	if !l.blocked("192.0.2.1") || l.blocked("192.0.2.2") || !l.blocked("::ffff:192.0.2.1") {
		t.Error("IPv4 einzeln")
	}
}

// Point 7: a user deleted and created again under the same name gets a new session version, so
// sessions from before the deletion stay invalid.
func TestRecreatedListUserEndsOldSessions(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	if err := os.MkdirAll(filepath.Join(a.cfg.DataDir, authDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	do := func(fn authedHandler, method, id, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		if id != "" {
			r.SetPathValue("id", id)
		}
		w := httptest.NewRecorder()
		fn(w, r, "admin")
		return w
	}
	version := func() (int, bool) {
		raw, err := os.ReadFile(filepath.Join(a.cfg.DataDir, authDirName, authConfigName))
		if err != nil {
			t.Fatal(err)
		}
		var c authConfig
		_ = json.Unmarshal(raw, &c)
		for _, l := range c.Lists {
			for _, u := range l.Users {
				if u.Username == "anna" {
					return u.Version, true
				}
			}
		}
		return 0, false
	}
	w := do(a.handleCreateAccess, http.MethodPost, "", `{"name":"Familie","mode":"all","users":[{"username":"anna","password":"langesPasswort"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var l AccessList
	_ = json.Unmarshal(w.Body.Bytes(), &l)
	id := strconv.FormatInt(l.ID, 10)
	before, _ := version()
	if w := do(a.handleUpdateAccess, http.MethodPut, id, `{"name":"Familie","mode":"all","users":[{"username":"bert","password":"langesPasswort"}]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, ok := version(); ok {
		t.Fatal("anna nicht gelöscht")
	}
	if w := do(a.handleUpdateAccess, http.MethodPut, id, `{"name":"Familie","mode":"all","users":[{"username":"bert"},{"username":"anna","password":"anderesPasswort"}]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	after, ok := version()
	if !ok || after == before || after <= 0 || after >= 1<<53 {
		t.Errorf("Version vorher %d, nachher %d", before, after)
	}
}

// Point 5: no password over plain HTTP. Hosts with internal names (no certificate) and a list with
// users show a note instead of the form; addresses allowed by the list still pass.
func TestListLoginNeedsHTTPS(t *testing.T) {
	s, _ := authTestServer(t, authModeAny, []string{"192.168.1.0/24"}, nil)
	plain := func(r *http.Request) { r.Header.Set(headerAuthScheme, "http") }
	page := authRequest(s, http.MethodGet, authLoginPath+"?next=/", "", "198.51.100.7", plain)
	if page.Code != http.StatusForbidden || strings.Contains(page.Body.String(), `type="password"`) || !strings.Contains(page.Body.String(), "Anmeldung nur über HTTPS") {
		t.Errorf("Login-Seite über HTTP: %d %s", page.Code, page.Body)
	}
	form := "username=anna&password=richtiges-passwort&next=%2F"
	w := authRequest(s, http.MethodPost, authLoginPath, form, "198.51.100.7", func(r *http.Request) { plain(r); r.Header.Set("Origin", "http://app.example.de") })
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Errorf("Anmeldung über HTTP: %d", w.Code)
	}
	// Erlaubte Adresse kommt weiter durch, wie bisher.
	if w := authRequest(s, http.MethodGet, "/verify", "", "192.168.1.20", func(r *http.Request) { plain(r); r.Header.Set("X-Forwarded-Method", "GET") }); w.Code != http.StatusNoContent {
		t.Errorf("erlaubte Adresse über HTTP: %d", w.Code)
	}
	// Über HTTPS, und ohne die Kopfzeile (Konfiguration von vorher), bleibt alles wie gehabt.
	for _, scheme := range []string{"https", ""} {
		page := authRequest(s, http.MethodGet, authLoginPath+"?next=/", "", "198.51.100.7", func(r *http.Request) {
			if scheme != "" {
				r.Header.Set(headerAuthScheme, scheme)
			}
		})
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `type="password"`) {
			t.Errorf("Login-Seite %q: %d", scheme, page.Code)
		}
	}
	// Caddy sagt dem Dienst das Schema.
	raw, err := BuildCaddyConfig([]Host{{ID: 1, Kind: kindProxy, Enabled: true, Domains: []string{"nas.internal"}, Scheme: "http",
		UpstreamHost: "192.168.1.10", UpstreamPort: 80, AccessListID: 5}}, Settings{AccessRules: map[int64]accessRule{5: {HasUsers: true}}}, "/tmp/a.log")
	if err != nil || !strings.Contains(string(raw), `"`+headerAuthScheme+`": [`) || !strings.Contains(string(raw), "{http.request.scheme}") {
		t.Errorf("Schema fehlt in der Caddy-Konfiguration: %v", err)
	}
}

// Point 5: saving refuses users on names without a certificate; with an uploaded certificate it works.
func TestListUsersRefusedOnInternalNames(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(caddy.Close)
	a := testApp(t)
	a.caddy = NewCaddyClient(caddy.URL)
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	if err := os.MkdirAll(filepath.Join(a.cfg.DataDir, authDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	do := func(fn authedHandler, method, id, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		if id != "" {
			r.SetPathValue("id", id)
		}
		w := httptest.NewRecorder()
		fn(w, r, "admin")
		return w
	}
	ipOnly := do(a.handleCreateAccess, http.MethodPost, "", `{"name":"Nur LAN","mode":"any","allow":["192.168.1.0/24"]}`)
	withUsers := do(a.handleCreateAccess, http.MethodPost, "", `{"name":"Familie","mode":"any","users":[{"username":"anna","password":"langesPasswort"}]}`)
	var ip, users AccessList
	_ = json.Unmarshal(ipOnly.Body.Bytes(), &ip)
	_ = json.Unmarshal(withUsers.Body.Bytes(), &users)
	host := func(list int64) string {
		return `{"kind":"proxy","enabled":true,"domains":["nas.internal"],"scheme":"http","upstream_host":"192.168.1.10","upstream_port":80,"access_list_id":` + strconv.FormatInt(list, 10) + `}`
	}
	if w := do(a.handleCreateHost, http.MethodPost, "", host(users.ID)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "nas.internal hat kein Zertifikat") {
		t.Errorf("Host mit Benutzern auf internem Namen: %d %s", w.Code, w.Body)
	}
	w := do(a.handleCreateHost, http.MethodPost, "", host(ip.ID))
	if w.Code != http.StatusCreated {
		t.Fatalf("Host mit IP-Liste: %d %s", w.Code, w.Body)
	}
	// Die IP-Liste dieses Hosts bekommt keine Benutzer.
	if w := do(a.handleUpdateAccess, http.MethodPut, strconv.FormatInt(ip.ID, 10), `{"name":"Nur LAN","mode":"any","allow":["192.168.1.0/24"],"users":[{"username":"bert","password":"langesPasswort"}]}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "nas.internal hat kein Zertifikat") {
		t.Errorf("Benutzer für Liste eines internen Hosts: %d %s", w.Code, w.Body)
	}
	if d := httpOnlyDomain([]string{"nas.internal"}, []certFile{{Domains: []string{"*.internal"}}}); d != "" {
		t.Errorf("mit eigenem Zertifikat: %q", d)
	}
}

// Point 3: above its limit the database loses its oldest requests and WAF events, one hour at a
// time, until it is just below; under the limit nothing is deleted.
func TestDBLimitDeletesOnlyTheOldest(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	now := time.Now()
	stmt, err := a.db.sql.Prepare(demoInsertRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	long := strings.Repeat("x", 400)
	var rows []RequestRow
	for i := range 20000 {
		ts := now.Add(-10 * time.Hour).Add(time.Duration(i) * 1800 * time.Millisecond).UnixMilli()
		rows = append(rows, RequestRow{TS: ts, Host: "a.example.com", Method: "GET", Path: "/" + long + strconv.Itoa(i), Proto: "HTTP/2.0",
			Status: 200, IP: "198.51.100.7", Country: "DE", UA: long})
	}
	if err := insertDemoRows(stmt, rows); err != nil {
		t.Fatal(err)
	}
	var evs []WafEvent
	for i := range 2000 {
		evs = append(evs, WafEvent{TS: now.Add(-10 * time.Hour).Add(time.Duration(i) * 18 * time.Second).UnixMilli(), Host: "a.example.com",
			IP: "203.0.113.9", Method: "GET", Path: "/" + long, Action: wafActionBlocked})
	}
	if err := a.db.insertWafEvents(ctx, evs, 0, 0); err != nil {
		t.Fatal(err)
	}
	count := func(table string) (n int, oldest int64) {
		_ = a.db.sql.QueryRow(`SELECT COUNT(*), COALESCE(MIN(ts),0) FROM `+table).Scan(&n, &oldest)
		return
	}
	used, err := a.db.usedBytes()
	if err != nil || used < 10<<20 {
		t.Fatalf("Testdaten zu klein: %d %v", used, err)
	}

	a.dbMaxBytes = used + 1<<20
	a.enforceDBLimit(ctx)
	if n, _ := count("requests"); n != 20000 {
		t.Fatalf("unter der Grenze gelöscht: %d", n)
	}

	a.dbMaxBytes = used / 2
	a.enforceDBLimit(ctx)
	after, _ := a.db.usedBytes()
	n, oldest := count("requests")
	w, wOldest := count("waf_events")
	if after > a.dbMaxBytes || n == 0 || w == 0 {
		t.Fatalf("danach %d Bytes (Grenze %d), %d Zugriffe, %d WAF-Ereignisse", after, a.dbMaxBytes, n, w)
	}
	// Not more than needed: it stops just below the limit, not at zero.
	if after < a.dbMaxBytes/2 || n < 7000 {
		t.Errorf("zu viel gelöscht: %d Bytes, %d Zugriffe", after, n)
	}
	// Oldest first, in both tables alike.
	if oldest < now.Add(-9*time.Hour).UnixMilli() || wOldest < now.Add(-9*time.Hour).UnixMilli() {
		t.Errorf("nicht die ältesten gelöscht")
	}
	var newest int64
	_ = a.db.sql.QueryRow(`SELECT MAX(ts) FROM requests`).Scan(&newest)
	if newest != rows[len(rows)-1].TS {
		t.Error("neueste Zugriffe gelöscht")
	}
	// Switched off with 0.
	a.dbMaxBytes = 0
	a.enforceDBLimit(ctx)
}

func TestDBMaxBytesFromEnv(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want int64
	}{{"", defaultDBMaxBytes}, {"10", 10 << 30}, {"0.5", 1 << 29}, {"0", 0}, {"viel", defaultDBMaxBytes}, {"-1", defaultDBMaxBytes}} {
		t.Setenv("PK95PROXY_DB_MAX_GB", tc.v)
		if got := dbMaxBytes(); got != tc.want {
			t.Errorf("%q: %d", tc.v, got)
		}
	}
}

// Point 4: address ranges become exactly covering prefixes.
func TestRangePrefixes(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{"192.0.2.0", "192.0.2.255"}, {"192.0.2.5", "192.0.2.20"}, {"198.51.100.1", "198.51.100.1"},
		{"0.0.0.0", "255.255.255.255"}, {"203.0.113.255", "203.0.114.0"}, {"2001:db8::", "2001:db8::ffff"},
		{"2001:db8::7", "2001:db8:0:1::5"},
	} {
		r := addrRange{netip.MustParseAddr(tc.from), netip.MustParseAddr(tc.to)}
		ps := rangePrefixes(r)
		next := r.from
		for i, p := range ps {
			pr := prefixRange(p)
			if p != p.Masked() || pr.from != next {
				t.Fatalf("%v: Lücke oder Überlappung bei %v", tc, p)
			}
			next = pr.to.Next()
			if i == len(ps)-1 && pr.to != r.to {
				t.Fatalf("%v: endet bei %v", tc, pr.to)
			}
		}
		if len(ps) > 2*r.from.BitLen() {
			t.Errorf("%v: %d Präfixe", tc, len(ps))
		}
	}
	if ps := rangePrefixes(addrRange{netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("192.0.2.255")}); len(ps) != 1 || ps[0].String() != "192.0.2.0/24" {
		t.Errorf("%v", ps)
	}
}

// Point 4: with a country rule, hosts served over port 80 get the same networks in Caddy; port 443
// stays with nftables. In allow mode everything outside the list (and the private networks) is refused.
func TestGeoRuleForPlainHTTPHosts(t *testing.T) {
	a := testApp(t)
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "geoip.mmdb"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	old := countryNetworks
	t.Cleanup(func() { countryNetworks = old })
	countryNetworks = func(_ string, countries []string) ([]addrRange, []addrRange, error) {
		calls++
		return []addrRange{{netip.MustParseAddr("198.51.100.0"), netip.MustParseAddr("198.51.100.255")}}, nil, nil
	}
	if got := a.geoHTTPRanges(false, []string{"XX"}); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("Sperrliste: %v", got)
	}
	a.geoHTTPRanges(false, []string{"XX"})
	if calls != 1 {
		t.Errorf("nicht zwischengespeichert: %d Aufrufe", calls)
	}
	allow := a.geoHTTPRanges(true, []string{"XX"})
	if !slicesContains(allow, "198.51.100.0/24") || !slicesContains(allow, "192.168.0.0/16") || !slicesContains(allow, "fc00::/7") {
		t.Errorf("Freigabeliste ohne private Netze: %v", allow)
	}

	hosts := []Host{
		{ID: 1, Kind: kindProxy, Enabled: true, Domains: []string{"plain.example.com"}, Scheme: "http", UpstreamHost: "192.0.2.5", UpstreamPort: 80, AllowHTTP: true},
		{ID: 2, Kind: kindProxy, Enabled: true, Domains: []string{"nas.internal"}, Scheme: "http", UpstreamHost: "192.0.2.6", UpstreamPort: 80},
		{ID: 3, Kind: kindProxy, Enabled: true, Domains: []string{"tls.example.com"}, Scheme: "http", UpstreamHost: "192.0.2.7", UpstreamPort: 80},
	}
	geoRoute := func(s Settings) map[string]any {
		raw, err := BuildCaddyConfig(hosts, s, "/tmp/a.log")
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Apps struct {
				HTTP struct {
					Servers map[string]struct {
						Routes []map[string]any `json:"routes"`
					} `json:"servers"`
				} `json:"http"`
			} `json:"apps"`
		}
		_ = json.Unmarshal(raw, &cfg)
		for _, r := range cfg.Apps.HTTP.Servers["https"].Routes {
			if strings.Contains(fmtJSON(r), "198.51.100.0/24") {
				t.Error("Regel auch auf Port 443")
			}
		}
		for _, r := range cfg.Apps.HTTP.Servers["http"].Routes {
			if strings.Contains(fmtJSON(r), "198.51.100.0/24") {
				return r
			}
		}
		return nil
	}
	block := geoRoute(Settings{GeoCountries: []string{"XX"}, GeoHTTPRanges: []string{"198.51.100.0/24"}})
	text := fmtJSON(block)
	if block == nil || !strings.Contains(text, "plain.example.com") || !strings.Contains(text, "nas.internal") || strings.Contains(text, "tls.example.com") || strings.Contains(text, `"not"`) {
		t.Errorf("Sperrmodus: %s", text)
	}
	if r := geoRoute(Settings{GeoCountries: []string{"XX"}, GeoAllow: true, GeoHTTPRanges: []string{"198.51.100.0/24"}}); !strings.Contains(fmtJSON(r), `"not"`) {
		t.Errorf("Freigabemodus: %s", fmtJSON(r))
	}
	if r := geoRoute(Settings{}); r != nil {
		t.Errorf("ohne Länderregel: %s", fmtJSON(r))
	}
}

func slicesContains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func fmtJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
