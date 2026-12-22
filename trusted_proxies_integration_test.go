//go:build wafintegration

package main

// Visitor address behind trusted proxies, with the real Caddy (CADDY_BIN) and the routes the panel
// builds. Runs in the CI job waf:
//
//	CADDY_BIN=/path/caddy go test -tags wafintegration -run TrustedProxiesIntegration -v .

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTrustedProxiesIntegration(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN fehlt")
	}
	// Backend: remembers which address Caddy passes on, per path.
	var mu sync.Mutex
	realIP := map[string]string{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		realIP[r.URL.Path] = r.Header.Get("X-Real-IP")
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	backendPort, _ := strconv.Atoi(backend.URL[strings.LastIndex(backend.URL, ":")+1:])

	free := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	dir := t.TempDir()
	port := free()
	accessLog := filepath.Join(dir, "access.log")
	c := &wafCaddy{t: t, bin: bin, dir: dir, admin: "127.0.0.1:" + strconv.Itoa(free())}

	host := func(id int64, domain string, list int64) Host {
		return Host{ID: id, Kind: kindProxy, Domains: []string{domain}, Scheme: "http", UpstreamHost: "127.0.0.1",
			UpstreamPort: backendPort, Enabled: true, AccessListID: list}
	}
	hosts := []Host{host(1, "open.example.com", 0), host(2, "allow.example.com", 1), host(3, "deny.example.com", 2)}
	config := func(proxies []string) []byte {
		s := Settings{TrustedProxies: proxies, AccessRules: map[int64]accessRule{
			1: {Allow: []string{"203.0.113.9/32"}},
			2: {Deny: []string{"198.51.100.7/32"}, Allow: []string{"0.0.0.0/0", "::/0"}},
		}}
		routes := []any{}
		for _, h := range hosts {
			routes = append(routes, hostRoute(h, s))
		}
		server := obj{"listen": []any{"127.0.0.1:" + strconv.Itoa(port)}, "routes": routes, "logs": obj{},
			"automatic_https": obj{"disable": true}}
		setTrustedProxies(server, s)
		raw, _ := json.Marshal(obj{
			"admin": obj{"listen": c.admin},
			"logging": obj{"logs": obj{"access": obj{"include": []any{"http.log.access"}, "encoder": obj{"format": "json"},
				"writer": obj{"output": "file", "filename": accessLog}}}},
			"apps": obj{"http": obj{"servers": obj{"t": server}}},
		})
		return raw
	}
	// Address in the access log (statistics, IP bans, countries) for one path.
	logged := func(path string) string {
		for range 50 {
			if f, err := os.Open(accessLog); err == nil {
				sc := bufio.NewScanner(f)
				sc.Buffer(make([]byte, 1<<20), 1<<20)
				for sc.Scan() {
					var l struct {
						Request struct {
							URI      string `json:"uri"`
							ClientIP string `json:"client_ip"`
						} `json:"request"`
					}
					if json.Unmarshal(sc.Bytes(), &l) == nil && l.Request.URI == path {
						f.Close()
						return l.Request.ClientIP
					}
				}
				f.Close()
			}
			time.Sleep(100 * time.Millisecond)
		}
		return ""
	}
	n := 0
	request := func(domain, xff string) (code int, path string) {
		t.Helper()
		n++
		path = "/probe-" + strconv.Itoa(n)
		req, _ := http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
		req.Host = domain
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, path
	}

	// The test client connects from 127.0.0.1: it plays the proxy next to Caddy. 192.0.2.10 is a
	// second proxy further out, 198.51.100.7 the visitor, 203.0.113.9 an address the visitor wrote
	// into the header itself.
	for _, tc := range []struct {
		name    string
		proxies []string
		xff     string
		want    string
	}{
		{"ohne Proxy", nil, "198.51.100.7", "127.0.0.1"},
		{"ein Proxy", []string{"127.0.0.1/32"}, "198.51.100.7", "198.51.100.7"},
		{"ein Proxy, ohne Kopfzeile", []string{"127.0.0.1/32"}, "", "127.0.0.1"},
		{"ein Proxy, gefälscht", []string{"127.0.0.1/32"}, "203.0.113.9, 198.51.100.7", "198.51.100.7"},
		{"ein Proxy, Unsinn davor", []string{"127.0.0.1/32"}, "kein-ip, 203.0.113.9, 198.51.100.7", "198.51.100.7"},
		{"zwei Proxys", []string{"127.0.0.1/32", "192.0.2.10/32"}, "198.51.100.7, 192.0.2.10", "198.51.100.7"},
		{"zwei Proxys, gefälscht", []string{"127.0.0.1/32", "192.0.2.10/32"}, "203.0.113.9, 198.51.100.7, 192.0.2.10", "198.51.100.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c.cmd == nil {
				c.start(config(tc.proxies))
			} else {
				c.load(config(tc.proxies))
			}
			code, path := request("open.example.com", tc.xff)
			if code != http.StatusOK {
				t.Fatalf("open: %d", code)
			}
			mu.Lock()
			got := realIP[path]
			mu.Unlock()
			if got != tc.want {
				t.Errorf("X-Real-IP zum Ziel: %q, erwartet %q", got, tc.want)
			}
			if got := logged(path); got != tc.want {
				t.Errorf("Zugriffsprotokoll: %q, erwartet %q", got, tc.want)
			}
			// Access lists: only the address the visitor wrote in would be allowed; the real one is denied.
			wantAllow := http.StatusForbidden
			if tc.want == "203.0.113.9" {
				wantAllow = http.StatusOK
			}
			if code, _ := request("allow.example.com", tc.xff); code != wantAllow {
				t.Errorf("Zugriffsliste mit erlaubter Adresse: %d, erwartet %d", code, wantAllow)
			}
			wantDeny := http.StatusOK
			if tc.want == "198.51.100.7" {
				wantDeny = http.StatusForbidden
			}
			if code, _ := request("deny.example.com", tc.xff); code != wantDeny {
				t.Errorf("Zugriffsliste mit gesperrter Adresse: %d, erwartet %d", code, wantDeny)
			}
		})
	}
}

// Country rule on port 80 with the real Caddy: hosts served over plain HTTP refuse the networks of
// the rule, other hosts keep redirecting to HTTPS (blocked there by nftables).
//
//	CADDY_BIN=/path/caddy go test -tags wafintegration -run GeoPlainHTTPIntegration -v .
func TestGeoPlainHTTPIntegration(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN fehlt")
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()
	backendPort, _ := strconv.Atoi(backend.URL[strings.LastIndex(backend.URL, ":")+1:])
	free := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	dir := t.TempDir()
	port := free()
	c := &wafCaddy{t: t, bin: bin, dir: dir, admin: "127.0.0.1:" + strconv.Itoa(free())}
	hosts := []Host{
		{ID: 1, Kind: kindProxy, Enabled: true, Domains: []string{"plain.example.com"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: backendPort, AllowHTTP: true},
		{ID: 2, Kind: kindProxy, Enabled: true, Domains: []string{"nas.internal"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: backendPort},
		{ID: 3, Kind: kindProxy, Enabled: true, Domains: []string{"tls.example.com"}, Scheme: "http", UpstreamHost: "127.0.0.1", UpstreamPort: backendPort},
	}
	// Only the port-80 server of the real configuration, on a free port.
	config := func(s Settings) []byte {
		raw, err := BuildCaddyConfig(hosts, s, filepath.Join(dir, "access.log"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		_ = json.Unmarshal(raw, &cfg)
		server := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["http"].(map[string]any)
		server["listen"] = []any{"127.0.0.1:" + strconv.Itoa(port)}
		server["automatic_https"] = obj{"disable": true}
		raw, _ = json.Marshal(obj{"admin": obj{"listen": c.admin}, "apps": obj{"http": obj{"servers": obj{"http": server}}}})
		return raw
	}
	status := func(host string) int {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
		req.Host = host
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// The test client is 127.0.0.1; here it stands for a visitor from a country of the rule.
	for _, tc := range []struct {
		name  string
		s     Settings
		plain int
	}{
		{"ohne Länderregel", Settings{}, http.StatusOK},
		{"Sperrliste trifft", Settings{GeoCountries: []string{"XX"}, GeoHTTPRanges: []string{"127.0.0.0/8"}}, http.StatusForbidden},
		{"Sperrliste trifft nicht", Settings{GeoCountries: []string{"XX"}, GeoHTTPRanges: []string{"198.51.100.0/24"}}, http.StatusOK},
		{"Freigabeliste ohne Besucher", Settings{GeoCountries: []string{"XX"}, GeoAllow: true, GeoHTTPRanges: []string{"198.51.100.0/24"}}, http.StatusForbidden},
		{"Freigabeliste mit Besucher", Settings{GeoCountries: []string{"XX"}, GeoAllow: true, GeoHTTPRanges: []string{"198.51.100.0/24", "127.0.0.0/8"}}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c.cmd == nil {
				c.start(config(tc.s))
			} else {
				c.load(config(tc.s))
			}
			for _, h := range []string{"plain.example.com", "nas.internal"} {
				if got := status(h); got != tc.plain {
					t.Errorf("%s: %d, erwartet %d", h, got, tc.plain)
				}
			}
			if got := status("tls.example.com"); got != http.StatusPermanentRedirect {
				t.Errorf("tls.example.com: %d, erwartet Weiterleitung auf HTTPS", got)
			}
		})
	}
}
