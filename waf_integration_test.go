//go:build wafintegration

package main

// Integration mit dem echten Caddy samt Coraza und CRS (deploy/caddy). Läuft im CI-Job "waf":
//
//	CADDY_BIN=/pfad/caddy WAF_DIR=/pfad/zum/regelwerk go test -tags wafintegration -run WafIntegration -v .
//
// WAF_DIR ist aufgebaut wie /usr/share/pk95-waf im Image (deploy/waf/fetch-plugins.sh).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type wafCaddy struct {
	t       *testing.T
	bin     string
	dir     string
	admin   string
	base    string
	logFile string
	cmd     *exec.Cmd
}

// config baut die Caddy-Konfiguration aus den echten Routen des Panels (hostRoute mit WAF).
func (c *wafCaddy) config(hosts []Host, s Settings, port int) []byte {
	routes := []any{}
	for _, h := range hosts {
		routes = append(routes, hostRoute(h, s))
	}
	logs := obj{"default": obj{"exclude": defaultLogExclude(s)}}
	if len(s.Waf) > 0 {
		logs["waf"] = wafLogConfig(c.logFile)
	}
	cfg := obj{
		"admin":   obj{"listen": c.admin},
		"logging": obj{"logs": logs},
		"apps": obj{"http": obj{"servers": obj{"t": obj{
			"listen": []any{"127.0.0.1:" + strconv.Itoa(port)}, "routes": routes,
			"automatic_https": obj{"disable": true},
		}}}},
	}
	raw, _ := json.Marshal(cfg)
	return raw
}

func (c *wafCaddy) start(cfg []byte) {
	t := c.t
	file := filepath.Join(c.dir, "caddy.json")
	if err := os.WriteFile(file, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	c.cmd = exec.Command(c.bin, "run", "--config", file)
	c.cmd.Env = append(os.Environ(), "HOME="+c.dir, "XDG_DATA_HOME="+c.dir, "XDG_CONFIG_HOME="+c.dir)
	out, _ := os.Create(filepath.Join(c.dir, "caddy.out"))
	c.cmd.Stdout, c.cmd.Stderr = out, out
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.cmd.Process.Kill(); _, _ = c.cmd.Process.Wait() })
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get("http://" + c.admin + "/config/"); err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	raw, _ := os.ReadFile(filepath.Join(c.dir, "caddy.out"))
	t.Fatalf("Caddy startet nicht:\n%s", raw)
}

func (c *wafCaddy) load(cfg []byte) {
	if err := NewCaddyClient("http://" + c.admin).Load(cfg); err != nil {
		c.t.Fatal(err)
	}
}

func (c *wafCaddy) rssKB() int {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(c.cmd.Process.Pid)).Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

func (c *wafCaddy) do(host, method, path string, body io.Reader) (int, string) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) PK95-Integrationstest")
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// events liest das WAF-Log mit dem Parser des Panels, bis min Einträge da sind.
func (c *wafCaddy) events(min int) []WafEvent {
	c.t.Helper()
	lookup := func(name string) (int64, string) {
		switch name {
		case "block.test":
			return 1, name
		case "detect.test":
			return 2, name
		}
		return 0, name
	}
	var evs []WafEvent
	for wait := 0; wait < 50; wait++ {
		evs = nil
		p := newWafParser(lookup, nil)
		f, err := os.Open(c.logFile)
		if err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			for sc.Scan() {
				if ev := p.line(sc.Bytes(), time.Now()); ev != nil {
					evs = append(evs, *ev)
				}
			}
			f.Close()
		}
		if len(evs) >= min {
			return evs
		}
		time.Sleep(100 * time.Millisecond)
	}
	return evs
}

func TestWafIntegration(t *testing.T) {
	bin, dir := os.Getenv("CADDY_BIN"), os.Getenv("WAF_DIR")
	if bin == "" || dir == "" {
		t.Skip("CADDY_BIN und WAF_DIR fehlen")
	}
	// Ziel: zählt die Bytes eines Uploads und streamt in zwei Stücken mit Pause.
	var uploaded atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			n, _ := io.Copy(io.Discard, r.Body)
			uploaded.Store(n)
			fmt.Fprintf(w, "%d", n)
		case "/stream":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "erstes-stueck\n")
			w.(http.Flusher).Flush()
			time.Sleep(1500 * time.Millisecond)
			_, _ = io.WriteString(w, "zweites-stueck\n")
		default:
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer upstream.Close()
	uhost, uport, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	port, _ := strconv.Atoi(uport)
	proxy := func(id int64, domain string) Host {
		return Host{ID: id, Kind: kindProxy, Domains: []string{domain}, Scheme: "http", UpstreamHost: uhost, UpstreamPort: port, Enabled: true}
	}
	hosts := []Host{proxy(1, "block.test"), proxy(2, "detect.test"), proxy(3, "plain.test")}
	block := defaultWafConfig(wafModeBlock)
	block.Exclusions = []WafExclusion{{RuleID: 942100, PathPrefix: "/ok"}}
	detect := defaultWafConfig(wafModeDetect)

	tmp := t.TempDir()
	httpPort := freePort(t)
	c := &wafCaddy{t: t, bin: bin, dir: tmp, admin: "127.0.0.1:" + strconv.Itoa(freePort(t)), base: "http://127.0.0.1:" + strconv.Itoa(httpPort),
		logFile: filepath.Join(tmp, "waf.log")}

	// Speicher: erst ohne WAF, dann mit drei verschiedenen WAF-Konfigurationen.
	c.start(c.config(hosts, Settings{}, httpPort))
	time.Sleep(time.Second)
	before := c.rssKB()
	other := defaultWafConfig(wafModeDetect)
	other.Paranoia = 2
	s := Settings{WafDir: dir, Waf: map[int64]WafConfig{1: block, 2: detect, 3: other}}
	c.load(c.config(hosts, s, httpPort))
	time.Sleep(time.Second)
	if before > 0 {
		t.Logf("Speicher: Caddy %d MB ohne WAF, %d MB mit 3 WAF-Instanzen, also etwa %.1f MB je Instanz",
			before/1024, c.rssKB()/1024, float64(c.rssKB()-before)/3/1024)
	}
	// Ab hier: block.test blockt, detect.test protokolliert, plain.test ohne WAF.
	s.Waf = map[int64]WafConfig{1: block, 2: detect}
	c.load(c.config(hosts, s, httpPort))

	t.Run("block", func(t *testing.T) {
		for _, p := range []string{
			"/?id=1%27%20or%201=1--",                        // SQLi
			"/?id=1%2527%2520or%25201%3D1--",                // doppelt kodiert
			"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",       // XSS
			"/..%2f..%2fetc%2fpasswd",                       // Path Traversal im Pfad
			"/?file=..%2F..%2F..%2Fetc%2Fpasswd",            // Path Traversal im Argument
			"/?cmd=%3Bcat%20%2Fetc%2Fpasswd",                // Befehl
			"/index.php?page=php%3A%2F%2Ffilter%2Fresource", // PHP-Wrapper
		} {
			if code, _ := c.do("block.test", "GET", p, nil); code != http.StatusForbidden {
				t.Errorf("%s: %d, erwartet 403", p, code)
			}
		}
		if code, body := c.do("block.test", "GET", "/hallo?seite=2", nil); code != 200 || body != "ok" {
			t.Errorf("harmlos: %d %q", code, body)
		}
		req, _ := http.NewRequest("POST", c.base+"/login", strings.NewReader("user=admin%27+or+1%3D1--&pass=x"))
		req.Host = "block.test"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("SQLi im Body: %d", resp.StatusCode)
		}
	})

	t.Run("exclusion", func(t *testing.T) {
		// 942100 ist nur unter /ok ausgenommen.
		if code, _ := c.do("block.test", "GET", "/ok/x?id=1%27%20or%201=1--", nil); code != 200 {
			t.Errorf("Ausnahme greift nicht: %d", code)
		}
		if code, _ := c.do("block.test", "GET", "/anderswo?id=1%27%20or%201=1--", nil); code != 403 {
			t.Errorf("Ausnahme wirkt außerhalb ihres Pfads: %d", code)
		}
	})

	t.Run("detect", func(t *testing.T) {
		if code, _ := c.do("detect.test", "GET", "/suche?id=1%27%20or%201=1--", nil); code != 200 {
			t.Fatalf("detect blockt: %d", code)
		}
		found := false
		for _, ev := range c.events(1) {
			if ev.Host == "detect.test" && ev.HostID == 2 && ev.Action == wafActionDetected && ev.Path == "/suche" && ev.Method == "GET" && ev.Score >= 5 {
				for _, r := range ev.Rules {
					found = found || r.ID == 942100
				}
			}
		}
		if !found {
			raw, _ := os.ReadFile(c.logFile)
			t.Errorf("kein Treffer für detect.test im Log:\n%s", truncate(string(raw), 3000))
		}
	})

	t.Run("upload", func(t *testing.T) {
		// 5 MiB als Datei-Upload (multipart, wie Forgejo oder ein Formular), weit über der Grenze von
		// 1 MiB: Der Anfang wird geprüft, der Rest durchgereicht, nichts abgelehnt.
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("datei", "gross.bin")
		_, _ = fw.Write(bytes.Repeat([]byte("abcdefghij"), 512*1024))
		_ = mw.Close()
		size := int64(body.Len())
		req, _ := http.NewRequest("POST", c.base+"/upload", &body)
		req.Host = "block.test"
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || uploaded.Load() != size {
			t.Errorf("Upload: %d, %d von %d Bytes angekommen", resp.StatusCode, uploaded.Load(), size)
		}
	})

	t.Run("streaming", func(t *testing.T) {
		req, _ := http.NewRequest("GET", c.base+"/stream", nil)
		req.Host = "block.test"
		req.Header.Set("User-Agent", "Mozilla/5.0")
		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		first, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil || first != "erstes-stueck\n" {
			t.Fatalf("%q %v", first, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("Antwort gepuffert: erstes Stück nach %v", d)
		}
	})

	t.Run("guard", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			c.do("block.test", "GET", "/?id="+strconv.Itoa(i)+"%27%20or%201=1--", nil)
		}
		var blocked []WafEvent
		for _, ev := range c.events(20) {
			if ev.Action == wafActionBlocked {
				blocked = append(blocked, ev)
			}
		}
		if len(blocked) < 10 {
			t.Fatalf("%d geblockte Einträge im Log", len(blocked))
		}
		// Lokale Adressen sperrt die IP-Sperre nie; für die Schwelle zählt hier eine öffentliche.
		d := newDetector(defaultGuardConfig(), nil, nil, nil)
		var bans []banDecision
		for i, ev := range blocked {
			ev.IP, ev.TS = "203.0.113.77", int64(1000+i)
			if dec := d.feedWaf(ev); dec != nil {
				bans = append(bans, *dec)
			}
			if i == 8 && len(bans) != 0 {
				t.Fatal("vor der Schwelle gesperrt")
			}
		}
		if len(bans) != 1 || bans[0].Reason != banReasonWaf {
			t.Errorf("Sperren: %+v", bans)
		}
	})

	t.Run("latency", func(t *testing.T) {
		measure := func(host string) (time.Duration, time.Duration) {
			var ds []time.Duration
			for i := 0; i < 300; i++ {
				start := time.Now()
				c.do(host, "GET", "/seite/"+strconv.Itoa(i)+"?a=1&b=zwei", nil)
				ds = append(ds, time.Since(start))
			}
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			return ds[len(ds)/2], ds[len(ds)*95/100]
		}
		for _, h := range []string{"plain.test", "detect.test", "block.test"} {
			p50, p95 := measure(h)
			t.Logf("Latenz %-12s p50 %6.2f ms, p95 %6.2f ms", h, float64(p50.Microseconds())/1000, float64(p95.Microseconds())/1000)
		}
	})
}

// WAF2 (1.9.0) gegen den echten Caddy: Erkennungsstufe, Ausnahme pro Parameter, Gruppen, Umgehung,
// Endungen und Methoden.
func TestWaf2Integration(t *testing.T) {
	bin, dir := os.Getenv("CADDY_BIN"), os.Getenv("WAF_DIR")
	if bin == "" || dir == "" {
		t.Skip("CADDY_BIN und WAF_DIR fehlen")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer upstream.Close()
	uhost, uport, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	port, _ := strconv.Atoi(uport)
	proxy := func(id int64, domain string) Host {
		return Host{ID: id, Kind: kindProxy, Domains: []string{domain}, Scheme: "http", UpstreamHost: uhost, UpstreamPort: port, Enabled: true}
	}
	hosts := []Host{proxy(1, "level.test"), proxy(2, "target.test"), proxy(3, "group.test"), proxy(4, "bypass.test"), proxy(5, "limits.test")}
	level := defaultWafConfig(wafModeBlock)
	level.DetectionParanoia = intp(3)
	target := defaultWafConfig(wafModeBlock)
	group := defaultWafConfig(wafModeBlock)
	group.DisabledGroups = []string{"sqli"}
	bypass := defaultWafConfig(wafModeBlock)
	bypass.BypassCIDRs = []string{"127.0.0.1/32"}
	limits := defaultWafConfig(wafModeBlock)
	limits.Limits.AllowedMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PROPFIND"}
	s := Settings{WafDir: dir, Waf: map[int64]WafConfig{1: level, 2: target, 3: group, 4: bypass, 5: limits}}

	tmp := t.TempDir()
	httpPort := freePort(t)
	c := &wafCaddy{t: t, bin: bin, dir: tmp, admin: "127.0.0.1:" + strconv.Itoa(freePort(t)), base: "http://127.0.0.1:" + strconv.Itoa(httpPort),
		logFile: filepath.Join(tmp, "waf.log")}
	c.start(c.config(hosts, s, httpPort))
	sqli := "1%27%20or%201=1--"
	byHost := func(host string, min int) []WafEvent {
		var out []WafEvent
		for _, ev := range c.events(min) {
			if ev.Host == host {
				out = append(out, ev)
			}
		}
		return out
	}

	t.Run("paranoia3_bei_blockstufe1", func(t *testing.T) {
		// Acht Sonderzeichen: nur 942431 (Stufe 3) schlägt an, 942430 (Stufe 2) erst ab zwölf.
		if code, _ := c.do("level.test", "GET", "/?a=%28%28%28%28%28%28%28%28", nil); code != 200 {
			t.Fatalf("Stufe 3 blockt bei Blockstufe 1: %d", code)
		}
		evs := byHost("level.test", 1)
		if len(evs) != 1 || evs[0].Action != wafActionDetected || evs[0].MinParanoia != 3 || evs[0].BlockParanoia != 1 || evs[0].DetectionScore == 0 || evs[0].Score != 0 {
			t.Fatalf("Treffer: %+v", evs)
		}
		if r := evs[0].Rules[0]; r.ID != 942431 || r.Paranoia != 3 {
			t.Errorf("Regel: %+v", evs[0].Rules)
		}
		// Ein Treffer der Blockstufe blockt weiter.
		if code, _ := c.do("level.test", "GET", "/?id="+sqli, nil); code != 403 {
			t.Errorf("Stufe 1: %d", code)
		}
	})

	t.Run("ausnahme_pro_parameter", func(t *testing.T) {
		if code, _ := c.do("target.test", "GET", "/?content="+sqli, nil); code != 403 {
			t.Fatalf("ohne Ausnahme: %d", code)
		}
		// Die Stelle aus dem Protokoll, unverändert als Ausnahme.
		var tgt string
		for _, ev := range byHost("target.test", 1) {
			for _, r := range ev.Rules {
				if r.ID == 942100 {
					tgt = r.Target
				}
			}
		}
		if tgt != "ARGS:content" || validTarget(tgt) != "" {
			t.Fatalf("target aus dem Protokoll: %q", tgt)
		}
		target.Exclusions = []WafExclusion{{RuleID: 942100, Target: tgt}}
		s.Waf[2] = target
		c.load(c.config(hosts, s, httpPort))
		if code, _ := c.do("target.test", "GET", "/?content="+sqli, nil); code != 200 {
			t.Errorf("Ausnahme wirkt nicht: %d", code)
		}
		if code, _ := c.do("target.test", "GET", "/?anderes="+sqli, nil); code != 403 {
			t.Errorf("Ausnahme wirkt auf andere Parameter: %d", code)
		}
	})

	t.Run("gruppe_abgeschaltet", func(t *testing.T) {
		if code, _ := c.do("group.test", "GET", "/?id="+sqli, nil); code != 200 {
			t.Errorf("SQLi trotz abgeschalteter Gruppe: %d", code)
		}
		if code, _ := c.do("group.test", "GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil); code != 403 {
			t.Errorf("XSS durch: %d", code)
		}
	})

	t.Run("umgehung", func(t *testing.T) {
		if code, _ := c.do("bypass.test", "GET", "/?id="+sqli, nil); code != 200 {
			t.Errorf("Umgehung greift nicht: %d", code)
		}
		time.Sleep(300 * time.Millisecond)
		if evs := byHost("bypass.test", 0); len(evs) != 0 {
			t.Errorf("Umgangene Anfrage im Protokoll: %+v", evs)
		}
	})

	t.Run("endung_und_methode", func(t *testing.T) {
		if code, _ := c.do("limits.test", "GET", "/backup.bak", nil); code != 403 {
			t.Errorf(".bak: %d", code)
		}
		if code, _ := c.do("limits.test", "DELETE", "/x", nil); code != 403 {
			t.Errorf("DELETE: %d", code)
		}
		if code, _ := c.do("limits.test", "PROPFIND", "/x", nil); code != 200 {
			t.Errorf("PROPFIND erlaubt: %d", code)
		}
		// Ohne eigene Methodenliste gilt der CRS-Standard: PROPFIND ist dort nicht erlaubt.
		if code, _ := c.do("target.test", "PROPFIND", "/x", nil); code != 403 {
			t.Errorf("PROPFIND ohne Freigabe: %d", code)
		}
	})
}
