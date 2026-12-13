// Demo-Modus für Entwicklung, Tests der Oberfläche und Screenshots:
//
//	pk95proxy demo [-listen 127.0.0.1:8095] [-data <verzeichnis>]
//
// Startet das Panel mit einem neuen Datenverzeichnis, einem nachgeahmten Caddy (nimmt jede
// Konfiguration an) und Beispieldaten: nur example.com und Adressen aus 192.0.2.0/24,
// 198.51.100.0/24 und 203.0.113.0/24. Anmeldung: admin / demo-passwort.
// Nichts davon geht ins Netz: kein Caddy, kein Access-Log, keine Prüfungen nach außen.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

const demoPassword = "demo-passwort"

// demoSeed spricht die eigene API im Prozess an, wie die Oberfläche es tut.
type demoSeed struct {
	app     *App
	handler http.Handler
	token   string
	now     time.Time
	rnd     *rand.Rand
	// hostIDs nach erster Domain.
	hostIDs map[string]int64
}

// demoSeeders füllen weitere Bereiche; Seiten hängen eigene in demo_*.go an (init).
var demoSeeders []func(*demoSeed) error

// demoLateSeeders laufen danach und füllen nur, was noch leer ist (etwa für die Übersicht).
var demoLateSeeders []func(*demoSeed) error

func (s *demoSeed) call(method, path string, body any) (*httptest.ResponseRecorder, error) {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return nil, err
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, csrfFor(s.token))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.token})
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	if rec.Code >= 300 {
		return rec, fmt.Errorf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
	}
	return rec, nil
}

// post legt etwas an und liefert die ID aus der Antwort.
func (s *demoSeed) post(path string, body any) (int64, error) {
	rec, err := s.call(http.MethodPost, path, body)
	if err != nil {
		return 0, err
	}
	var out struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.ID, nil
}

func (s *demoSeed) exec(query string, args ...any) error {
	_, err := s.app.db.sql.Exec(query, args...)
	return err
}

// ms: Zeitpunkt d vor jetzt in Millisekunden.
func (s *demoSeed) ms(d time.Duration) int64 { return s.now.Add(-d).UnixMilli() }

func runDemo(args []string) {
	fl := flag.NewFlagSet("demo", flag.ExitOnError)
	listen := fl.String("listen", "127.0.0.1:8095", "Adresse der Oberfläche")
	dataDir := fl.String("data", "", "Datenverzeichnis (Standard: ein neues temporäres)")
	_ = fl.Parse(args)

	dir := *dataDir
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "pk95-proxy-demo-"); err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(dir)
	}
	app := newDemoApp(dir, *listen)
	defer app.db.Close()
	if err := seedDemo(app); err != nil {
		log.Fatalf("Demo-Daten: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go app.runStatsRollup(ctx)

	srv := &http.Server{Addr: app.cfg.Listen, Handler: app.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("Demo: http://%s  Anmeldung: admin / %s  Daten: %s (Passkeys nur über http://localhost)", app.cfg.Listen, demoPassword, dir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// newDemoApp: Panel mit nachgeahmtem Caddy in dir, ohne Verbindungen nach außen.
func newDemoApp(dir, listen string) *App {
	wafDir := filepath.Join(dir, "waf")
	agentDir := filepath.Join(dir, "agent")
	for _, d := range []string{wafDir, filepath.Join(dir, "caddy"), filepath.Join(agentDir, "request")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			log.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(wafDir, "versions.json"), []byte(`{"caddy":"v2.10.2","coraza":"v2.1.0","crs":"4.25.0"}`+"\n"), 0o640)
	cfg := Config{
		Listen: listen, DataDir: dir, AccessLog: filepath.Join(dir, "access.log"),
		CaddyAdmin: demoCaddy(), CaddyConfig: filepath.Join(dir, "caddy", "caddy.json"),
		// Ziele ohne Antwort: Zertifikatsprüfung und Telegram scheitern sofort, statt ins Netz zu gehen.
		TLSProbe: "127.0.0.1:1", TelegramAPI: "http://127.0.0.1:1",
		AgentDir: agentDir, WafDir: wafDir, WafLog: filepath.Join(dir, "waf.log"),
	}
	app := newApp(cfg)
	app.osvAPI = "http://127.0.0.1:1"
	if pk, err := newDemoPasskeys(listen); err == nil {
		app.passkeys = pk
	}
	return app
}

// demoCaddy nimmt jede Konfiguration an und meldet sich gesund.
func demoCaddy() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			// CaddyClient.Healthy erwartet den HTTPS-Server auf Port 443.
			if strings.HasSuffix(r.URL.Path, "/servers/https/listen") {
				_, _ = w.Write([]byte(`[":443"]`))
				return
			}
			_, _ = w.Write([]byte("{}"))
		}))
	}()
	return "http://" + ln.Addr().String()
}

func seedDemo(app *App) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(demoPassword), bcrypt.MinCost)
	if err != nil {
		return err
	}
	if _, err := app.db.sql.Exec(`UPDATE users SET pw_hash=? WHERE username='admin'`, string(hash)); err != nil {
		return err
	}
	_ = os.Remove(app.initialPasswordPath())
	token, err := randomToken()
	if err != nil {
		return err
	}
	if _, err := app.db.sql.Exec(`INSERT INTO sessions(token_hash,username,expires) VALUES(?,?,?)`,
		hashToken(token), "admin", time.Now().Add(time.Hour).Unix()); err != nil {
		return err
	}
	s := &demoSeed{app: app, handler: app.routes(), token: token, now: time.Now(),
		rnd: rand.New(rand.NewSource(95)), hostIDs: map[string]int64{}}
	steps := append([]func(*demoSeed) error{seedDemoHosts, seedDemoRequests, seedDemoHealth, seedDemoPasskeys}, demoSeeders...)
	steps = append(steps, demoLateSeeders...)
	for _, step := range steps {
		if err := step(s); err != nil {
			return err
		}
	}
	// Die Sitzung des Befüllens gilt nicht als Anmeldung.
	_, err = app.db.sql.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(token))
	return err
}

// seedDemoPasskeys: zwei Passkeys für die Liste unter /account (Schlüssel ohne Funktion).
func seedDemoPasskeys(s *demoSeed) error {
	icloud := []byte{0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd}
	google := []byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}
	for i, p := range []struct {
		name     string
		aaguid   []byte
		created  time.Duration
		lastUsed time.Duration
	}{
		{"MacBook", icloud, 41 * 24 * time.Hour, 2 * time.Hour},
		{"Pixel", google, 9 * 24 * time.Hour, 0},
	} {
		id := []byte(fmt.Sprintf("demo-passkey-%d", i))
		cred := &webauthn.Credential{ID: id, PublicKey: []byte{0}, Authenticator: webauthn.Authenticator{AAGUID: p.aaguid}}
		if _, err := s.app.db.addPasskey("admin", p.name, cred, s.now.Add(-p.created)); err != nil {
			return err
		}
		if p.lastUsed > 0 {
			if _, err := s.app.db.sql.Exec(`UPDATE passkeys SET last_used_at=? WHERE id=?`, s.now.Add(-p.lastUsed).Unix(), passkeyID(id)); err != nil {
				return err
			}
		}
	}
	return nil
}

// demoHosts: Reverse Proxys einer Beispielfirma, alle Ziele in 192.0.2.0/24.
var demoHosts = []struct {
	domain, target string
	port, weight   int
}{
	{"cloud.example.com", "192.0.2.51", 443, 30},
	{"vault.example.com", "192.0.2.52", 80, 6},
	{"git.example.com", "192.0.2.53", 3000, 14},
	{"wiki.example.com", "192.0.2.54", 80, 20},
	{"docs.example.com", "192.0.2.55", 8000, 9},
	{"status.example.com", "192.0.2.5", 3002, 6},
	{"home.example.com", "192.0.2.60", 8123, 12},
	{"media.example.com", "192.0.2.61", 8096, 3},
}

func seedDemoHosts(s *demoSeed) error {
	for i, h := range demoHosts {
		scheme := "http"
		if h.port == 443 {
			scheme = "https"
		}
		id, err := s.post("/api/hosts", map[string]any{
			"kind": "proxy", "domains": []string{h.domain}, "scheme": scheme, "upstream_host": h.target,
			"upstream_port": h.port, "skip_verify": scheme == "https", "hsts": true, "enabled": true,
			"security_headers": "basic", "tls_min": "1.2", "block_exploits": i%3 != 2,
		})
		if err != nil {
			return err
		}
		s.hostIDs[h.domain] = id
	}
	if _, err := s.post("/api/hosts", map[string]any{
		"kind": "redirect", "domains": []string{"www.example.com"}, "redirect_url": "https://example.com",
		"redirect_code": 301, "redirect_keep_path": true, "enabled": true, "tls_min": "1.2", "security_headers": "basic",
	}); err != nil {
		return err
	}
	_, err := s.post("/api/hosts", map[string]any{
		"kind": "dead", "domains": []string{"old.example.com"}, "enabled": true, "tls_min": "1.2", "security_headers": "basic",
	})
	return err
}

var (
	demoPaths   = []string{"/", "/login", "/dashboard", "/api/status", "/files", "/search", "/assets/app.js", "/assets/style.css", "/favicon.ico", "/settings"}
	demoClients = []struct {
		client, ua string
		bot        bool
	}{
		{"Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36", false},
		{"Firefox", "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", false},
		{"Safari", "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15", false},
		{"Nextcloud-Client", "Mozilla/5.0 (Windows) mirall/3.15.0", false},
		{"Uptime-Monitor", "PK95-Uptime/1.0", false},
		{"Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", true},
		{"curl", "curl/8.11.0", true},
	}
	demoCountries = []string{"DE", "DE", "DE", "DE", "AT", "CH", "NL", "US", "FR", "GB", "PL", "SE"}
)

// seedDemoRequests: Zugriffe der letzten 31 Tage mit Tagesgang, direkt in die Datenbank.
func seedDemoRequests(s *demoSeed) error {
	tx, err := s.app.db.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO requests(ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer,is_page)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	total := 0
	for _, h := range demoHosts {
		total += h.weight
	}
	r := s.rnd
	start := s.now.Add(-31 * 24 * time.Hour).Truncate(time.Hour)
	for t := start; t.Before(s.now); t = t.Add(time.Hour) {
		// Tagesgang: nachts wenig, tagsüber viel.
		load := 6
		if h := t.Hour(); h >= 7 && h <= 20 {
			load = 40 + r.Intn(20)
		}
		for i := 0; i < load; i++ {
			ts := t.Add(time.Duration(r.Int63n(int64(time.Hour))))
			if ts.After(s.now) {
				continue
			}
			pick := r.Intn(total)
			host := demoHosts[0]
			for _, h := range demoHosts {
				if pick < h.weight {
					host = h
					break
				}
				pick -= h.weight
			}
			c := demoClients[r.Intn(len(demoClients))]
			country := demoCountries[r.Intn(len(demoCountries))]
			ip := fmt.Sprintf("203.0.113.%d", 1+r.Intn(250))
			switch {
			case country == "DE" && r.Intn(3) == 0:
				ip, country = fmt.Sprintf("192.0.2.%d", 100+r.Intn(50)), "LAN"
			case r.Intn(2) == 0:
				ip = fmt.Sprintf("198.51.100.%d", 1+r.Intn(250))
			}
			path := demoPaths[r.Intn(len(demoPaths))]
			status := 200
			switch n := r.Intn(100); {
			case n < 6:
				status = 304
			case n < 9:
				status = 302
			case n < 15:
				status = 404
			case n < 16:
				status = 403
			case n == 16 && r.Intn(4) == 0:
				status = 502
			}
			proto := "HTTP/2.0"
			switch {
			case c.bot:
				proto = "HTTP/1.1"
			case r.Intn(4) == 0:
				proto = "HTTP/3.0"
			}
			referer := ""
			if r.Intn(3) == 0 {
				referer = "https://" + host.domain + "/"
			}
			isPage := status == 200 && (path == "/" || path == "/dashboard" || path == "/files" || path == "/search" || path == "/settings")
			bytesOut := 800 + r.Intn(60000)
			if r.Intn(50) == 0 {
				bytesOut = 2_000_000 + r.Intn(40_000_000)
			}
			if _, err := stmt.Exec(ts.UnixMilli(), host.domain, "GET", path, proto, status, bytesOut, 200+r.Intn(2000),
				2+r.ExpFloat64()*60, ip, country, c.client, c.bot, c.ua, referer, isPage); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// seedDemoHealth: Prüfungen der letzten 7 Tage, media.example.com mit einem kurzen Ausfall.
func seedDemoHealth(s *demoSeed) error {
	domains := make([]string, 0, len(s.hostIDs))
	for d := range s.hostIDs {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		id := s.hostIDs[domain]
		outage := domain == "media.example.com"
		for m := 7 * 24 * 60; m >= 0; m -= 10 {
			ok := !(outage && m > 90 && m < 150)
			status := 200
			if !ok {
				status = 0
			}
			if err := s.exec(`INSERT INTO health_checks(host_id,ts,ok,status,latency_ms) VALUES(?,?,?,?,?)`,
				id, s.ms(time.Duration(m)*time.Minute), ok, status, 3+s.rnd.Float64()*40); err != nil {
				return err
			}
		}
		if outage {
			if err := s.exec(`INSERT INTO health_events(host_id,ts,up,detail) VALUES(?,?,0,?),(?,?,1,'')`,
				id, s.ms(150*time.Minute), "Verbindung abgelehnt", id, s.ms(90*time.Minute)); err != nil {
				return err
			}
		}
		if err := s.exec(`INSERT INTO health_state(host_id,up,since,fails,last_ts,status,latency_ms,error) VALUES(?,1,?,0,?,200,?,'')`,
			id, s.ms(90*time.Minute), s.ms(time.Minute), 4+s.rnd.Float64()*20); err != nil {
			return err
		}
	}
	return nil
}

func init() {
	demoSeeders = append(demoSeeders, seedDemoStreams)
}

// seedDemoStreams: zwei Weiterleitungen ohne Domain, Ziele in 192.0.2.0/24. Ports über 40000,
// damit der Demo-Rechner sie öffnen darf.
func seedDemoStreams(s *demoSeed) error {
	if _, err := s.post("/api/streams", map[string]any{"name": "Minecraft", "protocol": "tcp", "listen_port": 45565,
		"target_host": "192.0.2.70", "target_port": 25565, "access_mode": "public", "enabled": true, "notes": "Server im Keller"}); err != nil {
		return err
	}
	_, err := s.post("/api/streams", map[string]any{"name": "SSH Backup", "protocol": "tcp", "listen_port": 42222,
		"target_host": "192.0.2.20", "target_port": 22, "access_mode": "custom", "ip_allow": []string{"198.51.100.0/24"}, "enabled": false})
	return err
}
