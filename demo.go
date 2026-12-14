// Demo-Modus (PK95_DEMO=1, siehe demo_mode.go), auch für Entwicklung und Screenshots:
//
//	pk95proxy demo [-listen 127.0.0.1:8095] [-data <verzeichnis>]
//
// Startet das Panel mit einem neuen temporären Datenverzeichnis, einem nachgeahmten Caddy (nimmt
// jede Konfiguration an) und den Beispieldaten der Muster GmbH wie in der Demo von PK95 Core
// (ProxyDemo.php in v1.39.0). Anmeldung: demo / pk95-demo-2026. Nichts davon geht ins Netz.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const demoPassword = "pk95-demo-2026"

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

	// Bei jedem Start frisch und nie im Datenvolume.
	dir := *dataDir
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "pk95-proxy-demo-"); err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(dir)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := startDemo(ctx, dir, *listen)
	if err != nil {
		log.Fatalf("Demo-Daten: %v", err)
	}
	defer app.db.Close()

	srv := &http.Server{Addr: app.cfg.Listen, Handler: app.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("Demo: http://%s  Anmeldung: %s / %s  Daten: %s", app.cfg.Listen, demoUser, demoPassword, dir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// startDemo legt die Demo in dir an und startet die Hintergrunddienste wie im Betrieb, gegen
// Attrappen: Caddy im Prozess, Prüfung der Upstreams aus demoProbe, Zugriffe aus dem Generator.
// Ohne Downloads (Blocklisten, Schwachstellen, Komponenten, Regelwerk der WAF).
func startDemo(ctx context.Context, dir, listen string) (*App, error) {
	guardOn()
	app := newDemoApp(dir, listen)
	now := time.Now()
	if err := seedDemo(app, now); err != nil {
		app.db.Close()
		return nil, err
	}
	g := newDemoTraffic(now, time.Local)
	if err := seedDemoTraffic(ctx, app, g, now); err != nil {
		app.db.Close()
		return nil, err
	}
	go func() {
		// Ältere Tage zuerst verdichten, danach wie im Betrieb weiter.
		if err := backfillDemoStats(ctx, app, g, now); err != nil && ctx.Err() == nil {
			log.Printf("Demo-Statistik: %v", err)
		}
		app.runStatsRollup(ctx)
	}()
	go runDemoTraffic(ctx, app, g, now)
	go app.runIngest(ctx)
	go app.syncCaddyLoop(ctx)
	go app.runGuard(ctx)
	go app.runStatusPages(ctx)
	go app.runCertWatch(ctx)
	go app.runStreamPublisher(ctx)
	go app.runMaintenance(ctx)
	go app.runHealthChecks(ctx)
	go app.runNotifier(ctx)
	go runDemoStreamReport(ctx, app)
	go runDemoAgent(ctx, app)
	return app, nil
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
	_ = os.WriteFile(filepath.Join(wafDir, "versions.json"), []byte(`{"caddy":"v2.11.4","coraza":"v2.6.2","crs":"4.25.0"}`+"\n"), 0o640)
	cfg := Config{
		Listen: listen, DataDir: dir, AccessLog: filepath.Join(dir, "access.log"),
		CaddyAdmin: demoCaddy(), CaddyConfig: filepath.Join(dir, "caddy", "caddy.json"),
		// Ziele ohne Antwort: Zertifikatsprüfung und Telegram scheitern sofort, statt ins Netz zu gehen.
		TLSProbe: "127.0.0.1:1", TelegramAPI: "http://127.0.0.1:1",
		AgentDir: agentDir, WafDir: wafDir, WafLog: filepath.Join(dir, "waf.log"),
	}
	app := newApp(cfg)
	app.demo = true
	app.osvAPI = "http://127.0.0.1:1"
	// Keine Passkeys: Die Liste bleibt leer, Hinzufügen ist gesperrt (demo_mode.go).
	app.passkeys = nil
	app.healthProbe = func(_ context.Context, h Host) HealthResult { return demoProbe(h, time.Now()) }
	// Länder der Generator-Adressen ohne GeoIP-Datenbank.
	app.geo = &Geo{cache: map[string]string{}, fixed: demoCountries()}
	return app
}

// runDemoStreamReport hält den Stand der Streams aktuell (sonst gilt der Dienst nach 30 s als aus).
func runDemoStreamReport(ctx context.Context, a *App) {
	for {
		if err := writeDemoStreamReport(a, time.Now()); err != nil && ctx.Err() == nil {
			log.Printf("Demo-Streams: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// runDemoAgent spielt den Update-Agenten: Ein Auftrag aus Wartung wird als Lauf ohne Änderung
// verbucht, ohne das System anzufassen.
func runDemoAgent(ctx context.Context, a *App) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
		raw, err := os.ReadFile(a.requestPath())
		if err != nil {
			continue
		}
		_ = os.Remove(a.requestPath())
		path := filepath.Join(a.cfg.AgentDir, "status.json")
		var st AgentStatus
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &st)
		}
		now := time.Now().UnixMilli()
		run := AgentRun{ID: now, Started: now - 3_000, Finished: now, Action: strings.TrimSpace(string(raw)), Trigger: triggerManual,
			OK: true, Changes: []Upgrade{}, Log: "Demo: nichts geändert, keine Verbindung nach außen."}
		if run.Action == actionCheck {
			st.CheckedAt = now
		}
		st.Runs = append([]AgentRun{run}, st.Runs...)
		if err := writeSecurityDemoJSON(path, st); err != nil {
			log.Printf("Demo-Agent: %v", err)
		}
	}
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

func seedDemo(app *App, now time.Time) error {
	// Statt des Admin-Kontos mit Startpasswort nur die Anmeldung der Demo.
	hash, err := bcrypt.GenerateFromPassword([]byte(demoPassword), bcrypt.MinCost)
	if err != nil {
		return err
	}
	if _, err := app.db.sql.Exec(`DELETE FROM users`); err != nil {
		return err
	}
	if _, err := app.db.sql.Exec(`INSERT INTO users(username,pw_hash) VALUES(?,?)`, demoUser, string(hash)); err != nil {
		return err
	}
	_ = os.Remove(app.initialPasswordPath())
	token, err := randomToken()
	if err != nil {
		return err
	}
	if _, err := app.db.sql.Exec(`INSERT INTO sessions(token_hash,username,expires) VALUES(?,?,?)`,
		hashToken(token), demoUser, now.Add(time.Hour).Unix()); err != nil {
		return err
	}
	s := &demoSeed{app: app, handler: app.routes(), token: token, now: now,
		rnd: rand.New(rand.NewSource(95)), hostIDs: map[string]int64{}}
	steps := append([]func(*demoSeed) error{seedDemoHosts, seedDemoHealth}, demoSeeders...)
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

// demoHost: ein Host der Muster GmbH wie im Demo von PK95 Core (ProxyDemo::HOSTS).
type demoHost struct {
	id                   int64
	domain               string
	kind, scheme, target string
	port                 int
	waf                  string // Modus der Web-Firewall
	wafInherit           bool   // übernimmt die zentralen Einstellungen
	skipVerify           bool
	hostHeader           bool // upstream_host_header
	secHeaders, tlsMin   string
	accessList           int64
	redirect             string
	redirectCode         int
	disabled             bool
	notes                string
	createdDays          int     // angelegt vor so vielen Tagen
	latency              float64 // Antwortzeit des Ziels in ms
	certDays             int     // Zertifikat läuft in so vielen Tagen ab
	weight               int     // Besucher an einem Werktag
}

// demoHosts: ids 1–11 in dieser Reihenfolge, Ziele im LAN der Muster GmbH (192.168.10.0/24).
var demoHosts = []demoHost{
	{id: 1, domain: "nextcloud.muster.example", kind: kindProxy, scheme: "https", target: "192.168.10.51", port: 443, waf: wafModeBlock, wafInherit: true,
		skipVerify: true, secHeaders: secHeadersStrict, notes: "Automatisch: Nextcloud (nextcloud)", createdDays: 58, latency: 38, certDays: 89, weight: 26},
	{id: 2, domain: "vault.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.52", port: 80, waf: wafModeBlock, wafInherit: true,
		secHeaders: secHeadersStrict, tlsMin: tlsMin13, notes: "Automatisch: Vaultwarden (vaultwarden)", createdDays: 57, latency: 6, certDays: 64, weight: 19},
	{id: 3, domain: "git.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.53", port: 3000, waf: wafModeDetect,
		notes: "Automatisch: Gitea (gitea)", createdDays: 41, latency: 14, certDays: 47, weight: 9},
	{id: 4, domain: "wiki.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.54", port: 80, waf: wafModeBlock, wafInherit: true,
		notes: "Automatisch: BookStack (bookstack)", createdDays: 40, latency: 22, certDays: 8, weight: 22},
	{id: 5, domain: "paperless.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.55", port: 8000, waf: wafModeDetect, wafInherit: true,
		accessList: 3, notes: "Automatisch: Paperless-ngx (paperless)", createdDays: 1, latency: 31, certDays: 89, weight: 8},
	{id: 6, domain: "status.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.5", port: 3002, waf: wafModeBlock, wafInherit: true,
		notes: "Statusseiten von PK95 Uptime", createdDays: 55, latency: 4, certDays: 71, weight: 34},
	{id: 7, domain: "home.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.60", port: 8123, waf: wafModeDetect, wafInherit: true,
		hostHeader: true, notes: "Home Assistant (Haustechnik)", createdDays: 33, latency: 11, certDays: 53, weight: 5},
	{id: 8, domain: "cloud.muster.example", kind: kindRedirect, waf: wafModeOff, wafInherit: true,
		redirect: "https://nextcloud.muster.example", redirectCode: 301, notes: "Alte Adresse aus dem Briefkopf", createdDays: 58, certDays: 76, weight: 4},
	{id: 9, domain: "nas.muster.example", kind: kindProxy, scheme: "https", target: "192.168.10.20", port: 5001, waf: wafModeOff, wafInherit: true,
		skipVerify: true, accessList: 1, notes: "Synology DSM, nur im Büro und per VPN", createdDays: 50, latency: 19, certDays: 38, weight: 3},
	{id: 10, domain: "shop.muster.example", kind: kindDead, waf: wafModeOff, wafInherit: true,
		notes: "Domain reserviert, noch kein Shop", createdDays: 21, certDays: 69, weight: 7},
	{id: 11, domain: "crm.muster.example", kind: kindProxy, scheme: "http", target: "192.168.10.56", port: 80, waf: wafModeDetect, wafInherit: true,
		disabled: true, accessList: 2, notes: "Testinstallation, noch nicht freigegeben", createdDays: 6, certDays: 84},
}

// demoHostByDomain: der Demo-Host zur ersten Domain, nil für Hosts, die erst im Demo angelegt wurden.
func demoHostByDomain(domain string) *demoHost {
	for i := range demoHosts {
		if demoHosts[i].domain == domain {
			return &demoHosts[i]
		}
	}
	return nil
}

// seedDemoHosts legt zuerst die Zugriffslisten an (Hosts verweisen auf ids 1–3), dann die Hosts
// über die API und setzt danach ihr Alter wie im Demo von PK95 Core.
func seedDemoHosts(s *demoSeed) error {
	if err := seedDemoAccessLists(s); err != nil {
		return err
	}
	for _, h := range demoHosts {
		secHeaders, tlsMin := h.secHeaders, h.tlsMin
		if secHeaders == "" {
			secHeaders = secHeadersBasic
		}
		if tlsMin == "" {
			tlsMin = tlsMin12
		}
		body := map[string]any{
			"kind": h.kind, "domains": []string{h.domain}, "enabled": !h.disabled, "notes": h.notes,
			"security_headers": secHeaders, "tls_min": tlsMin, "hsts": h.kind == kindProxy, "block_exploits": true,
			"access_list_id": h.accessList,
		}
		switch h.kind {
		case kindProxy:
			body["scheme"], body["upstream_host"], body["upstream_port"] = h.scheme, h.target, h.port
			body["skip_verify"], body["upstream_host_header"] = h.skipVerify, h.hostHeader
		case kindRedirect:
			body["redirect_url"], body["redirect_code"], body["redirect_keep_path"] = h.redirect, h.redirectCode, true
		}
		id, err := s.post("/api/hosts", body)
		if err != nil {
			return err
		}
		if id != h.id {
			return fmt.Errorf("Demo-Host %s bekam id %d statt %d", h.domain, id, h.id)
		}
		s.hostIDs[h.domain] = id
		// Unix-Sekunden wie in der Tabelle hosts.
		created := s.now.Add(-time.Duration(h.createdDays)*24*time.Hour - time.Duration(h.id)*time.Hour)
		updated := created.Add(time.Duration(h.id%3) * 24 * time.Hour)
		if err := s.exec(`UPDATE hosts SET created_at=?, updated_at=? WHERE id=?`, created.Unix(), updated.Unix(), id); err != nil {
			return err
		}
	}
	return nil
}

// demoHealthDays: so weit reicht der Verlauf der Prüfungen zurück (Verfügbarkeit über 30 Tage).
const demoHealthDays = 30

// demoHealthOutage: ein vergangener Ausfall, Beginn und Ende als Abstand vor s.now. eventID ist die id
// des Ereignisses „ausgefallen“, „wieder erreichbar“ bekommt die nächste.
type demoHealthOutage struct {
	hostID   int64
	from, to time.Duration
	status   int
	detail   string
	eventID  int64
}

// demoHealthOutages wie im Demo von PK95 Core; Paperless-ngx fiel vor etwa 6 Stunden 4 Minuten lang aus.
var demoHealthOutages = []demoHealthOutage{
	{1, 23*24*time.Hour + 42*time.Minute, 23*24*time.Hour + 30*time.Minute, 503, "HTTP 503", 11},
	{7, 9*24*time.Hour + 98*time.Minute, 9*24*time.Hour + 60*time.Minute, 0, "Verbindung abgelehnt", 13},
	{3, 4*24*time.Hour + 132*time.Minute, 4*24*time.Hour + 120*time.Minute, 0, "Zeitüberschreitung nach 5 s", 15},
	{5, 6*time.Hour + 4*time.Minute, 6 * time.Hour, 0, "Verbindung abgelehnt", 17},
}

// demoLatency: Antwortzeit des Ziels zur Minute von now, stabil je Minute (wie hash01 in PK95 Core).
func demoLatency(id int64, base float64, now time.Time) float64 {
	key := "lat" + strconv.FormatInt(id, 10) + strconv.FormatInt(now.UnixMilli()/60_000, 10)
	return base + float64(crc32.ChecksumIEEE([]byte(key)))/4294967295*base*0.4
}

// demoProbe ist das Ergebnis einer nachgeahmten Prüfung von h zum Zeitpunkt now: Die Ziele der Muster
// GmbH sind erreichbar und antworten so schnell wie im Demo von PK95 Core. Hosts, die erst im Demo
// angelegt wurden, antworten wie ein durchschnittlicher Dienst.
func demoProbe(h Host, now time.Time) HealthResult {
	id, base := h.ID, 15.0
	if len(h.Domains) > 0 {
		if d := demoHostByDomain(h.Domains[0]); d != nil && d.kind == kindProxy && d.latency > 0 {
			id, base = d.id, d.latency
		}
	}
	return HealthResult{OK: true, Status: http.StatusOK, LatencyMS: demoLatency(id, base, now)}
}

// seedDemoHealth: eine Prüfung pro Minute über demoHealthDays für jeden aktiven Reverse Proxy, mit den
// Ausfällen aus demoHealthOutages und den Ereignissen dazu (ids 11–18).
func seedDemoHealth(s *demoSeed) error {
	tx, err := s.app.db.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO health_checks(host_id,ts,ok,status,latency_ms) VALUES(?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range demoHosts {
		if h.kind != kindProxy || h.disabled {
			continue
		}
		id := s.hostIDs[h.domain]
		// Die letzte Prüfung liegt je Host ein paar Sekunden zurück.
		last := s.now.Add(-time.Duration(7+4*h.id) * time.Second)
		for m := 0; m < demoHealthDays*24*60; m++ {
			ts := last.Add(-time.Duration(m) * time.Minute)
			ok, status, latency := true, http.StatusOK, h.latency*(1+0.2*s.rnd.Float64())
			for _, o := range demoHealthOutages {
				if o.hostID == h.id && !ts.Before(s.now.Add(-o.from)) && ts.Before(s.now.Add(-o.to)) {
					ok, status, latency = false, o.status, 0
					if status != 0 {
						latency = h.latency
					}
				}
			}
			if _, err := stmt.Exec(id, ts.UnixMilli(), ok, status, latency); err != nil {
				return err
			}
		}
		since := s.now.Add(-time.Duration(h.createdDays-1) * 24 * time.Hour)
		for _, o := range demoHealthOutages {
			if o.hostID == h.id && o.to < 24*time.Hour {
				since = s.now.Add(-o.to)
			}
		}
		if _, err := tx.Exec(`INSERT INTO health_state(host_id,up,since,fails,last_ts,status,latency_ms,error) VALUES(?,1,?,0,?,200,?,'')`,
			id, since.UnixMilli(), last.UnixMilli(), demoLatency(h.id, h.latency, last)); err != nil {
			return err
		}
	}
	for _, o := range demoHealthOutages {
		id := s.hostIDs[demoHosts[o.hostID-1].domain]
		if _, err := tx.Exec(`INSERT INTO health_events(id,host_id,ts,up,detail) VALUES(?,?,?,0,?),(?,?,?,1,?)`,
			o.eventID, id, s.ms(o.from), o.detail, o.eventID+1, id, s.ms(o.to), "HTTP 200"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func init() {
	demoSeeders = append(demoSeeders, seedDemoStreams)
}

// demoStreams: die Weiterleitungen ohne Domain (ids 1–4), mit Zählern, wie der Stream-Dienst sie meldet.
var demoStreams = []struct {
	Stream
	status *streamStatus
}{
	{Stream{ID: 1, Name: "Gitea SSH", Protocol: protoTCP, ListenPort: 2222, TargetHost: "192.168.10.53", TargetPort: 22,
		AccessMode: accessPublic, Enabled: true, Notes: "git clone und push über SSH"},
		&streamStatus{Active: 1, Total: 412, BytesIn: 38_400_000, BytesOut: 912_000_000}},
	{Stream{ID: 2, Name: "Nextcloud Talk (TURN)", Protocol: protoBoth, ListenPort: 3478, TargetHost: "192.168.10.51", TargetPort: 3478,
		AccessMode: accessPublic, Enabled: true, Notes: "Videokonferenzen mit Kunden"},
		&streamStatus{Active: 2, Total: 186, BytesIn: 2_810_000_000, BytesOut: 3_040_000_000}},
	{Stream{ID: 3, Name: "Fernwartung Buchhaltung", Protocol: protoTCP, ListenPort: 3390, TargetHost: "192.168.10.111", TargetPort: 3389,
		AccessMode: accessCustom, IPAllow: []string{"192.0.2.77"}, Enabled: true, Notes: "Nur die feste IP des Steuerbüros"},
		&streamStatus{Total: 9, Denied: 143, BytesIn: 61_000_000, BytesOut: 742_000_000}},
	{Stream{ID: 4, Name: "Syslog NAS", Protocol: protoUDP, ListenPort: 5514, TargetHost: "192.168.10.20", TargetPort: 514,
		AccessMode: accessInternal, Enabled: false, Notes: "Nur bei der Fehlersuche einschalten"}, nil},
}

// Wer die Streams nutzt: Mitarbeiter unterwegs (für SSH und TURN) und Scanner (an der Fernwartung abgewiesen).
var (
	demoStreamRemote   = []string{"198.51.100.41", "198.51.100.57", "198.51.100.63", "198.51.100.78", "198.51.100.85", "198.51.100.92", "2001:db8:7a3c:4e00::1f", "198.51.100.117"}
	demoStreamScanners = []struct{ ip, country string }{
		{"203.0.113.9", "VN"}, {"203.0.113.17", "US"}, {"203.0.113.28", "NL"}, {"203.0.113.41", "BR"}, {"203.0.113.53", "IN"},
		{"203.0.113.66", "US"}, {"203.0.113.77", "NL"}, {"203.0.113.88", "FR"}, {"203.0.113.102", "GB"}, {"203.0.113.119", "UA"},
		{"203.0.113.150", "SG"}, {"203.0.113.212", "BR"}, {"192.0.2.188", "US"}, {"192.0.2.41", "IN"},
	}
)

// seedDemoStreams legt die Streams über die API an und schreibt den Status des Stream-Dienstes.
func seedDemoStreams(s *demoSeed) error {
	for _, d := range demoStreams {
		id, err := s.post("/api/streams", d.Stream)
		if err != nil {
			return err
		}
		if id != d.ID {
			return fmt.Errorf("Demo-Stream %s bekam id %d statt %d", d.Name, id, d.ID)
		}
	}
	return writeDemoStreamReport(s.app, s.now)
}

// writeDemoStreamReport schreibt den Status, den sonst der Stream-Dienst meldet: Zähler und die letzten
// 22 Verbindungen, stabil je 10 Minuten. Die Seite wertet ihn nur 30 Sekunden lang als aktuell; wer
// ihn länger zeigen will, ruft das regelmäßig auf.
func writeDemoStreamReport(a *App, now time.Time) error {
	rep := streamReport{UpdatedAt: now.UnixMilli(), Streams: map[string]streamStatus{}, Recent: []streamEvent{}}
	for _, d := range demoStreams {
		if d.status != nil {
			rep.Streams[strconv.FormatInt(d.ID, 10)] = *d.status
		}
	}
	r := rand.New(rand.NewSource(now.UnixMilli() / 600_000))
	between := func(lo, hi int) int64 { return int64(lo + r.Intn(hi-lo+1)) }
	ago := 40 * time.Second
	for i := 0; i < 22; i++ {
		pick := 1 + r.Intn(10)
		d := demoStreams[2].Stream
		proto := protoTCP
		switch {
		case pick <= 5:
			d = demoStreams[0].Stream
		case pick <= 7:
			d, proto = demoStreams[1].Stream, protoUDP
		}
		e := streamEvent{TS: now.Add(-ago).UnixMilli(), StreamID: d.ID, Name: d.Name, Protocol: proto, Country: "DE"}
		switch {
		case d.ID == 3 && pick < 10:
			sc := demoStreamScanners[r.Intn(len(demoStreamScanners))]
			e.IP, e.Country, e.Denied = sc.ip, sc.country, "nicht freigegeben"
		case d.ID == 3:
			e.IP, e.Seconds = "192.0.2.77", between(900, 5400)
		case d.ID == 2:
			e.IP, e.Seconds = demoStreamRemote[r.Intn(len(demoStreamRemote))], between(600, 3900)
		default:
			e.IP, e.Seconds = demoStreamRemote[r.Intn(len(demoStreamRemote))], between(2, 40)
		}
		if e.Denied == "" {
			in, out := between(4000, 900_000), between(9000, 4_000_000)
			if d.ID != 1 {
				in, out = in*40, out*30
			}
			e.BytesIn, e.BytesOut = in, out
		}
		rep.Recent = append(rep.Recent, e)
		ago += time.Duration(between(240, 2600)) * time.Second
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.streamDir(), 0o750); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(a.streamDir(), streamStatusName), raw, 0o600)
}
