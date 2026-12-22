// pk95proxy: Verwaltungsoberfläche und Zugriffsstatistik für Caddy.
package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

type Config struct {
	Listen      string
	DataDir     string
	AccessLog   string
	CaddyAdmin  string
	CaddyConfig string
	TLSProbe    string
	TelegramAPI string
	AgentDir    string
	// WAF: Regelwerk und Plugins im Image, Protokoll von Coraza (Standard: neben dem Access-Log).
	WafDir string
	WafLog string
}

type App struct {
	cfg     Config
	core    CoreConfig
	db      *DB
	caddy   *CaddyClient
	geo     *Geo
	limiter *loginLimiter
	// Passkeys der Oberfläche (PK95_UI_URL), nur ohne Core.
	passkeys *passkeyService
	// demo: Demo-Modus (PK95_DEMO): Beispieldaten, nichts nach außen, einige Aktionen gesperrt.
	demo bool
	// healthProbe ersetzt im Demo-Modus die echte Prüfung der Upstreams.
	healthProbe func(ctx context.Context, h Host) HealthResult
	cache       *statsCache
	checks      *hostChecker
	// Stößt nach einer Änderung sofort eine Health-Prüfung an.
	healthKick chan struct{}

	telegramAPI string
	osvAPI      string
	// Caddy-Binary und ihre eingebundenen Pakete für die Schwachstellenprüfung.
	caddyBinary  string
	caddyDeps    string
	notifyMu     sync.Mutex
	notifyStatus map[string]*channelStatus
	guard        guardState
	blocklists   blocklistRuntime
	// Stößt nach einer Änderung sofort einen Abgleich an.
	blocklistKick chan struct{}
	blocklistHTTP *http.Client
	// dbMaxBytes: upper limit for the database, see enforceDBLimit.
	dbMaxBytes int64
	// geoHTTP caches the country networks for plain HTTP hosts (geoHTTPRanges).
	geoHTTP struct {
		mu     sync.Mutex
		key    string
		ranges []string
	}
	lookupHost func(ctx context.Context, host string) ([]string, error)
	statusKick chan struct{}
	waf        wafRuntime
	wafStats   wafStatsState
	wafBypass  wafBypassState
	// Nur für Tests: fängt WAF-Ereignisse ab, statt sie auszuliefern.
	wafEventHook func(notifyMessage)

	// applyMu serialisiert Änderungen an Hosts und Einstellungen, damit
	// Datenbank und Caddy-Konfiguration nicht auseinanderlaufen.
	applyMu sync.Mutex
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "paths" {
		// Für den Container-Start: welche Verzeichnisse gelten (neue oder die bisherigen).
		fmt.Printf("DATA=%s\nAGENT=%s\n", defaultDataDir, defaultAgentDir)
		// DEMO=1 nur im Demo-Modus (PK95_DEMO ohne Core): Der Container legt dann nichts im Datenvolume an.
		if demoMode() {
			fmt.Println("DEMO=1")
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		runAgent(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "certexport" {
		runCertExport(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "auth" {
		runAuthService(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "container" {
		runContainer(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "export" {
		runExport(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "import" {
		runImport(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "demo" {
		runDemo(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "streams" {
		runStreams(os.Args[2:])
		return
	}
	var cfg Config
	flag.StringVar(&cfg.Listen, "listen", "0.0.0.0:8080", "Adresse der Web-Oberfläche")
	flag.StringVar(&cfg.DataDir, "data", defaultDataDir, "Datenverzeichnis")
	flag.StringVar(&cfg.AccessLog, "access-log", "/var/log/caddy/access.log", "Pfad des Caddy-Access-Logs")
	flag.StringVar(&cfg.CaddyAdmin, "caddy-admin", "http://localhost:2019", "Adresse der Caddy-Admin-API")
	flag.StringVar(&cfg.CaddyConfig, "caddy-config", "", "Pfad der von Caddy geladenen Konfiguration (Standard: <data>/caddy/caddy.json)")
	flag.StringVar(&cfg.TLSProbe, "tls-probe", "127.0.0.1:443", "Adresse für die Zertifikatsprüfung")
	flag.StringVar(&cfg.TelegramAPI, "telegram-api", "https://api.telegram.org", "Adresse der Telegram-API")
	flag.StringVar(&cfg.AgentDir, "agent-dir", defaultAgentDir, "Verzeichnis des Update-Agenten")
	flag.StringVar(&cfg.WafDir, "waf-dir", defaultWafDir, "Regelwerk der WAF (nur im Container-Image)")
	flag.Parse()
	// PK95_DEMO (ohne Core): Demo mit Beispieldaten in einem temporären Verzeichnis statt des Panels.
	if demoMode() {
		runDemo([]string{"-listen", cfg.Listen})
		return
	}
	if cfg.CaddyConfig == "" {
		cfg.CaddyConfig = filepath.Join(cfg.DataDir, "caddy", "caddy.json")
	}

	app := newApp(cfg)
	defer app.db.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go app.syncCaddyLoop(ctx)
	go app.runIngest(ctx)
	go app.runStatsRollup(ctx)
	go app.runWafIngest(ctx)
	app.checkWafRuleset()
	go app.runGuard(ctx)
	go app.runBlocklists(ctx)
	go app.runStatusPages(ctx)
	go app.runCertWatch(ctx)
	go app.runStreamPublisher(ctx)
	go app.runMaintenance(ctx)
	go app.runHealthChecks(ctx)
	go app.runNotifier(ctx)
	go app.runVulnChecks(ctx)
	go app.runComponentChecks(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("pk95proxy lauscht auf %s", cfg.Listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// newApp öffnet Datenbank und Länder-Datenbank, führt die Migrationen aus und legt beim ersten
// Start das Admin-Konto an (auch für den Demo-Modus).
func newApp(cfg Config) *App {
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		log.Fatalf("Datenverzeichnis: %v", err)
	}
	if err := renameLegacyDB(cfg.DataDir); err != nil {
		log.Fatalf("Datenbank: %v", err)
	}
	db, err := OpenDB(filepath.Join(cfg.DataDir, dbFileName))
	if err != nil {
		log.Fatalf("Datenbank: %v", err)
	}
	if err := migrateHostAccess(db.sql); err != nil {
		log.Fatalf("Datenbank: %v", err)
	}
	if err := migrateHostPasswords(db.sql); err != nil {
		log.Fatalf("Datenbank: %v", err)
	}
	if err := migrateInternalNetworks(db.sql); err != nil {
		log.Fatalf("Datenbank: %v", err)
	}

	app := &App{
		cfg:           cfg,
		core:          coreFromEnv(),
		db:            db,
		caddy:         NewCaddyClient(cfg.CaddyAdmin),
		geo:           OpenGeo(filepath.Join(cfg.DataDir, "geoip.mmdb")),
		limiter:       newLoginLimiter(),
		cache:         newStatsCache(),
		healthKick:    make(chan struct{}, 1),
		statusKick:    make(chan struct{}, 1),
		blocklistKick: make(chan struct{}, 1),
		dbMaxBytes:    dbMaxBytes(),
		telegramAPI:   strings.TrimRight(cfg.TelegramAPI, "/"),
		osvAPI:        "https://api.osv.dev",
		caddyBinary:   defaultCaddyBinary,
		caddyDeps:     defaultCaddyDeps,
	}
	app.checks = newHostChecker(cfg.TLSProbe)
	pk, err := newPasskeyService(os.Getenv(passkeyUIURLEnv))
	if err != nil {
		log.Printf("Passkeys aus: %v", err)
	}
	app.passkeys = pk

	if err := app.ensureAdmin(); err != nil {
		log.Fatalf("Admin-Konto: %v", err)
	}
	return app
}

// syncCaddyLoop überträgt die Konfiguration, sobald Caddy erreichbar ist, und
// prüft danach regelmäßig, ob Caddy neu gestartet wurde und sie noch aktuell ist.
func (a *App) syncCaddyLoop(ctx context.Context) {
	synced := false
	for {
		if !synced {
			if err := a.syncCaddy(); err != nil {
				log.Printf("Caddy noch nicht synchronisiert: %v", err)
			} else {
				log.Printf("Caddy-Konfiguration übertragen")
				synced = true
			}
		} else if !a.caddy.Healthy(ctx) {
			synced = false
		}
		wait := 30 * time.Second
		if !synced {
			wait = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (a *App) syncCaddy() error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return err
	}
	settings, err := a.caddySettings(a.db.sql)
	if err != nil {
		return err
	}
	return a.pushConfig(hosts, settings)
}

func (a *App) pushConfig(hosts []Host, settings Settings) error {
	// Bei einem Fehler der WAF läuft nur der betroffene Host ohne sie weiter.
	raw, err := a.loadWithWafFallback(hosts, settings)
	if err != nil {
		return err
	}
	return writeFileAtomic(a.cfg.CaddyConfig, raw, 0o640)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
