// Container-Betrieb (PK95 Core): "pk95proxy container" ersetzt systemd. Er startet Caddy, Panel,
// Streams, Anmelde- und Exportdienst mit denselben Benutzern wie die systemd-Units und startet sie
// nach einem Absturz neu. Die Path-Units (Aufträge an den Agenten) und Timer bildet er nach.
package main

import (
	"bufio"
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	containerBinary = "/usr/local/bin/pk95proxy"
	// Das Panel lauscht im Host-Netz des LXC: 8080 belegt dort PK95 Core.
	containerListen = "0.0.0.0:8090"
	// GeoIP: DB-IP veröffentlicht monatlich, ein Fehlschlag wird erst nach einer Pause wiederholt.
	geoipMaxAge     = 32 * 24 * time.Hour
	geoipRetryAfter = 6 * time.Hour
)

// envScope sagt, welche Variablen des Containers ein Kindprozess erbt.
type envScope int

const (
	// envPlain: alles außer Core-URL und Core-Token (Streams, Anmeldung, Export, Agent).
	envPlain envScope = iota
	// envPanel: alles, auch Core-URL und Core-Token. Nur das Panel spricht mit Core.
	envPanel
	// envCaddy: ohne PK95_-, PK95PROXY_- und die früheren PROXYPANEL_-Variablen. Caddy braucht
	// keine davon.
	envCaddy
)

// childEnv baut die Umgebung eines Kindprozesses aus base (os.Environ()) und extra.
func childEnv(base []string, scope envScope, extra ...string) []string {
	env := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case scope == envCaddy && (strings.HasPrefix(name, "PK95_") || strings.HasPrefix(name, envPrefix) || strings.HasPrefix(name, legacyEnvPrefix)):
			continue
		case scope != envPanel && (name == "PK95_CORE_TOKEN" || name == "PK95_CORE_URL"):
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// service ist ein dauerhaft laufender Prozess (wie Type=simple mit Restart=always).
type service struct {
	name     string
	user     string
	args     []string
	scope    envScope
	env      []string
	bindLow  bool // CAP_NET_BIND_SERVICE (Ports unter 1024)
	groups   bool // Zusatzgruppen aus /etc/group (wie SupplementaryGroups=)
	mu       sync.Mutex
	cmd      *exec.Cmd
	restarts chan struct{}
}

func containerServices(listen string) []*service {
	return []*service{
		// Ohne --environ: Das schrieb die ganze Umgebung samt Core-Token ins Container-Log.
		{name: "caddy", user: "caddy", bindLow: true, scope: envCaddy, env: []string{"HOME=/var/lib/caddy"},
			args: []string{"caddy", "run", "--config", filepath.Join(defaultDataDir, "caddy", "caddy.json")}},
		{name: "panel", user: "pk95proxy", groups: true, scope: envPanel, args: []string{containerBinary, "-listen", listen}},
		{name: "streams", user: "pk95proxy", bindLow: true, args: []string{containerBinary, "streams"}},
		{name: "auth", user: "pk95proxy", args: []string{containerBinary, "auth"}},
		// Mit Zusatzgruppen: pk95proxy-certs für setgid an den Ordnern in acme-export.
		{name: "certexport", user: "caddy", groups: true, env: []string{"HOME=/var/lib/caddy"}, args: []string{containerBinary, "certexport"}},
	}
}

// agentTriggers bildet die Path-Units nach: Datei im Auftragsverzeichnis → Agent-Aufruf.
var agentTriggers = []struct{ file, job string }{
	{"request", "handle"},
	{banRequestName, "bans"},
	{blocklistRequestName, "blocklists"},
}

// prefixWriter versieht jede Zeile mit dem Dienstnamen (docker logs zeigt alle Dienste gemeinsam).
func prefixWriter(name string, out io.Writer) io.WriteCloser {
	r, w := io.Pipe()
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			_, _ = io.WriteString(out, name+": "+sc.Text()+"\n")
		}
		_, _ = io.Copy(io.Discard, r)
	}()
	return w
}

// run hält einen Dienst am Leben, bis ctx endet.
func (s *service) run(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	backoff := 3 * time.Second
	for ctx.Err() == nil {
		attr, err := procAttr(s.user, s.bindLow, s.groups)
		if err != nil {
			log.Printf("%s: %v", s.name, err)
			return
		}
		cmd := s.command()
		cmd.SysProcAttr = attr
		out := prefixWriter(s.name, os.Stdout)
		cmd.Stdout, cmd.Stderr = out, out
		started := time.Now()
		if err := cmd.Start(); err != nil {
			log.Printf("%s: Start fehlgeschlagen: %v", s.name, err)
		} else {
			s.mu.Lock()
			s.cmd = cmd
			s.mu.Unlock()
			err = cmd.Wait()
			s.mu.Lock()
			s.cmd = nil
			s.mu.Unlock()
			if ctx.Err() == nil {
				log.Printf("%s beendet: %v", s.name, err)
			}
		}
		out.Close()
		// Läuft er länger als eine Minute, gilt der nächste Absturz wieder als erster.
		if time.Since(started) > time.Minute {
			backoff = 3 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-s.restarts:
		case <-time.After(backoff):
			if backoff *= 2; backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

// command baut den Aufruf mit der Umgebung, die dieser Dienst sehen darf.
func (s *service) command() *exec.Cmd {
	cmd := exec.Command(s.args[0], s.args[1:]...)
	cmd.Env = childEnv(os.Environ(), s.scope, s.env...)
	return cmd
}

func (s *service) signal(sig os.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Signal(sig)
	}
}

// restart beendet den Prozess, run startet ihn sofort neu.
func (s *service) restart() {
	select {
	case s.restarts <- struct{}{}:
	default:
	}
	s.signal(syscall.SIGTERM)
}

// jobRunner führt Agent-Aufrufe als Root aus, je Art höchstens einen gleichzeitig.
type jobRunner struct {
	mu      sync.Mutex
	running map[string]bool
	exec    func(job string) error
}

func (j *jobRunner) start(job string, done func(error)) bool {
	j.mu.Lock()
	if j.running[job] {
		j.mu.Unlock()
		return false
	}
	j.running[job] = true
	j.mu.Unlock()
	go func() {
		err := j.exec(job)
		j.mu.Lock()
		delete(j.running, job)
		j.mu.Unlock()
		if done != nil {
			done(err)
		}
	}()
	return true
}

// agentCommand: Der Agent braucht PK95_CORE_MODE, aber weder Core-URL noch Core-Token.
func agentCommand(job string) *exec.Cmd {
	cmd := exec.Command(containerBinary, "agent", job)
	cmd.Env = childEnv(os.Environ(), envPlain)
	return cmd
}

func agentExec(job string) error {
	cmd := agentCommand(job)
	out := prefixWriter("agent "+job, os.Stdout)
	defer out.Close()
	cmd.Stdout, cmd.Stderr = out, out
	return cmd.Run()
}

// geoipDue: Datenbank fehlt oder ist älter als ein Monat, und der letzte Versuch liegt zurück.
func geoipDue(mmdb string, lastTry, now time.Time) bool {
	if !lastTry.IsZero() && now.Sub(lastTry) < geoipRetryAfter {
		return false
	}
	fi, err := os.Stat(mmdb)
	return err != nil || now.Sub(fi.ModTime()) > geoipMaxAge
}

func modTime(path string) time.Time {
	if fi, err := os.Stat(path); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}

func runContainer(args []string) {
	if len(args) != 0 {
		log.Fatal("Aufruf: pk95proxy container")
	}
	listen := envValue("LISTEN")
	if listen == "" {
		listen = containerListen
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Demo-Modus: nur die Oberfläche mit Beispieldaten. Kein Caddy, kein Agent, keine Downloads,
	// nichts im Datenvolume (die Daten liegen in einem temporären Verzeichnis).
	if demoMode() {
		runContainerDemo(ctx, listen)
		return
	}

	// Konfiguration bis 1.12 mit lokaler CA: vor dem Start von Caddy bereinigen.
	if err := cleanCaddyConfigFile(filepath.Join(defaultDataDir, "caddy", "caddy.json")); err != nil {
		log.Printf("Caddy-Konfiguration: %v", err)
	}
	services := containerServices(listen)
	var wg sync.WaitGroup
	for _, s := range services {
		s.restarts = make(chan struct{}, 1)
		wg.Add(1)
		go s.run(ctx, &wg)
	}
	panel := services[1]

	jobs := &jobRunner{running: map[string]bool{}, exec: agentExec}
	// Beim Start fehlen alle Regelwerke (wie pk95proxy-firewall.service beim Booten).
	jobs.start("firewall", nil)

	requestDir := filepath.Join(defaultAgentDir, "request")
	mmdb := filepath.Join(defaultDataDir, "geoip.mmdb")
	geoStamp := modTime(mmdb)
	var geoTry time.Time
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case now := <-tick.C:
			for _, t := range agentTriggers {
				if _, err := os.Lstat(filepath.Join(requestDir, t.file)); err == nil {
					jobs.start(t.job, nil)
				}
			}
			if geoipDue(mmdb, geoTry, now) {
				geoTry = now
				jobs.start("geoip", nil)
			}
			// Neue Länder-Datenbank: Panel neu laden und die Ländersperre neu aufbauen.
			if stamp := modTime(mmdb); !stamp.Equal(geoStamp) {
				geoStamp = stamp
				log.Printf("Neue GeoIP-Datenbank, lade Panel und Ländersperre neu")
				panel.restart()
				jobs.start("firewall", nil)
			}
		}
	}

	log.Printf("Beende Dienste")
	for _, s := range services {
		s.signal(syscall.SIGTERM)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		for _, s := range services {
			s.signal(syscall.SIGKILL)
		}
	}
}

// containerUserIDs liest Benutzer und Gruppen aus /etc/passwd und /etc/group (ohne cgo).
func containerUserIDs(name string, withGroups bool) (uid, gid uint32, groups []uint32, err error) {
	uid, gid, err = lookupPasswd("/etc/passwd", name)
	if err != nil || !withGroups {
		return
	}
	groups, err = lookupGroups("/etc/group", name)
	return
}

func lookupPasswd(path, name string) (uid, gid uint32, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 4 && f[0] == name {
			u, err1 := parseID(f[2])
			g, err2 := parseID(f[3])
			if err1 != nil || err2 != nil {
				break
			}
			return u, g, nil
		}
	}
	return 0, 0, os.ErrNotExist
}

func lookupGroups(path, name string) ([]uint32, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m == name {
				if g, err := parseID(f[2]); err == nil {
					out = append(out, g)
				}
			}
		}
	}
	return out, nil
}

func parseID(s string) (uint32, error) {
	var n uint32
	if s == "" {
		return 0, os.ErrInvalid
	}
	for _, c := range s {
		if c < '0' || c > '9' || n > 1<<28 {
			return 0, os.ErrInvalid
		}
		n = n*10 + uint32(c-'0')
	}
	return n, nil
}

// runContainerDemo startet nur „pk95proxy demo“ als pk95proxy, ohne die übrigen Dienste.
func runContainerDemo(ctx context.Context, listen string) {
	log.Printf("Demo-Modus (PK95_DEMO): nur die Oberfläche auf %s, ohne Caddy, Agent und Downloads", listen)
	demo := &service{name: "demo", user: "pk95proxy", scope: envPlain, restarts: make(chan struct{}, 1),
		args: []string{containerBinary, "demo", "-listen", listen}}
	var wg sync.WaitGroup
	wg.Add(1)
	go demo.run(ctx, &wg)
	<-ctx.Done()
	demo.signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		demo.signal(syscall.SIGKILL)
	}
}
