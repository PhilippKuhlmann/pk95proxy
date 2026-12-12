package main

// Der Update-Agent läuft als Root in einem eigenen systemd-Dienst, das Panel dagegen ohne
// Rechte. Das Panel legt nur einen Auftrag aus einer festen Liste ab. Inhalte aus dem
// Auftragsverzeichnis gelten als nicht vertrauenswürdig: Sie werden nie als Befehl oder
// Pfad verwendet und nur mit O_NOFOLLOW gelesen.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultProjectDir = "/root/reverseproxy"
	maxAgentRuns      = 25
	agentLogTail      = 4000
	agentTimeout      = 40 * time.Minute

	actionCheck    = "check"
	actionSecurity = "security"
	actionAll      = "all"
	actionCaddy    = "caddy"
	actionPanel    = "panel"
	actionGeoIP    = "geoip"

	triggerManual = "manuell"
	triggerAuto   = "automatisch"
)

// coreActions: was der Agent im Core-Modus noch ausführt.
func coreAction(a string) bool { return a == actionCheck || a == actionGeoIP || a == actionFirewall }

func validAction(a string) bool {
	switch a {
	case actionCheck, actionSecurity, actionAll, actionCaddy, actionPanel, actionGeoIP, actionFirewall:
		return true
	}
	return false
}

type Upgrade struct {
	Package  string `json:"package"`
	From     string `json:"from"`
	To       string `json:"to"`
	Security bool   `json:"security"`
}

type Component struct {
	Name      string `json:"name"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Available string `json:"available,omitempty"`
	Security  bool   `json:"security,omitempty"`
	Action    string `json:"action,omitempty"`
}

type AgentRun struct {
	ID         int64     `json:"id"`
	Started    int64     `json:"started"`
	Finished   int64     `json:"finished"`
	Action     string    `json:"action"`
	Trigger    string    `json:"trigger"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	RolledBack bool      `json:"rolled_back,omitempty"`
	Changes    []Upgrade `json:"changes"`
	Log        string    `json:"log,omitempty"`
}

type AutoPolicy struct {
	OS    string `json:"os"` // "off", "security" oder "all"
	Caddy bool   `json:"caddy"`
	Panel bool   `json:"panel"`
}

func defaultPolicy() AutoPolicy { return AutoPolicy{OS: actionSecurity, Caddy: true, Panel: true} }

func (p AutoPolicy) valid() bool { return p.OS == "off" || p.OS == actionSecurity || p.OS == actionAll }

type AgentStatus struct {
	CheckedAt      int64          `json:"checked_at"`
	CheckError     string         `json:"check_error,omitempty"`
	Running        string         `json:"running,omitempty"`
	RunningSince   int64          `json:"running_since,omitempty"`
	Debian         string         `json:"debian"`
	Kernel         string         `json:"kernel"`
	RebootRequired bool           `json:"reboot_required"`
	Components     []Component    `json:"components"`
	Upgrades       []Upgrade      `json:"upgrades"`
	Runs           []AgentRun     `json:"runs"`
	Firewall       FirewallStatus `json:"firewall"`
}

// inst parst Zeilen aus "apt-get -s", etwa:
// Inst libssl3t64 [3.5.1-1] (3.5.7-1~deb13u3 Debian-Security:13/stable-security [amd64])
var instRe = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)`)

func parseSimulation(out string) []Upgrade {
	ups := []Upgrade{}
	for _, line := range strings.Split(out, "\n") {
		m := instRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ups = append(ups, Upgrade{Package: m[1], From: m[2], To: m[3], Security: strings.Contains(strings.ToLower(m[4]), "-security")})
	}
	return ups
}

var aptPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*(:[a-z0-9-]+)?$`)

// selectPackages wählt nach Auftrag aus. Die Namen stammen aus der Ausgabe von apt und
// werden trotzdem geprüft, bevor sie in einen Befehl gelangen.
func selectPackages(action string, ups []Upgrade) []Upgrade {
	out := []Upgrade{}
	for _, u := range ups {
		if !aptPackageRe.MatchString(u.Package) {
			continue
		}
		switch action {
		case actionAll:
			out = append(out, u)
		case actionSecurity:
			if u.Security {
				out = append(out, u)
			}
		case actionCaddy:
			if u.Package == "caddy" {
				out = append(out, u)
			}
		}
	}
	return out
}

type agent struct {
	// core: im Container unter PK95 Core. Pakete und Panel aktualisiert dann Core über das Image.
	core         bool
	dir          string
	project      string
	run          func(ctx context.Context, env []string, name string, args ...string) (string, error)
	sleep        func(time.Duration)
	dialCaddy    func() error
	panelAlive   func() error
	latestGo     func(ctx context.Context) (string, error)
	builtGo      func() string
	caddyStale   func(ctx context.Context) bool
	now          func() time.Time
	loadNetworks func(path string, countries []string) (v4, v6 []addrRange, err error)
}

func newAgent() *agent {
	a := &agent{
		core: os.Getenv("PK95_CORE_MODE") == "1",
		dir:  defaultAgentDir, project: defaultProjectDir, sleep: time.Sleep, now: time.Now,
		loadNetworks: loadCountryNetworks,
		run: func(ctx context.Context, env []string, name string, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), env...)
			out, err := cmd.CombinedOutput()
			return string(out), err
		},
		dialCaddy: func() error {
			c, err := net.DialTimeout("tcp", "127.0.0.1:443", 2*time.Second)
			if err == nil {
				c.Close()
			}
			return err
		},
		panelAlive: func() error {
			client := &http.Client{Timeout: 3 * time.Second}
			resp, err := client.Get("http://127.0.0.1:8080/")
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return nil
		},
		latestGo: func(ctx context.Context) (string, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://go.dev/VERSION?m=text", nil)
			if err != nil {
				return "", err
			}
			client := &http.Client{Timeout: 20 * time.Second}
			resp, err := client.Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(io.LimitReader(resp.Body, 256))
			if err != nil {
				return "", err
			}
			first := strings.SplitN(string(raw), "\n", 2)[0]
			if !regexp.MustCompile(`^go[0-9]+\.[0-9]+(\.[0-9]+)?$`).MatchString(first) {
				return "", errors.New("unerwartete Antwort von go.dev")
			}
			return first, nil
		},
		builtGo: func() string {
			if info, ok := debug.ReadBuildInfo(); ok {
				return info.GoVersion
			}
			return ""
		},
	}
	a.caddyStale = func(ctx context.Context) bool {
		pid, err := a.run(ctx, nil, "systemctl", "show", "-p", "MainPID", "--value", "caddy")
		if err != nil {
			return false
		}
		exe, err := os.Readlink("/proc/" + strings.TrimSpace(pid) + "/exe")
		return err == nil && strings.Contains(exe, "(deleted)")
	}
	return a
}

// readUntrusted liest eine Datei aus dem Auftragsverzeichnis, ohne Symlinks zu folgen.
func readUntrusted(path string, limit int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("keine reguläre Datei")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func (a *agent) requestDir() string { return filepath.Join(a.dir, "request") }
func (a *agent) statusPath() string { return filepath.Join(a.dir, "status.json") }

func (a *agent) loadPolicy() AutoPolicy {
	raw, err := readUntrusted(filepath.Join(a.requestDir(), "policy.json"), 4096)
	if err != nil {
		return defaultPolicy()
	}
	var p AutoPolicy
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return defaultPolicy()
	}
	return p
}

func (a *agent) loadStatus() AgentStatus {
	s := AgentStatus{}
	if raw, err := os.ReadFile(a.statusPath()); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	if s.Runs == nil {
		s.Runs = []AgentRun{}
	}
	return s
}

// saveStatus schreibt atomar in das Root-eigene Verzeichnis, das Panel kann nur lesen.
func (a *agent) saveStatus(s AgentStatus) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return a.writeShared(filepath.Base(a.statusPath()), raw)
}

// writeShared legt eine Datei für das Panel ab, das sie nur lesen kann.
func (a *agent) writeShared(name string, raw []byte) error {
	tmp, err := os.CreateTemp(a.dir, ".status-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Bis zur Umstellung durch install.sh heißt die Gruppe noch wie früher.
	g, err := user.LookupGroup("pk95proxy")
	if err != nil {
		g, err = user.LookupGroup(legacyGroup)
	}
	if err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			_ = os.Chown(tmp.Name(), 0, gid)
		}
	}
	return os.Rename(tmp.Name(), filepath.Join(a.dir, name))
}

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "LC_ALL=C"}

func aptFlags() []string {
	return []string{"-y", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
}

func (a *agent) simulate(ctx context.Context) ([]Upgrade, error) {
	out, err := a.run(ctx, aptEnv, "apt-get", "-s", "-o", "DPkg::Lock::Timeout=120", "upgrade", "--with-new-pkgs")
	if err != nil {
		return nil, fmt.Errorf("apt-Simulation fehlgeschlagen: %s", tail(out, 300))
	}
	return parseSimulation(out), nil
}

func tail(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "�")
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

var inventory = []struct{ name, pkg string }{
	{"Caddy", "caddy"},
	{"OpenSSL", "libssl3t64"},
	{"OpenSSH-Server", "openssh-server"},
	{"Postfix", "postfix"},
	{"systemd", "systemd"},
	{"glibc", "libc6"},
	{"curl", "curl"},
	{"SQLite-Werkzeug", "sqlite3"},
	{"Python", "python3"},
	{"Go (Paket)", "golang-go"},
}

func (a *agent) packageVersion(ctx context.Context, pkg string) string {
	out, err := a.run(ctx, nil, "dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", pkg)
	if err != nil {
		return ""
	}
	parts := strings.SplitN(strings.TrimSpace(out), "|", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "ii") {
		return ""
	}
	return parts[1]
}

// collect erfasst Versionen und ausstehende Updates. refresh holt neue Paketlisten.
func (a *agent) collect(ctx context.Context, s *AgentStatus, refresh bool) {
	s.CheckError = ""
	if a.core {
		a.collectCore(ctx, s)
		return
	}
	if refresh {
		if out, err := a.run(ctx, aptEnv, "apt-get", "update", "-o", "DPkg::Lock::Timeout=120"); err != nil {
			s.CheckError = "Paketlisten konnten nicht geladen werden: " + tail(out, 300)
		}
	}
	ups, err := a.simulate(ctx)
	if err != nil {
		s.CheckError = err.Error()
		ups = []Upgrade{}
	}
	s.Upgrades = ups
	byPkg := map[string]Upgrade{}
	for _, u := range ups {
		byPkg[u.Package] = u
	}
	s.Components = []Component{}
	for _, c := range inventory {
		installed := a.packageVersion(ctx, c.pkg)
		if installed == "" {
			continue
		}
		comp := Component{Name: c.name, Package: c.pkg, Installed: installed}
		if u, ok := byPkg[c.pkg]; ok {
			comp.Available, comp.Security = u.To, u.Security
		}
		if c.pkg == "caddy" {
			comp.Action = actionCaddy
		}
		s.Components = append(s.Components, comp)
	}
	built := a.builtGo()
	panel := Component{Name: "Go (PK95 Proxy)", Package: "pk95proxy", Installed: built, Action: actionPanel}
	if latest, err := a.latestGo(ctx); err == nil && latest != built {
		panel.Available = latest
	}
	s.Components = append(s.Components, panel)
	if raw, err := os.ReadFile("/etc/debian_version"); err == nil {
		s.Debian = strings.TrimSpace(string(raw))
	}
	if out, err := a.run(ctx, nil, "uname", "-r"); err == nil {
		s.Kernel = strings.TrimSpace(out)
	}
	_, err = os.Stat("/run/reboot-required")
	s.RebootRequired = err == nil
	s.Firewall.Dropped = a.readDropped(ctx, firewallTable)
	s.CheckedAt = a.now().UnixMilli()
}

// collectCore: Im Container gibt es keine Paket-Updates, nur die Versionen zur Anzeige.
func (a *agent) collectCore(ctx context.Context, s *AgentStatus) {
	s.Upgrades = []Upgrade{}
	s.Components = []Component{}
	if out, err := a.run(ctx, nil, "caddy", "version"); err == nil {
		s.Components = append(s.Components, Component{Name: "Caddy", Package: "caddy", Installed: strings.Fields(out + " ")[0]})
	}
	s.Components = append(s.Components, Component{Name: "PK95 Proxy", Package: "pk95proxy", Installed: version + " (" + a.builtGo() + ")"})
	// Web-Firewall: Versionen stehen beim Bau im Image fest.
	if v, ok := readWafVersions(defaultWafDir); ok {
		s.Components = append(s.Components,
			Component{Name: "Coraza (WAF)", Package: "coraza", Installed: v.Coraza},
			Component{Name: "OWASP CRS", Package: "crs", Installed: v.CRS})
	}
	if raw, err := os.ReadFile("/etc/debian_version"); err == nil {
		s.Debian = strings.TrimSpace(string(raw))
	}
	if out, err := a.run(ctx, nil, "uname", "-r"); err == nil {
		s.Kernel = strings.TrimSpace(out)
	}
	s.RebootRequired = false
	s.Firewall.Dropped = a.readDropped(ctx, firewallTable)
	s.CheckedAt = a.now().UnixMilli()
}

// verifyCaddy wartet, bis der neue Caddy läuft und Port 443 annimmt.
func (a *agent) verifyCaddy(ctx context.Context) error {
	if a.caddyStale(ctx) {
		if out, err := a.run(ctx, nil, "systemctl", "restart", "caddy"); err != nil {
			return fmt.Errorf("Neustart fehlgeschlagen: %s", tail(out, 200))
		}
	}
	var last error
	for i := 0; i < 15; i++ {
		out, err := a.run(ctx, nil, "systemctl", "is-active", "caddy")
		if err == nil && strings.TrimSpace(out) == "active" {
			if last = a.dialCaddy(); last == nil {
				return nil
			}
		} else {
			last = errors.New("Dienst ist nicht aktiv")
		}
		a.sleep(time.Second)
	}
	return last
}

func (a *agent) applyPackages(ctx context.Context, action string, r *AgentRun) {
	if out, err := a.run(ctx, aptEnv, "apt-get", "update", "-o", "DPkg::Lock::Timeout=120"); err != nil {
		r.Error = "Paketlisten konnten nicht geladen werden: " + tail(out, 300)
		return
	}
	ups, err := a.simulate(ctx)
	if err != nil {
		r.Error = err.Error()
		return
	}
	selected := selectPackages(action, ups)
	r.Changes = selected
	if len(selected) == 0 {
		r.OK = true
		return
	}
	caddyBefore := a.packageVersion(ctx, "caddy")
	args := aptFlags()
	if action == actionAll {
		args = append(args, "upgrade", "--with-new-pkgs")
	} else {
		args = append(args, "install", "--only-upgrade")
		for _, u := range selected {
			args = append(args, u.Package)
		}
	}
	out, err := a.run(ctx, aptEnv, "apt-get", args...)
	r.Log = tail(out, agentLogTail)
	if err != nil {
		r.Error = "apt-get ist fehlgeschlagen: " + tail(out, 300)
		return
	}
	caddyAfter := a.packageVersion(ctx, "caddy")
	if caddyBefore != "" && caddyAfter != caddyBefore {
		if err := a.verifyCaddy(ctx); err != nil {
			r.Error = "Caddy läuft nach dem Update nicht: " + err.Error()
			a.rollbackCaddy(ctx, caddyBefore, r)
			return
		}
	}
	r.OK = true
}

func (a *agent) rollbackCaddy(ctx context.Context, version string, r *AgentRun) {
	args := append(aptFlags(), "--allow-downgrades", "install", "caddy="+version)
	if out, err := a.run(ctx, aptEnv, "apt-get", args...); err != nil {
		r.Error += "; Zurückrollen fehlgeschlagen: " + tail(out, 200)
		return
	}
	if err := a.verifyCaddy(ctx); err != nil {
		r.Error += "; auch die alte Version startet nicht: " + err.Error()
		return
	}
	r.RolledBack = true
	r.Error += "; die vorherige Version " + version + " wurde wiederhergestellt"
}

// applyPanel baut das Panel mit dem neuesten Go. Scheitern Tests oder Start, bleibt oder
// kommt die alte Version zurück.
func (a *agent) applyPanel(ctx context.Context, r *AgentRun) {
	if _, err := os.Stat(filepath.Join(a.project, "go.mod")); err != nil {
		r.Error = "Der Quellcode unter " + a.project + " fehlt"
		return
	}
	before := a.builtGo()
	latest, err := a.latestGo(ctx)
	if err != nil {
		r.Error = "Die aktuelle Go-Version konnte nicht ermittelt werden: " + err.Error()
		return
	}
	backups := map[string][]byte{}
	for _, name := range []string{"go.mod", "go.sum"} {
		raw, err := os.ReadFile(filepath.Join(a.project, name))
		if err != nil {
			r.Error = err.Error()
			return
		}
		backups[name] = raw
	}
	restoreSources := func() {
		for name, raw := range backups {
			if err := os.WriteFile(filepath.Join(a.project, name), raw, 0o644); err != nil {
				log.Printf("Agent: %s konnte nicht wiederhergestellt werden: %v", name, err)
			}
		}
	}
	binary, err := os.ReadFile("/usr/local/bin/pk95proxy")
	if err != nil {
		r.Error = err.Error()
		return
	}
	prev := filepath.Join(a.dir, "pk95proxy.prev")
	if err := os.WriteFile(prev, binary, 0o755); err != nil {
		r.Error = err.Error()
		return
	}
	out, err := a.run(ctx, []string{"PK95PROXY_UPDATE_DEPS=1", "PK95PROXY_GO=" + latest}, "sh", filepath.Join(a.project, "deploy", "install.sh"))
	r.Log = tail(out, agentLogTail)
	if err != nil {
		r.Error = "Bau oder Tests fehlgeschlagen, die bisherige Version bleibt aktiv: " + tail(out, 300)
		restoreSources()
		return
	}
	r.Changes = []Upgrade{{Package: "pk95proxy", From: before, To: latest}}
	var last error
	for i := 0; i < 20; i++ {
		if last = a.panelAlive(); last == nil {
			r.OK = true
			return
		}
		a.sleep(time.Second)
	}
	r.Error = "Das neue Panel startet nicht: " + last.Error()
	restoreSources()
	if out, err := a.run(ctx, nil, "install", "-m", "0755", prev, "/usr/local/bin/pk95proxy"); err != nil {
		r.Error += "; Zurückrollen fehlgeschlagen: " + tail(out, 200)
		return
	}
	if out, err := a.run(ctx, nil, "systemctl", "restart", "pk95proxy"); err != nil {
		r.Error += "; Neustart fehlgeschlagen: " + tail(out, 200)
		return
	}
	r.RolledBack = true
	r.Error += "; die vorherige Version wurde wiederhergestellt"
}

// execute führt einen Auftrag aus und hält dabei den Status aktuell.
func (a *agent) execute(ctx context.Context, action, trigger string) {
	s := a.loadStatus()
	s.Running, s.RunningSince = action, a.now().UnixMilli()
	if err := a.saveStatus(s); err != nil {
		log.Printf("Agent: %v", err)
	}
	if action == actionCheck {
		a.collect(ctx, &s, true)
		s.Running, s.RunningSince = "", 0
		if err := a.saveStatus(s); err != nil {
			log.Printf("Agent: %v", err)
		}
		return
	}
	if action == actionFirewall {
		s.Firewall = a.applyFirewall(ctx)
		s.Firewall.Dropped = a.readDropped(ctx, firewallTable)
		s.Running, s.RunningSince = "", 0
		if err := a.saveStatus(s); err != nil {
			log.Printf("Agent: %v", err)
		}
		return
	}
	started := a.now()
	r := AgentRun{ID: started.UnixMilli(), Started: started.UnixMilli(), Action: action, Trigger: trigger, Changes: []Upgrade{}}
	switch action {
	case actionSecurity, actionAll, actionCaddy:
		a.applyPackages(ctx, action, &r)
	case actionPanel:
		a.applyPanel(ctx, &r)
	case actionGeoIP:
		out, err := a.run(ctx, []string{"PK95PROXY_DATA=" + defaultDataDir}, "/usr/local/sbin/pk95proxy-update-geoip")
		r.Log = tail(out, agentLogTail)
		if err != nil {
			r.Error = "Die Länder-Datenbank konnte nicht geladen werden: " + tail(out, 300)
		} else {
			r.OK = true
		}
	}
	r.Finished = a.now().UnixMilli()
	if r.Error != "" {
		r.OK = false
	}
	s = a.loadStatus()
	// Nächtliche Läufe ohne Änderung gehören nicht in den Verlauf.
	if trigger != triggerAuto || !r.OK || len(r.Changes) > 0 {
		s.Runs = append([]AgentRun{r}, s.Runs...)
		if len(s.Runs) > maxAgentRuns {
			s.Runs = s.Runs[:maxAgentRuns]
		}
	}
	a.collect(ctx, &s, false)
	s.Running, s.RunningSince = "", 0
	if err := a.saveStatus(s); err != nil {
		log.Printf("Agent: %v", err)
	}
}

// handleRequest verarbeitet den vom Panel abgelegten Auftrag.
func (a *agent) handleRequest(ctx context.Context) {
	path := filepath.Join(a.requestDir(), "request")
	raw, err := readUntrusted(path, 64)
	// Immer entfernen, sonst löst die Path-Unit endlos erneut aus.
	if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
		log.Printf("Agent: %v", rmErr)
	}
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("Agent: Auftrag nicht lesbar: %v", err)
		}
		return
	}
	action := string(bytes.TrimSpace(raw))
	if !validAction(action) || (a.core && !coreAction(action)) {
		log.Printf("Agent: unbekannter Auftrag verworfen")
		return
	}
	a.execute(ctx, action, triggerManual)
}

// scheduled ist der nächtliche Lauf gemäß den Einstellungen.
func (a *agent) scheduled(ctx context.Context) {
	if a.core {
		return
	}
	policy := a.loadPolicy()
	a.execute(ctx, actionCheck, triggerAuto)
	s := a.loadStatus()
	if s.CheckError != "" {
		return
	}
	if policy.OS != "off" {
		a.execute(ctx, policy.OS, triggerAuto)
	}
	if policy.Caddy && policy.OS != actionAll {
		a.execute(ctx, actionCaddy, triggerAuto)
	}
	if policy.Panel {
		s = a.loadStatus()
		for _, c := range s.Components {
			if c.Package == "pk95proxy" && c.Available != "" {
				a.execute(ctx, actionPanel, triggerAuto)
			}
		}
	}
}

// runAgent ist der Einstieg für "pk95proxy agent <handle|scheduled>".
func runAgent(args []string) {
	if len(args) != 1 || (args[0] != "handle" && args[0] != "scheduled" && args[0] != "firewall" && args[0] != "bans" && args[0] != "blocklists" && args[0] != "geoip") {
		fmt.Fprintln(os.Stderr, "Aufruf: pk95proxy agent handle|scheduled|firewall|bans|blocklists|geoip")
		os.Exit(2)
	}
	a := newAgent()
	// Eigener Ablauf ohne die Update-Sperre: Scanner sollen auch während eines Updates draußen bleiben.
	if args[0] == "bans" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		a.runBans(ctx)
		return
	}
	if args[0] == "blocklists" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		a.runBlocklists(ctx, false)
		return
	}
	lock, err := os.OpenFile(filepath.Join(a.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		log.Fatalf("Agent: %v", err)
	}
	defer lock.Close()
	// Läufe nacheinander, zwei apt-Prozesse gleichzeitig wären ohnehin nicht möglich.
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		log.Fatalf("Agent: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentTimeout)
	defer cancel()
	switch args[0] {
	case "handle":
		a.handleRequest(ctx)
		return
	case "geoip":
		// Monatlicher Lauf im Container (statt pk95proxy-geoip.timer).
		a.execute(ctx, actionGeoIP, triggerAuto)
		return
	case "firewall":
		a.execute(ctx, actionFirewall, triggerAuto)
		// Beim Booten fehlen alle Regelwerke.
		a.runBans(ctx)
		a.runBlocklists(ctx, true)
		return
	}
	a.scheduled(ctx)
}
