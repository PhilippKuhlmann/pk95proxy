//go:build wafintegration

package main

// Startet den echten Caddy (CADDY_BIN) so, wie "proxypanel container" ihn startet, mit Core-Token
// in der Umgebung des Containers, und prüft das Startlog. Läuft im CI-Job waf:
//
//	CADDY_BIN=/pfad/caddy go test -tags wafintegration -run CaddyEnvIntegration -v .

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func caddyStartLog(t *testing.T, bin string, extraArgs ...string) string {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(cfg, []byte(`{"admin":{"listen":"127.0.0.1:`+strconv.Itoa(port)+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := containerService(t, "caddy")
	// Dieselben Argumente wie im Container, nur Programm und Konfigurationsdatei von hier.
	args := []string{bin, s.args[1]}
	args = append(args, extraArgs...)
	for i := 2; i < len(s.args); i++ {
		a := s.args[i]
		if i > 0 && s.args[i-1] == "--config" {
			a = cfg
		}
		args = append(args, a)
	}
	s.args = args
	s.env = append(s.env, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	cmd := s.command()
	logFile := filepath.Join(dir, "caddy.out")
	out, err := os.Create(logFile)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	out.Close()
	raw, _ := os.ReadFile(logFile)
	if !strings.Contains(string(raw), "admin") {
		t.Fatalf("Caddy-Startlog unerwartet (%v):\n%s", args, raw)
	}
	return string(raw)
}

func TestCaddyEnvIntegration(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN fehlt")
	}
	setCoreEnv(t)
	log := caddyStartLog(t, bin)
	if strings.Contains(log, "PK95_CORE_TOKEN") || strings.Contains(log, envCoreToken) || strings.Contains(log, "PK95_CORE_URL") {
		t.Errorf("Core-Variablen im Caddy-Startlog:\n%s", log)
	}
	// Gegenprobe: Selbst mit --environ (so bis 1.10.0) steht nur noch die bereinigte Umgebung im Log.
	log = caddyStartLog(t, bin, "--environ")
	if !strings.Contains(log, "XDG_DATA_HOME") {
		t.Errorf("Gegenprobe: --environ schreibt keine Umgebung:\n%s", log)
	}
	if strings.Contains(log, envCoreToken) || strings.Contains(log, "PK95_") {
		t.Errorf("Core-Variablen trotz bereinigter Umgebung im Log:\n%s", log)
	}
}
