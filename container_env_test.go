package main

import (
	"bytes"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const envCoreToken = "test-core-token-5f2c9a"

func setCoreEnv(t *testing.T) {
	t.Setenv("PK95_CORE_MODE", "1")
	t.Setenv("PK95_CORE_URL", "http://192.0.2.10:8080")
	t.Setenv("PK95_CORE_TOKEN", envCoreToken)
	t.Setenv("PROXYPANEL_LISTEN", "0.0.0.0:8090")
}

func hasVar(env []string, name string) bool {
	return slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
}

func containerService(t *testing.T, name string) *service {
	t.Helper()
	for _, s := range containerServices(containerListen) {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("Dienst %s fehlt", name)
	return nil
}

// Nur das Panel bekommt Core-URL und Core-Token, Caddy keine PK95_- oder PROXYPANEL_-Variable.
func TestContainerChildEnv(t *testing.T) {
	setCoreEnv(t)
	t.Setenv("TZ", "Europe/Berlin")

	caddy := containerService(t, "caddy")
	if slices.Contains(caddy.args, "--environ") {
		t.Errorf("Caddy startet mit --environ: %v", caddy.args)
	}
	env := caddy.command().Env
	for _, kv := range env {
		if strings.HasPrefix(kv, "PK95_") || strings.HasPrefix(kv, "PROXYPANEL_") || strings.Contains(kv, envCoreToken) {
			t.Errorf("Caddy erbt %q", kv)
		}
	}
	if !hasVar(env, "TZ") || !hasVar(env, "HOME") {
		t.Errorf("Caddy fehlen TZ oder HOME: %v", env)
	}

	if env := containerService(t, "panel").command().Env; !hasVar(env, "PK95_CORE_TOKEN") || !hasVar(env, "PK95_CORE_URL") || !hasVar(env, "PROXYPANEL_LISTEN") {
		t.Error("Panel ohne Core-Variablen")
	}
	for _, name := range []string{"streams", "auth", "certexport"} {
		env := containerService(t, name).command().Env
		if hasVar(env, "PK95_CORE_TOKEN") || hasVar(env, "PK95_CORE_URL") {
			t.Errorf("%s erbt Core-URL oder Core-Token", name)
		}
	}

	env = agentCommand("handle").Env
	if hasVar(env, "PK95_CORE_TOKEN") || hasVar(env, "PK95_CORE_URL") {
		t.Error("Agent erbt Core-URL oder Core-Token")
	}
	if !hasVar(env, "PK95_CORE_MODE") {
		t.Error("Agent ohne PK95_CORE_MODE")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Schlimmster Fall: Ein Dienst schreibt seine ganze Umgebung ins Log (wie caddy --environ). Auch
// dann steht weder der Name noch der Wert des Tokens im Container-Log von Caddy und Agent.
func TestContainerLogWithoutCoreToken(t *testing.T) {
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env fehlt")
	}
	setCoreEnv(t)
	run := func(name string, cmd *exec.Cmd) string {
		t.Helper()
		var log syncBuffer
		out := prefixWriter(name, &log)
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		out.Close()
		// prefixWriter schreibt aus einer eigenen Goroutine.
		for i := 0; i < 100 && !strings.Contains(log.String(), "PATH="); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(log.String(), "PATH=") {
			t.Fatalf("%s: keine Ausgabe", name)
		}
		return log.String()
	}

	caddy := containerService(t, "caddy")
	caddy.args = []string{envBin}
	agent := agentCommand("handle")
	agent.Path, agent.Args = envBin, []string{envBin}
	for name, log := range map[string]string{"caddy": run("caddy", caddy.command()), "agent": run("agent handle", agent)} {
		if strings.Contains(log, "PK95_CORE_TOKEN") || strings.Contains(log, envCoreToken) {
			t.Errorf("%s: Token im Log", name)
		}
	}
	// Gegenprobe: Das Panel sieht das Token, die Prüfung oben findet es also, wenn es da ist.
	panel := containerService(t, "panel")
	panel.args = []string{envBin}
	if !strings.Contains(run("panel", panel.command()), envCoreToken) {
		t.Error("Gegenprobe: Panel ohne Token")
	}
}
