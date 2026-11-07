package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const packagedCaddyfile = `# The Caddyfile is an easy way to configure your Caddy web server.

:80 {
	# Set this path to your site's directory.
	root * /usr/share/caddy

	# Enable the static file server.
	file_server

	# reverse_proxy localhost:8080
}

# https://caddyserver.com/docs/caddyfile
`

const ssBase = `tcp LISTEN 0 4096 *:22 *:* users:(("sshd",pid=1,fd=3))
tcp LISTEN 0 4096 127.0.0.1:8443 0.0.0.0:* users:(("other",pid=2,fd=3))
tcp LISTEN 0 4096 127.0.0.1:18080 0.0.0.0:* users:(("app",pid=3,fd=3))
`

const (
	ssCaddy80  = "tcp LISTEN 0 4096 *:80 *:* users:((\"caddy\",pid=9,fd=9))\n"
	ssCaddy443 = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=9,fd=9))\nudp UNCONN 0 0 *:443 *:* users:((\"caddy\",pid=9,fd=8))\n"
	ssNginx    = "tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=7,fd=6),(\"nginx\",pid=8,fd=6))\n"
	ssNoName   = "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"

	liveDefault = `{"apps":{"http":{"servers":{"srv0":{"listen":[":80"],"routes":[{"handle":[{"handler":"file_server"}]}]}}}}}`
	liveSites   = `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["example.test"]}]}]}}}}}`
)

type preflightCase struct {
	name       string
	override   string
	caddyfile  string
	ss         string
	live       string // leer: Verwaltung antwortet nicht
	docker     string
	noCaddy    bool
	noUser     bool
	unitDown   bool
	takeover   bool
	wantOK     bool
	wantInErr  string
	wantBackup bool
}

// Führt das echte Skript aus, nur die Abfragen des Systems sind ersetzt.
func runPreflight(t *testing.T, c preflightCase) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	if c.override != "" {
		write(filepath.Join(root, "etc/systemd/system/caddy.service.d/override.conf"), c.override, 0o644)
	}
	if c.caddyfile != "" {
		write(filepath.Join(root, "etc/caddy/Caddyfile"), c.caddyfile, 0o644)
	}
	// Nur diese Programme sind sichtbar, das Ergebnis hängt so nicht davon ab, was der Server hat.
	for _, tool := range []string{"cat", "grep", "sed", "tr", "awk", "sort", "date", "mkdir", "cp"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(name, body string) {
		write(filepath.Join(bin, name), "#!/bin/sh\n"+body+"\n", 0o755)
	}
	data := filepath.Join(dir, "data")
	write(filepath.Join(data, "ss"), c.ss, 0o644)
	stub("ss", "cat "+filepath.Join(data, "ss"))
	if c.live == "" {
		stub("curl", "exit 7")
	} else {
		write(filepath.Join(data, "live"), c.live, 0o644)
		stub("curl", "cat "+filepath.Join(data, "live"))
	}
	if c.docker != "" {
		write(filepath.Join(data, "docker"), c.docker, 0o644)
		stub("docker", "cat "+filepath.Join(data, "docker"))
	} else {
		stub("docker", "exit 1")
	}
	if !c.noCaddy {
		stub("caddy", "exit 0")
	}
	if c.noUser {
		stub("id", "exit 1")
	} else {
		stub("id", "exit 0")
	}
	if c.unitDown {
		stub("systemctl", "exit 3")
	} else {
		stub("systemctl", "exit 0")
	}

	cmd := exec.Command("sh", "deploy/preflight.sh")
	cmd.Env = []string{"PATH=" + bin, "PROXYPANEL_ROOT=" + root}
	if c.takeover {
		cmd.Env = append(cmd.Env, "PROXYPANEL_TAKEOVER=1")
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	return root, stderr.String(), err
}

func TestInstallPreflight(t *testing.T) {
	const customFile = "example.test {\n\treverse_proxy localhost:3000\n}\n"
	cases := []preflightCase{
		{
			name:     "Update: bereits umgestellt, Prüfungen entfallen",
			override: "ExecStart=/usr/bin/caddy run --config /var/lib/proxypanel/caddy/caddy.json\n", caddyfile: customFile,
			ss: ssBase + ssNginx, wantOK: true,
		},
		{
			name:      "Neuer Server mit Beispielseite aus dem Paket",
			caddyfile: packagedCaddyfile, ss: ssBase + ssCaddy80, live: liveDefault, wantOK: true,
		},
		{name: "Neuer Server, Caddy gestoppt", caddyfile: packagedCaddyfile, ss: ssBase, wantOK: true},
		{
			name:      "Caddy mit eigenen Seiten stoppt die Installation",
			caddyfile: customFile, ss: ssBase + ssCaddy80 + ssCaddy443, live: liveSites,
			wantInErr: "PROXYPANEL_TAKEOVER=1",
		},
		{
			name:      "Eigene Seiten nur in der laufenden Konfiguration",
			caddyfile: packagedCaddyfile, ss: ssBase + ssCaddy443, live: liveSites,
			wantInErr: "laufende Caddy",
		},
		{name: "Eigenes Caddyfile, Caddy gestoppt", caddyfile: customFile, ss: ssBase, wantInErr: "eigene Konfiguration"},
		{
			name:      "Übernahme nur mit Freigabe, und dann mit Sicherung",
			caddyfile: customFile, ss: ssBase + ssCaddy80 + ssCaddy443, live: liveSites,
			takeover: true, wantOK: true, wantBackup: true, wantInErr: "gesichert",
		},
		{name: "Anderer Webserver", caddyfile: packagedCaddyfile, ss: ssBase + ssNginx, wantInErr: "nginx"},
		{
			name:      "Anderer Webserver, Übernahme hilft nicht",
			caddyfile: customFile, ss: ssBase + ssNginx, live: liveDefault, takeover: true, wantInErr: "hilft hier nicht",
		},
		{name: "Port belegt, Prozess unbekannt", ss: ssBase + ssNoName, wantInErr: "unbekannt"},
		{
			name:      "Docker veröffentlicht 443",
			caddyfile: packagedCaddyfile, ss: ssBase, docker: "web 0.0.0.0:443->8443/tcp\n", wantInErr: "web",
		},
		{name: "Caddy fehlt", ss: ssBase, noCaddy: true, wantInErr: "nicht installiert"},
		{name: "Benutzer caddy fehlt", ss: ssBase, noUser: true, wantInErr: "Benutzer caddy"},
		{
			name:      "Caddy außerhalb des Dienstes",
			caddyfile: packagedCaddyfile, ss: ssBase + ssCaddy443, live: liveDefault, unitDown: true, wantInErr: "caddy.service",
		},
		{
			name:      "Verwaltung abgeschaltet",
			caddyfile: customFile, ss: ssBase + ssCaddy443, takeover: true, wantInErr: "localhost:2019",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, stderr, err := runPreflight(t, c)
			if c.wantOK && err != nil {
				t.Fatalf("sollte durchlaufen: %v\n%s", err, stderr)
			}
			if !c.wantOK {
				if _, isExit := err.(*exec.ExitError); !isExit {
					t.Fatalf("sollte abbrechen, Ergebnis: %v\n%s", err, stderr)
				}
				if !strings.Contains(stderr, "es wurde nichts verändert") {
					t.Errorf("Abbruch ohne Hinweis: %s", stderr)
				}
			}
			if c.wantInErr != "" && !strings.Contains(stderr, c.wantInErr) {
				t.Errorf("Meldung ohne %q: %s", c.wantInErr, stderr)
			}
			backups, _ := filepath.Glob(filepath.Join(root, "var/backups/proxypanel-takeover-*"))
			if !c.wantBackup {
				if len(backups) != 0 {
					t.Errorf("unerwartete Sicherung: %v", backups)
				}
				return
			}
			if len(backups) != 1 {
				t.Fatalf("Sicherung fehlt: %v", backups)
			}
			if got, _ := os.ReadFile(filepath.Join(backups[0], "etc-caddy/Caddyfile")); string(got) != c.caddyfile {
				t.Errorf("Caddyfile in der Sicherung: %q", got)
			}
			if got, _ := os.ReadFile(filepath.Join(backups[0], "caddy-live.json")); strings.TrimSpace(string(got)) != c.live {
				t.Errorf("laufende Konfiguration in der Sicherung: %q", got)
			}
			if info, err := os.Stat(backups[0]); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("Rechte der Sicherung: %v %v", info, err)
			}
		})
	}
}

// Die Prüfung muss vor dem Bau stehen, also vor jedem Eingriff.
func TestInstallRunsPreflightFirst(t *testing.T) {
	data, err := os.ReadFile("deploy/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	check := strings.Index(s, "sh deploy/preflight.sh")
	if check < 0 {
		t.Fatal("install.sh ruft die Vorabprüfung nicht auf")
	}
	for _, later := range []string{"systemd-run", "useradd", "install -d", "systemctl"} {
		if i := strings.Index(s, later); i >= 0 && i < check {
			t.Errorf("%q steht vor der Vorabprüfung", later)
		}
	}
}
