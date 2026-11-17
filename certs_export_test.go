package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fileGID(t *testing.T, path string) uint32 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Gid
}

func checkAcmePerms(t *testing.T, export string) {
	t.Helper()
	gid := fileGID(t, export)
	err := filepath.Walk(export, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(fi.Name(), ".tmp-"):
			t.Errorf("Temporäre Datei übrig: %s", path)
		case fi.IsDir() && fi.Mode()&(os.ModePerm|os.ModeSetgid) != acmeDirMode:
			t.Errorf("%s: %v, erwartet 2750", path, fi.Mode())
		case !fi.IsDir() && fi.Mode().Perm() != acmeFileMode:
			t.Errorf("%s: %v, erwartet 0640", path, fi.Mode())
		}
		if g := fi.Sys().(*syscall.Stat_t).Gid; g != gid {
			t.Errorf("%s: Gruppe %d, erwartet %d", path, g, gid)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// acme-export als eigener, anfangs leerer Mountpunkt: alles im Ordner, Rechte 2750/0640, beim Start neu.
func TestAcmeExportPermsAndEmptyMount(t *testing.T) {
	root := t.TempDir()
	export := filepath.Join(t.TempDir(), "acme-export")
	if err := os.Mkdir(export, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := "acme-v02.api.letsencrypt.org-directory"
	writeStoredCert(t, root, a, "mail.example.de", now.Add(60*24*time.Hour))
	writeStoredCert(t, root, a, "dms.example.de", now.Add(60*24*time.Hour))
	wanted := []string{"mail.example.de", "dms.example.de"}

	st, err := exportOnce(root, export, wanted, now, true)
	if err != nil || len(st) != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	checkAcmePerms(t, export)

	// Rechte verstellt und eine Datei fehlt: Ohne force wird nur die fehlende Datei neu geschrieben.
	if err := os.Chmod(filepath.Join(export, "mail.example.de", acmeKeyFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(export, "dms.example.de", acmeChainFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := exportOnce(root, export, wanted, now.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(export, "dms.example.de", acmeChainFile)) {
		t.Error("Fehlendes Zertifikat nicht neu geschrieben")
	}
	// Beim Start (force) wird alles neu geschrieben, die Rechte stimmen wieder.
	again, err := exportOnce(root, export, wanted, now.Add(2*time.Minute), true)
	if err != nil {
		t.Fatal(err)
	}
	checkAcmePerms(t, export)
	// Gleiches Zertifikat: Zeitstempel bleibt, sonst meldete das Panel eine Erneuerung.
	if again["mail.example.de"].UpdatedAt != st["mail.example.de"].UpdatedAt {
		t.Errorf("Zeitstempel geändert: %d → %d", st["mail.example.de"].UpdatedAt, again["mail.example.de"].UpdatedAt)
	}

	// Neuer, leerer Bind-Mount: Der Start befüllt ihn komplett.
	entries, _ := os.ReadDir(export)
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(export, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exportOnce(root, export, wanted, now.Add(3*time.Minute), true); err != nil {
		t.Fatal(err)
	}
	for _, name := range wanted {
		for _, f := range []string{acmeChainFile, acmeKeyFile} {
			if !fileExists(filepath.Join(export, name, f)) {
				t.Errorf("%s/%s fehlt", name, f)
			}
		}
	}
	var status map[string]AcmeStatus
	raw, _ := os.ReadFile(filepath.Join(export, acmeStatusName))
	if err := json.Unmarshal(raw, &status); err != nil || len(status) != 2 {
		t.Errorf("status.json: %s %v", raw, err)
	}
	checkAcmePerms(t, export)
}

// Ein vorhandenes setgid bleibt stehen, die übrigen Rechte werden auf 2750 gesetzt.
func TestEnsureAcmeDirKeepsSetgid(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	ensureAcmeDir(dir)
	fi, _ := os.Stat(dir)
	if fi.Mode()&(os.ModePerm|os.ModeSetgid) != acmeDirMode {
		t.Errorf("%v", fi.Mode())
	}
}

func TestContainerCertExportHasGroups(t *testing.T) {
	found := false
	for _, s := range containerServices("127.0.0.1:8090") {
		if s.name == "certexport" {
			found = true
			if !s.groups || s.user != "caddy" {
				t.Errorf("certexport: %+v", s)
			}
		}
	}
	if !found {
		t.Error("certexport fehlt")
	}
}

// Der Abschnitt certs-gid im Entrypoint, mit getent und groupmod als Attrappen.
func TestEntrypointCertsGID(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	raw, err := os.ReadFile("deploy/container-entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	begin, end := strings.Index(src, "# certs-gid:begin"), strings.Index(src, "# certs-gid:end")
	if begin < 0 || end < begin {
		t.Fatal("Abschnitt certs-gid fehlt")
	}
	bin := t.TempDir()
	stubs := map[string]string{
		// getent group <name|gid> aus $FAKE_GROUPS (name:x:gid: je Zeile).
		"getent": `#!/bin/sh
printf '%s\n' "$FAKE_GROUPS" | awk -F: -v k="$2" '$1 == k || $3 == k { print; found = 1 } END { exit !found }'`,
		"groupmod": `#!/bin/sh
echo "groupmod $*" >> "$GROUPMOD_LOG"`,
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(t.TempDir(), "certs-gid.sh")
	if err := os.WriteFile(script, []byte("set -eu\n"+src[begin:end]), 0o644); err != nil {
		t.Fatal(err)
	}
	groups := "root:x:0:\nsystemd-network:x:998:\nproxypanel-certs:x:997:proxypanel,caddy\n"
	run := func(gid string, set bool) (int, string) {
		t.Helper()
		log := filepath.Join(t.TempDir(), "groupmod.log")
		cmd := exec.Command(sh, script)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "FAKE_GROUPS=" + groups, "GROUPMOD_LOG=" + log}
		if set {
			cmd.Env = append(cmd.Env, "PROXYPANEL_CERTS_GID="+gid)
		}
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			ee, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("%v: %s", err, out)
			}
			code = ee.ExitCode()
		}
		calls, _ := os.ReadFile(log)
		return code, strings.TrimSpace(string(calls))
	}
	if code, calls := run("", false); code != 0 || calls != "" {
		t.Errorf("ohne Angabe: %d %q", code, calls)
	}
	if code, calls := run("", true); code != 0 || calls != "" {
		t.Errorf("leer: %d %q", code, calls)
	}
	if code, calls := run("2001", true); code != 0 || calls != "groupmod -g 2001 proxypanel-certs" {
		t.Errorf("neue gid: %d %q", code, calls)
	}
	if code, calls := run("997", true); code != 0 || calls != "" {
		t.Errorf("gleiche gid: %d %q", code, calls)
	}
	// Belegt (im Test durch eine andere Gruppe) oder ungültig: Abbruch statt Raten.
	for _, bad := range []string{"998", "abc", "0", "007", "-5", "20 01"} {
		if code, calls := run(bad, true); code != 1 || calls != "" {
			t.Errorf("%q: %d %q", bad, code, calls)
		}
	}
}
