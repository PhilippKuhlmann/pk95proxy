package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// oldInstall baut eine Installation wie von deploy/install.sh, mit einer Datenbank im Stand
// vor den späteren Spalten (die Migrationen laufen erst beim Export).
func oldInstall(t *testing.T) (dataDir, caddyHome string) {
	t.Helper()
	root := t.TempDir()
	dataDir, caddyHome = filepath.Join(root, "proxypanel"), filepath.Join(root, "caddy")
	if err := os.MkdirAll(dataDir, 0o711); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", filepath.Join(dataDir, "proxypanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE hosts(id INTEGER PRIMARY KEY, domains TEXT NOT NULL, scheme TEXT NOT NULL, upstream_host TEXT NOT NULL, upstream_port INTEGER NOT NULL, skip_verify INTEGER NOT NULL DEFAULT 0, upstream_host_header INTEGER NOT NULL DEFAULT 0, hsts INTEGER NOT NULL DEFAULT 0, ip_allow TEXT NOT NULL DEFAULT '[]', basic_user TEXT NOT NULL DEFAULT '', basic_hash TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, notes TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
		INSERT INTO hosts(id,domains,scheme,upstream_host,upstream_port,created_at,updated_at) VALUES
			(1,'["rproxy.example.de"]','http','127.0.0.1',8080,1,1),
			(2,'["app.example.de"]','http','localhost',3000,1,1),
			(3,'["nas.example.de"]','https','10.0.0.5',5001,1,1),
			(4,'["self.example.de"]','http','192.0.2.95',9000,1,1);
		CREATE TABLE users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL);
		INSERT INTO users VALUES('admin','$2a$10$alt');
		CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL);
		INSERT INTO sessions VALUES('abc','admin',9999999999);
		CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO settings VALUES('tail_inode','42'),('tail_offset','1000'),('geo_mode','block');`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	writeTestFile(t, filepath.Join(dataDir, "geoip.mmdb"), "geo")
	old := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dataDir, "geoip.mmdb"), old, old); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dataDir, "initial-admin-password"), "geheim")
	writeTestFile(t, filepath.Join(dataDir, "proxypanel.db-wal"), "wal")
	writeTestFile(t, filepath.Join(dataDir, "caddy", "caddy.json"), `{"upstream":"127.0.0.1:8080"}`)
	writeTestFile(t, filepath.Join(dataDir, "caddy", "acme-wanted.json"), "[]")
	writeTestFile(t, filepath.Join(dataDir, "caddy", "certs", "1.key"), "KEY")
	writeTestFile(t, filepath.Join(dataDir, "auth", "secret"), "hmac")
	writeTestFile(t, filepath.Join(dataDir, "blocklists", "state.json"), "{}")
	writeTestFile(t, filepath.Join(dataDir, "tmp", "sort"), "x")
	writeTestFile(t, filepath.Join(dataDir, "acme-export", "a.example.de", "privkey.pem"), "x")
	writeTestFile(t, filepath.Join(dataDir, ".tmp-123"), "x")

	storage := filepath.Join(caddyHome, caddyDataSubdir)
	writeTestFile(t, filepath.Join(storage, "certificates", "acme", "nas.example.de", "nas.example.de.crt"), "CRT")
	writeTestFile(t, filepath.Join(storage, "acme", "account.json"), "acct")
	writeTestFile(t, filepath.Join(storage, "locks", "x.lock"), "lock")
	writeTestFile(t, filepath.Join(caddyHome, ".bashrc"), "bash")
	return dataDir, caddyHome
}

func archiveNames(t *testing.T, raw []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	sort.Strings(names)
	return names
}

type chownCall struct{ user, group string }

func TestMigrationExportImport(t *testing.T) {
	srcData, srcCaddy := oldInstall(t)
	var buf bytes.Buffer
	meta := migrationMeta{Format: migrationFormat, Created: time.Now(), SourceHost: "95", SourceAddrs: []string{"192.0.2.95"}}
	rep, err := exportMigration(&buf, srcData, srcCaddy, meta)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hosts != 4 || len(rep.Disabled) != 1 || !strings.HasPrefix(rep.Disabled[0], "rproxy.example.de → 127.0.0.1:8080") ||
		len(rep.Local) != 2 || !strings.Contains(rep.Local[0], "app.example.de") || !strings.Contains(rep.Local[1], "self.example.de") {
		t.Fatalf("Bericht: %+v", rep)
	}
	// Der Export ändert die Quelle nicht.
	if _, err := os.Stat(filepath.Join(srcData, "initial-admin-password")); err != nil {
		t.Fatal(err)
	}

	names := strings.Join(archiveNames(t, buf.Bytes()), "\n")
	for _, want := range []string{migrationMetaName, "data/proxypanel.db", "data/geoip.mmdb", "data/auth/secret", "data/caddy/certs/1.key",
		"data/caddy/acme-wanted.json", "data/blocklists/state.json", "caddy/certificates/acme/nas.example.de/nas.example.de.crt", "caddy/acme/account.json"} {
		if !strings.Contains(names, want+"\n") && !strings.HasSuffix(names, want) {
			t.Errorf("%s fehlt im Archiv:\n%s", want, names)
		}
	}
	for _, unwanted := range []string{"initial-admin-password", "caddy.json", "proxypanel.db-wal", "data/tmp", "acme-export", ".tmp-123", "locks", ".bashrc"} {
		if strings.Contains(names, unwanted) {
			t.Errorf("%s gehört nicht ins Archiv:\n%s", unwanted, names)
		}
	}

	// Prüfen ohne Ziel: derselbe Bericht, nichts geschrieben.
	if rep, err := importMigration(bytes.NewReader(buf.Bytes()), "", "", importOptions{Check: true}); err != nil || len(rep.Disabled) != 1 {
		t.Fatalf("check: %+v %v", rep, err)
	}

	// Ziel wie nach „In Core installieren und stoppen“: frische Datenbank mit eigenem Startpasswort.
	root := t.TempDir()
	dstData, dstCaddy := filepath.Join(root, "data"), filepath.Join(root, "caddyhome")
	if err := os.MkdirAll(dstData, 0o711); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(filepath.Join(dstData, "proxypanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`INSERT INTO users VALUES('admin','$2a$10$neu')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	writeTestFile(t, filepath.Join(dstData, "initial-admin-password"), "neu")
	writeTestFile(t, filepath.Join(dstData, "caddy", "caddy.json"), "{}")
	writeTestFile(t, filepath.Join(dstCaddy, caddyDataSubdir, "certificates", "alt.crt"), "alt")
	writeTestFile(t, filepath.Join(dstCaddy, ".bashrc"), "bleibt")

	calls := map[string]chownCall{}
	opt := importOptions{chown: func(p, user, group string) error {
		calls[p] = chownCall{user, group}
		return nil
	}}
	if _, err := importMigration(bytes.NewReader(buf.Bytes()), dstData, dstCaddy, opt); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("ohne -force: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstData, "initial-admin-password")); err != nil {
		t.Fatal("ohne -force darf nichts ersetzt werden")
	}
	opt.Force = true
	rep, err = importMigration(bytes.NewReader(buf.Bytes()), dstData, dstCaddy, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Disabled) != 1 {
		t.Fatalf("Bericht: %+v", rep)
	}

	for _, gone := range []string{"initial-admin-password", "caddy/caddy.json", "proxypanel.db-wal"} {
		if _, err := os.Stat(filepath.Join(dstData, gone)); !os.IsNotExist(err) {
			t.Errorf("%s sollte fehlen: %v", gone, err)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join(dstData, "auth", "secret")); string(raw) != "hmac" {
		t.Errorf("auth/secret: %q", raw)
	}
	if fi, err := os.Stat(filepath.Join(dstData, "geoip.mmdb")); err != nil || fi.ModTime().Year() != 2026 || fi.ModTime().Month() != 10 {
		t.Errorf("geoip.mmdb soll sein Alter behalten: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dstCaddy, caddyDataSubdir, "certificates", "alt.crt")); !os.IsNotExist(err) {
		t.Error("alter Caddy-Speicher sollte ersetzt sein")
	}
	if raw, _ := os.ReadFile(filepath.Join(dstCaddy, caddyDataSubdir, "certificates", "acme", "nas.example.de", "nas.example.de.crt")); string(raw) != "CRT" {
		t.Error("Zertifikat fehlt im Caddy-Speicher")
	}
	if raw, _ := os.ReadFile(filepath.Join(dstCaddy, ".bashrc")); string(raw) != "bleibt" {
		t.Error("Rest von /var/lib/caddy sollte bleiben")
	}
	for _, d := range []string{dstData, dstCaddy} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), migrationStage) {
				t.Errorf("Zwischenstand liegt noch: %s", e.Name())
			}
		}
	}
	for _, d := range []string{"acme-export", "tmp", "streams", "caddy/status"} {
		if fi, err := os.Stat(filepath.Join(dstData, d)); err != nil || !fi.IsDir() {
			t.Errorf("%s fehlt", d)
		}
	}

	// Besitzer nach Rolle, Rechte wie install.sh.
	for rel, want := range map[string]chownCall{
		"":                    {"proxypanel", "caddy"},
		"proxypanel.db":       {"proxypanel", "proxypanel"},
		"auth/secret":         {"proxypanel", "proxypanel"},
		"caddy":               {"proxypanel", "caddy"},
		"caddy/certs/1.key":   {"proxypanel", "caddy"},
		"acme-export":         {"caddy", "proxypanel-certs"},
		"../caddyhome/.local": {"caddy", "caddy"},
		"../caddyhome/" + caddyDataSubdir + "/acme/account.json": {"caddy", "caddy"},
	} {
		p := filepath.Clean(filepath.Join(dstData, rel))
		if got := calls[p]; got != want {
			t.Errorf("Besitzer %s: %+v, erwartet %+v", rel, got, want)
		}
	}
	for rel, want := range map[string]os.FileMode{
		"":                  0o711,
		"proxypanel.db":     0o600,
		"auth":              0o700,
		"caddy":             os.ModeSetgid | 0o750,
		"caddy/certs/1.key": 0o640,
		"acme-export":       os.ModeSetgid | 0o750,
	} {
		fi, err := os.Stat(filepath.Join(dstData, rel))
		if err != nil || fi.Mode()&(os.ModePerm|os.ModeSetgid) != want {
			t.Errorf("Rechte %s: %v, erwartet %v (%v)", rel, fi.Mode(), want, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dstCaddy, caddyDataSubdir, "acme", "account.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("Caddy-Speicher: %v", fi.Mode())
	}

	// Datenbank: alte Hosts im neuen Schema, Panel-Host aus, Sitzungen und Log-Position weg.
	db, err = OpenDB(filepath.Join(dstData, "proxypanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hosts, err := db.ListHosts(db.sql)
	if err != nil || len(hosts) != 4 {
		t.Fatalf("%+v %v", hosts, err)
	}
	for _, h := range hosts {
		if want := h.ID != 1; h.Enabled != want || h.SecurityHeaders != secHeadersBasic {
			t.Errorf("Host %d: enabled=%v headers=%q", h.ID, h.Enabled, h.SecurityHeaders)
		}
	}
	var n int
	db.sql.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n)
	if n != 0 {
		t.Errorf("Sitzungen: %d", n)
	}
	if v, _ := getSetting(db.sql, "tail_offset"); v != "" {
		t.Errorf("tail_offset: %q", v)
	}
	if v, _ := getSetting(db.sql, "geo_mode"); v != "block" {
		t.Errorf("Einstellungen verloren: geo_mode=%q", v)
	}
	var hash string
	db.sql.QueryRow(`SELECT pw_hash FROM users WHERE username='admin'`).Scan(&hash)
	if hash != "$2a$10$alt" {
		t.Errorf("Benutzer: %q", hash)
	}
}

func TestMigrationImportRejectsUnsafeArchives(t *testing.T) {
	build := func(entries ...*tar.Header) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, h := range entries {
			body := ""
			if h.Name == migrationMetaName {
				body = `{"format":1}`
			} else if h.Typeflag == tar.TypeReg {
				body = "x"
			}
			h.Size = int64(len(body))
			if h.Mode == 0 {
				h.Mode = 0o600
			}
			tw.WriteHeader(h)
			tw.Write([]byte(body))
		}
		tw.Close()
		gz.Close()
		return buf.Bytes()
	}
	meta := &tar.Header{Typeflag: tar.TypeReg, Name: migrationMetaName}
	for name, raw := range map[string][]byte{
		"Ausbruch":       build(meta, &tar.Header{Typeflag: tar.TypeReg, Name: "data/../../evil"}),
		"absolut":        build(meta, &tar.Header{Typeflag: tar.TypeReg, Name: "/etc/evil"}),
		"Verweis":        build(meta, &tar.Header{Typeflag: tar.TypeSymlink, Name: "data/link", Linkname: "/etc/passwd"}),
		"fremder Ordner": build(meta, &tar.Header{Typeflag: tar.TypeReg, Name: "etc/passwd"}),
		"ohne Meta":      build(&tar.Header{Typeflag: tar.TypeReg, Name: "data/proxypanel.db"}),
		"kein gzip":      []byte("kein Archiv"),
	} {
		root := t.TempDir()
		dstData, dstCaddy := filepath.Join(root, "a", "data"), filepath.Join(root, "a", "caddy")
		writeTestFile(t, filepath.Join(dstData, "proxypanel.db"), "bleibt")
		os.MkdirAll(dstCaddy, 0o700)
		opt := importOptions{Force: true, chown: func(string, string, string) error { return nil }}
		if _, err := importMigration(bytes.NewReader(raw), dstData, dstCaddy, opt); err == nil {
			t.Errorf("%s: angenommen", name)
		}
		if b, _ := os.ReadFile(filepath.Join(dstData, "proxypanel.db")); string(b) != "bleibt" {
			t.Errorf("%s: Ziel verändert", name)
		}
		if _, err := os.Stat(filepath.Join(root, "evil")); err == nil {
			t.Errorf("%s: außerhalb geschrieben", name)
		}
		for _, d := range []string{dstData, dstCaddy} {
			entries, _ := os.ReadDir(d)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), migrationStage) {
					t.Errorf("%s: Zwischenstand liegt noch", name)
				}
			}
		}
	}
}
