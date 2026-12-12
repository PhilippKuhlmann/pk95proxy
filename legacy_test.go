package main

// Umstellung vom früheren technischen Namen "proxypanel" (bis 1.11): Verzeichnisse, Variablen,
// Datenbank, nftables-Tabellen, Cookies, Export-Archive und die Installation (migrate-name.sh).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestLayoutDirs(t *testing.T) {
	mk := func(t *testing.T, root string, paths ...string) {
		for _, p := range paths {
			if strings.HasSuffix(p, "/") {
				if err := os.MkdirAll(root+p, 0o755); err != nil {
					t.Fatal(err)
				}
				continue
			}
			writeTestFile(t, root+p, "x")
		}
	}
	cases := []struct {
		name   string
		paths  []string
		link   bool // /var/lib/proxypanel als Verweis (nach install.sh)
		legacy bool
	}{
		{name: "neu installiert", legacy: false},
		{name: "neuer Core-Katalog, leeres Volume", paths: []string{"/var/lib/pk95proxy/"}, legacy: false},
		{name: "alter Core-Katalog, leeres Volume", paths: []string{"/var/lib/proxypanel/"}, legacy: true},
		// Das VOLUME des Images legt das neue Verzeichnis leer an, die Daten liegen im alten.
		{name: "alter Core-Katalog mit Daten", paths: []string{"/var/lib/pk95proxy/", "/var/lib/proxypanel/proxypanel.db"}, legacy: true},
		{name: "alte Installation, nur Programm ersetzt", paths: []string{"/var/lib/proxypanel/proxypanel.db", "/var/lib/proxypanel-agent/status.json"}, legacy: true},
		{name: "neuer Katalog, Datenbank noch alt benannt", paths: []string{"/var/lib/pk95proxy/proxypanel.db", "/var/lib/proxypanel/"}, legacy: false},
		{name: "umgestellt", paths: []string{"/var/lib/pk95proxy/pk95proxy.db", "/var/lib/proxypanel/"}, legacy: false},
		{name: "nach install.sh", paths: []string{"/var/lib/pk95proxy/pk95proxy.db"}, link: true, legacy: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			mk(t, root, c.paths...)
			if c.link {
				if err := os.MkdirAll(root+"/var/lib", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(root+"/var/lib/pk95proxy", root+"/var/lib/proxypanel"); err != nil {
					t.Fatal(err)
				}
			}
			data, agent := layoutDirs(root)
			if want := map[bool]string{true: legacyDataDir, false: dataDirPath}[c.legacy]; data != want {
				t.Errorf("Daten %s, erwartet %s", data, want)
			}
			if want := map[bool]string{true: legacyAgentDir, false: agentDirPath}[c.legacy]; agent != want {
				t.Errorf("Agent %s, erwartet %s", agent, want)
			}
		})
	}
}

func TestEnvValueFallsBackToLegacyName(t *testing.T) {
	t.Setenv("PROXYPANEL_LISTEN", "0.0.0.0:8090")
	if got := envValue("LISTEN"); got != "0.0.0.0:8090" {
		t.Errorf("früherer Name: %q", got)
	}
	t.Setenv("PK95PROXY_LISTEN", "127.0.0.1:9000")
	if got := envValue("LISTEN"); got != "127.0.0.1:9000" {
		t.Errorf("neuer Name hat Vorrang: %q", got)
	}
	// Auch leer gesetzt zählt der neue Name.
	t.Setenv("PK95PROXY_LISTEN", "")
	if got := envValue("LISTEN"); got != "" {
		t.Errorf("leer gesetzt: %q", got)
	}

	// Container: Caddy bekommt auch die früheren Variablen nicht.
	env := childEnv([]string{"PATH=/bin", "PROXYPANEL_CERTS_GID=2001", "PK95PROXY_LISTEN=x", "PK95_CORE_TOKEN=t"}, envCaddy)
	if len(env) != 1 || env[0] != "PATH=/bin" {
		t.Errorf("Caddy: %v", env)
	}
}

// legacyDBWithWAL legt proxypanel.db an und kopiert sie mitsamt WAL, solange sie offen ist. Die
// Zeile "probe" steht dann nur im WAL, wie nach einem Absturz des alten Panels.
func legacyDBWithWAL(t *testing.T) (dir string) {
	t.Helper()
	live := t.TempDir()
	db, err := OpenDB(filepath.Join(live, legacyDBName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.sql.SetMaxOpenConns(1)
	if _, err := db.sql.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`INSERT INTO settings(key,value) VALUES('probe','im-wal')`); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(filepath.Join(live, legacyDBName+suffix))
		if err != nil {
			t.Fatal(err)
		}
		if suffix == "-wal" && len(raw) == 0 {
			t.Fatal("WAL ist leer, der Test prüft so nichts")
		}
		if err := os.WriteFile(filepath.Join(dir, legacyDBName+suffix), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func probeValue(t *testing.T, path string) string {
	t.Helper()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v, _ := getSetting(db.sql, "probe")
	return v
}

func TestRenameLegacyDBKeepsWAL(t *testing.T) {
	dir := legacyDBWithWAL(t)
	if err := renameLegacyDB(dir); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{legacyDBName, legacyDBName + "-wal", legacyDBName + "-shm"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Errorf("%s liegt noch: %v", gone, err)
		}
	}
	if v := probeValue(t, filepath.Join(dir, dbFileName)); v != "im-wal" {
		t.Errorf("Zeile aus dem WAL fehlt: %q", v)
	}
	// Ein zweiter Lauf tut nichts.
	if err := renameLegacyDB(dir); err != nil {
		t.Fatal(err)
	}
}

// Abbruch nach dem Umbenennen der Begleitdateien: Das WAL unter dem neuen Namen bleibt erhalten.
func TestRenameLegacyDBAfterInterruption(t *testing.T) {
	dir := legacyDBWithWAL(t)
	if err := os.Rename(filepath.Join(dir, legacyDBName+"-wal"), filepath.Join(dir, dbFileName+"-wal")); err != nil {
		t.Fatal(err)
	}
	if err := renameLegacyDB(dir); err != nil {
		t.Fatal(err)
	}
	if v := probeValue(t, filepath.Join(dir, dbFileName)); v != "im-wal" {
		t.Errorf("WAL überschrieben: %q", v)
	}
}

func TestRenameLegacyDBLeavesBothWhenNewExists(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, legacyDBName), "alt")
	writeTestFile(t, filepath.Join(dir, dbFileName), "neu")
	if err := renameLegacyDB(dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{legacyDBName: "alt", dbFileName: "neu"} {
		if raw, _ := os.ReadFile(filepath.Join(dir, name)); string(raw) != want {
			t.Errorf("%s: %q", name, raw)
		}
	}
}

// Start mit einem Datenverzeichnis von 1.11: dieselben Daten, kein neues Admin-Konto.
func TestNewAppTakesOverLegacyDatabase(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenDB(filepath.Join(dir, legacyDBName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`INSERT INTO users(username,pw_hash) VALUES('admin','$2a$10$bisher')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`INSERT INTO settings(key,value) VALUES('acme_email','admin@example.com')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	a := newApp(Config{DataDir: dir, AccessLog: filepath.Join(dir, "access.log"), CaddyConfig: filepath.Join(dir, "caddy", "caddy.json"), AgentDir: t.TempDir()})
	defer a.db.Close()
	if _, err := os.Stat(filepath.Join(dir, legacyDBName)); !os.IsNotExist(err) {
		t.Errorf("%s nicht umbenannt: %v", legacyDBName, err)
	}
	if _, err := os.Stat(a.initialPasswordPath()); !os.IsNotExist(err) {
		t.Error("neues Startpasswort angelegt: Das wäre eine leere Instanz")
	}
	var hash string
	if err := a.db.sql.QueryRow(`SELECT pw_hash FROM users WHERE username='admin'`).Scan(&hash); err != nil || hash != "$2a$10$bisher" {
		t.Errorf("Admin-Konto: %q %v", hash, err)
	}
	if v, _ := getSetting(a.db.sql, "acme_email"); v != "admin@example.com" {
		t.Errorf("Einstellung fehlt: %q", v)
	}
}

// Jedes Regelwerk löscht seine Tabelle unter dem früheren Namen im selben nft-Lauf, nach der neuen.
func TestNftRulesReplaceLegacyTables(t *testing.T) {
	r := []addrRange{{netip.MustParseAddr("203.0.113.0"), netip.MustParseAddr("203.0.113.255")}}
	for _, c := range []struct{ name, rules, table, legacy string }{
		{"Länder", buildFirewallRules(geoModeBlock, r, nil), firewallTable, legacyFirewallTable},
		{"Länder leer", buildFirewallRules(geoModeBlock, nil, nil), firewallTable, legacyFirewallTable},
		{"IP-Sperre", buildBanRules(r, nil), banTable, legacyBanTable},
		{"Blocklisten", buildBlocklistRules(r, nil), blocklistTable, legacyBlocklistTable},
	} {
		drop := "table inet " + c.legacy + "\ndelete table inet " + c.legacy + "\n"
		if !strings.Contains(c.rules, drop) {
			t.Errorf("%s: alte Tabelle wird nicht gelöscht:\n%s", c.name, c.rules)
		}
		if strings.Index(c.rules, drop) < strings.Index(c.rules, "table inet "+c.table) {
			t.Errorf("%s: alte Tabelle vor der neuen gelöscht", c.name)
		}
		if strings.Count(c.rules, c.legacy) != 2 {
			t.Errorf("%s: alter Name nur zum Löschen erwartet:\n%s", c.name, c.rules)
		}
	}
}

func TestLegacySessionCookieStillValid(t *testing.T) {
	_, h := uiApp(t)
	token := login(t, h)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: legacySessionCookie, Value: token})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("Sitzung unter dem früheren Cookie-Namen: %d", w.Code)
	}
}

// rewriteArchive benennt Einträge eines Export-Archivs um.
func rewriteArchive(t *testing.T, raw []byte, rename map[string]string) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	tw := tar.NewWriter(gw)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if n, ok := rename[h.Name]; ok {
			h.Name = n
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(tw, tr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Archive von "proxypanel export" (bis 1.11) enthalten data/proxypanel.db.
func TestImportLegacyArchive(t *testing.T) {
	srcData, srcCaddy := oldInstall(t)
	var buf bytes.Buffer
	meta := migrationMeta{Format: migrationFormat, Created: time.Now(), SourceHost: "95", SourceAddrs: []string{"192.0.2.95"}}
	if _, err := exportMigration(&buf, srcData, srcCaddy, meta); err != nil {
		t.Fatal(err)
	}
	old := rewriteArchive(t, buf.Bytes(), map[string]string{migrationData + dbFileName: migrationData + legacyDBName})
	if names := strings.Join(archiveNames(t, old), " "); !strings.Contains(names, "data/proxypanel.db") {
		t.Fatalf("Archiv: %s", names)
	}

	root := t.TempDir()
	dstData, dstCaddy := filepath.Join(root, "data"), filepath.Join(root, "caddyhome")
	for _, d := range []string{dstData, dstCaddy} {
		if err := os.MkdirAll(d, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	noChown := importOptions{chown: func(string, string, string) error { return nil }}
	rep, err := importMigration(bytes.NewReader(old), dstData, dstCaddy, noChown)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hosts != 4 {
		t.Errorf("Bericht: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(dstData, legacyDBName)); !os.IsNotExist(err) {
		t.Errorf("%s liegt noch: %v", legacyDBName, err)
	}
	db, err := OpenDB(filepath.Join(dstData, dbFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.sql.QueryRow(`SELECT COUNT(*) FROM hosts`).Scan(&n); err != nil || n != 4 {
		t.Errorf("Hosts: %d %v", n, err)
	}

	// Ein Ziel mit Datenbank unter dem alten Namen gilt als belegt.
	again := t.TempDir()
	writeTestFile(t, filepath.Join(again, legacyDBName), "x")
	if _, err := importMigration(bytes.NewReader(old), again, dstCaddy, noChown); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Errorf("belegtes Ziel: %v", err)
	}
}

// migrateNameEnv baut ein Wurzelverzeichnis und Attrappen für systemctl, id, getent, usermod und
// groupmod. Benutzer und Gruppen sind Dateien in state, Aufrufe stehen in calls.
func migrateNameEnv(t *testing.T) (root, state, calls string, env []string) {
	t.Helper()
	base := t.TempDir()
	root, state, calls = filepath.Join(base, "root"), filepath.Join(base, "state"), filepath.Join(base, "calls")
	bin := filepath.Join(base, "bin")
	for _, d := range []string{root, state, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stubs := map[string]string{
		"systemctl": `echo "systemctl $*" >> "$CALLS"`,
		"id":        `[ -f "$STATE/user-$1" ]`,
		"getent":    `[ "$1" = group ] && [ -f "$STATE/group-$2" ]`,
		// usermod -l neu -d verzeichnis alt
		"usermod": `echo "usermod $*" >> "$CALLS"; mv "$STATE/user-$5" "$STATE/user-$2"`,
		// groupmod -n neu alt
		"groupmod": `echo "groupmod $*" >> "$CALLS"; mv "$STATE/group-$3" "$STATE/group-$2"`,
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env = []string{"PATH=" + bin + ":/usr/bin:/bin", "PK95PROXY_ROOT=" + root, "STATE=" + state, "CALLS=" + calls}
	return root, state, calls, env
}

func runMigrateName(t *testing.T, env []string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", "deploy/migrate-name.sh")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestMigrateNameScript(t *testing.T) {
	root, state, calls, env := migrateNameEnv(t)
	units := filepath.Join(root, "etc", "systemd", "system")
	for _, u := range []string{"proxypanel.service", "proxypanel-agent.service", "proxypanel-agent.path", "proxypanel-update.timer",
		"proxypanel-streams.service", "proxypanel-geoip.timer", "caddy.service"} {
		writeTestFile(t, filepath.Join(units, u), "[Unit]")
	}
	writeTestFile(t, filepath.Join(root, "var/lib/proxypanel/proxypanel.db"), "datenbank")
	writeTestFile(t, filepath.Join(root, "var/lib/proxypanel/acme-export/mail.example.com/privkey.pem"), "schlüssel")
	writeTestFile(t, filepath.Join(root, "var/lib/proxypanel-agent/status.json"), "{}")
	writeTestFile(t, filepath.Join(root, "var/lib/proxypanel-agent/proxypanel.prev"), "bin")
	writeTestFile(t, filepath.Join(root, "usr/local/bin/proxypanel"), "bin")
	writeTestFile(t, filepath.Join(root, "usr/local/sbin/proxypanel-update-geoip"), "sh")
	for _, f := range []string{"user-proxypanel", "group-proxypanel", "group-proxypanel-certs", "user-caddy", "group-caddy"} {
		writeTestFile(t, filepath.Join(state, f), "")
	}

	out, err := runMigrateName(t, env)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for path, want := range map[string]string{
		"var/lib/pk95proxy/proxypanel.db":                            "datenbank",
		"var/lib/pk95proxy/acme-export/mail.example.com/privkey.pem": "schlüssel",
		"var/lib/pk95proxy-agent/status.json":                        "{}",
		"var/lib/pk95proxy-agent/pk95proxy.prev":                     "bin",
		"etc/systemd/system/caddy.service":                           "[Unit]",
	} {
		if raw, err := os.ReadFile(filepath.Join(root, path)); err != nil || string(raw) != want {
			t.Errorf("%s: %q %v", path, raw, err)
		}
	}
	for old, target := range map[string]string{"var/lib/proxypanel": "/var/lib/pk95proxy", "var/lib/proxypanel-agent": "/var/lib/pk95proxy-agent"} {
		if got, err := os.Readlink(filepath.Join(root, old)); err != nil || got != target {
			t.Errorf("Verweis %s: %q %v", old, got, err)
		}
	}
	for _, gone := range []string{"etc/systemd/system/proxypanel.service", "etc/systemd/system/proxypanel-agent.path",
		"etc/systemd/system/proxypanel-agent.service", "etc/systemd/system/proxypanel-update.timer",
		"usr/local/bin/proxypanel", "usr/local/sbin/proxypanel-update-geoip"} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s sollte weg sein: %v", gone, err)
		}
	}
	entries, _ := os.ReadDir(state)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if got := strings.Join(names, " "); got != "group-caddy group-pk95proxy group-pk95proxy-certs user-caddy user-pk95proxy" {
		t.Errorf("Benutzer und Gruppen: %s", got)
	}
	log, _ := os.ReadFile(calls)
	for _, want := range []string{"systemctl stop proxypanel.service", "systemctl stop proxypanel-agent.path", "systemctl disable proxypanel-agent.service",
		"usermod -l pk95proxy -d /var/lib/pk95proxy proxypanel", "groupmod -n pk95proxy-certs proxypanel-certs"} {
		if !strings.Contains(string(log), want+"\n") {
			t.Errorf("Aufruf fehlt: %s\n%s", want, log)
		}
	}
	// Aus Agent und nächtlichem Update kann das Skript selbst laufen: die nie anhalten.
	for _, never := range []string{"stop proxypanel-agent.service", "stop proxypanel-update.service"} {
		if strings.Contains(string(log), never) {
			t.Errorf("%s beendete das laufende Update\n%s", never, log)
		}
	}

	// Zweiter Lauf: nichts mehr zu tun.
	before := string(log)
	if out, err := runMigrateName(t, env); err != nil || out != "" {
		t.Errorf("zweiter Lauf: %v %q", err, out)
	}
	if after, _ := os.ReadFile(calls); string(after) != before {
		t.Errorf("zweiter Lauf ruft auf:\n%s", strings.TrimPrefix(string(after), before))
	}
}

func TestMigrateNameScriptNoop(t *testing.T) {
	_, _, calls, env := migrateNameEnv(t)
	if out, err := runMigrateName(t, env); err != nil || out != "" {
		t.Errorf("ohne alte Installation: %v %q", err, out)
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Error("ohne alte Installation darf nichts aufgerufen werden")
	}
}

// Liegen altes und neues Verzeichnis nebeneinander, wird nichts zusammengeworfen.
func TestMigrateNameScriptConflict(t *testing.T) {
	root, _, _, env := migrateNameEnv(t)
	writeTestFile(t, filepath.Join(root, "var/lib/proxypanel/proxypanel.db"), "alt")
	writeTestFile(t, filepath.Join(root, "var/lib/pk95proxy/pk95proxy.db"), "neu")
	out, err := runMigrateName(t, env)
	if err == nil || !strings.Contains(out, "gibt es schon") || !strings.Contains(out, "Umstellung abgebrochen") {
		t.Errorf("%v\n%s", err, out)
	}
	if raw, _ := os.ReadFile(filepath.Join(root, "var/lib/proxypanel/proxypanel.db")); string(raw) != "alt" {
		t.Error("altes Verzeichnis verändert")
	}
}

// install.sh stellt erst nach dem Bau um (ein Fehler dort lässt die alte Installation stehen) und
// vor dem Anlegen von Benutzer und Verzeichnissen. Der Entrypoint nimmt die Verzeichnisse vom
// Programm und die frühere Variable für die Gruppen-ID.
func TestInstallAndEntrypointHandleLegacyNames(t *testing.T) {
	raw, err := os.ReadFile("deploy/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	build, migrate, user := strings.Index(s, "mv pk95proxy.new pk95proxy"), strings.Index(s, "sh deploy/migrate-name.sh"), strings.Index(s, "id pk95proxy ")
	if build < 0 || migrate < 0 || user < 0 || !(build < migrate && migrate < user) {
		t.Errorf("Reihenfolge Bau %d, Umstellung %d, Benutzer %d", build, migrate, user)
	}
	for _, want := range []string{"${PROXYPANEL_GO:-}", "${PROXYPANEL_UPDATE_DEPS:-}", "systemctl start --no-block pk95proxy-firewall.service"} {
		if !strings.Contains(s, want) {
			t.Errorf("install.sh: %s fehlt", want)
		}
	}
	entry, err := os.ReadFile("deploy/container-entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`eval "$(/usr/local/bin/pk95proxy paths)"`, "${PROXYPANEL_CERTS_GID:-}"} {
		if !strings.Contains(string(entry), want) {
			t.Errorf("Entrypoint: %s fehlt", want)
		}
	}
	for _, line := range strings.Split(string(entry), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "/var/lib/pk95proxy") {
			t.Errorf("Entrypoint mit festem Datenverzeichnis statt $DATA: %s", line)
		}
	}
}

// Konfiguration aus 1.12 (mit lokaler CA): Vor dem Start von Caddy fallen pki, Issuer "internal"
// und das Ersatzzertifikat weg, Hosts und Let's Encrypt bleiben.
func TestStripInternalCA(t *testing.T) {
	old := `{"admin":{"listen":"localhost:2019"},"apps":{
		"http":{"servers":{"https":{"listen":[":443"],"routes":[{"match":[{"host":["app.example.com"]}],"terminal":true}],
			"tls_connection_policies":[{"match":{"sni":["app.example.com"]},"protocol_min":"tls1.3"},{"default_sni":"pk95proxy-default.internal","fallback_sni":"pk95proxy-default.internal"}]},
			"http":{"listen":[":80"],"routes":[]}}},
		"pki":{"certificate_authorities":{"local":{"install_trust":false}}},
		"tls":{"automation":{"policies":[{"subjects":["app.example.com"],"issuers":[{"module":"acme","email":"admin@example.com"}]},
			{"subjects":["pk95proxy-default.internal"],"issuers":[{"module":"internal"}]}]},
			"certificates":{"automate":["pk95proxy-default.internal","mail.example.com"],"load_files":[{"certificate":"/c.pem","key":"/k.pem","format":"pem"}]}}},
		"logging":{"logs":{"access":{"writer":{"roll_size_mb":100}}}}}`
	out, changed := stripInternalCA([]byte(old))
	if !changed {
		t.Fatal("nichts entfernt")
	}
	s := string(out)
	for _, gone := range []string{`"pki"`, `"internal"`, legacyDefaultCertName} {
		if strings.Contains(s, gone) {
			t.Errorf("%s noch da:\n%s", gone, s)
		}
	}
	for _, kept := range []string{`"app.example.com"`, `"module": "acme"`, `"mail.example.com"`, `"load_files"`, `"protocol_min": "tls1.3"`, `"roll_size_mb": 100`} {
		if !strings.Contains(s, kept) {
			t.Errorf("%s fehlt:\n%s", kept, s)
		}
	}
	if again, changed := stripInternalCA(out); changed || string(again) != s {
		t.Error("zweiter Lauf ändert")
	}

	// Eine Konfiguration ab 1.13 bleibt unverändert, ebenso Unlesbares.
	cur, err := BuildCaddyConfig(nil, Settings{InternalRanges: []string{"10.0.0.0/8"}, DefaultAction: defaultAction404}, "/tmp/a")
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range [][]byte{cur, []byte("kein json"), []byte(`{"apps":null}`)} {
		if out, changed := stripInternalCA(in); changed || !bytes.Equal(out, in) {
			t.Errorf("geändert: %s", in)
		}
	}

	// Datei: Rechte bleiben, fehlende Datei ist kein Fehler.
	path := filepath.Join(t.TempDir(), "caddy.json")
	if err := cleanCaddyConfigFile(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := cleanCaddyConfigFile(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("Rechte: %v %v", fi.Mode(), err)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), `"pki"`) {
		t.Error("Datei nicht bereinigt")
	}
}
