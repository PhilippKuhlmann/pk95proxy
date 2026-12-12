// Umzug einer bestehenden Installation (deploy/install.sh) in den Container unter PK95 Core:
// "pk95proxy export" packt auf dem alten System Datenbank, Panel-Dateien und Caddys Speicher
// in ein Archiv, "pk95proxy import" spielt es im Image auf die Volumes des neuen ein.
package main

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	migrationFormat   = 1
	migrationMetaName = "pk95-proxy-export.json"
	migrationData     = "data/"  // → /var/lib/pk95proxy
	migrationCaddy    = "caddy/" // → /var/lib/caddy/.local/share/caddy
	caddyDataSubdir   = ".local/share/caddy"
	migrationStage    = ".import-"
	// Grenze für das entpackte Archiv: Schutz vor einem Archiv, das den Datenträger füllt.
	maxMigrationBytes = 8 << 30
	// Dort lauschte das alte Panel. Im Container (Host-Netz) liegt auf 8080 PK95 Core.
	oldPanelPort = 8080
)

// Nicht ins Archiv: Die Datenbank kommt als Schnappschuss, der Rest entsteht im Container neu
// (caddy.json aus der Datenbank, acme-export aus Caddys Speicher, tmp ist Arbeitsplatz).
var migrationSkip = map[string]bool{
	dbFileName: true, dbFileName + "-wal": true, dbFileName + "-shm": true, dbFileName + "-journal": true,
	legacyDBName: true, legacyDBName + "-wal": true, legacyDBName + "-shm": true, legacyDBName + "-journal": true,
	"initial-admin-password": true, "caddy/caddy.json": true, "tmp": true, acmeExportDirName: true,
}

type migrationMeta struct {
	Format        int       `json:"format"`
	Created       time.Time `json:"created"`
	SourceHost    string    `json:"source_host"`
	SourceVersion string    `json:"source_version"`
	// Adressen des alten Systems: Hosts, die dorthin zeigen, laufen nach dem Umzug ins Leere.
	SourceAddrs []string `json:"source_addrs"`
}

// migrationReport fasst zusammen, was der Nutzer vor oder nach dem Umzug wissen muss.
type migrationReport struct {
	Hosts       int
	Enabled     int
	Local       []string // Ziel auf dem alten Rechner selbst
	Disabled    []string // beim Import abgeschaltet (Ziel war das alte Panel, jetzt Core)
	Streams     []string // Streams mit Ziel auf dem alten Rechner
	AcmeExports []string // Zertifikate, die Skripte womöglich vom alten Rechner abholen
	CustomCerts int
}

// --- Export ------------------------------------------------------------------

func runExport(args []string) {
	fl := flag.NewFlagSet("export", flag.ExitOnError)
	out := fl.String("o", "pk95-proxy-export-"+time.Now().Format("20060102-1504")+".tar.gz", "Zieldatei, - für die Standardausgabe")
	dataDir := fl.String("data", defaultDataDir, "Datenverzeichnis des Panels")
	caddyHome := fl.String("caddy-home", "/var/lib/caddy", "Home-Verzeichnis von Caddy")
	_ = fl.Parse(args)
	if fl.NArg() != 0 {
		log.Fatal("Aufruf: pk95proxy export [-o datei|-]")
	}
	meta := migrationMeta{Format: migrationFormat, Created: time.Now().UTC(), SourceVersion: version, SourceAddrs: ownAddrs()}
	meta.SourceHost, _ = os.Hostname()

	var w io.Writer = os.Stdout
	if *out == "-" {
		if isTerminal(os.Stdout) {
			log.Fatal("Das Archiv ist binär: mit -o datei speichern oder weiterleiten (… | ssh …)")
		}
	} else {
		// Enthält private Schlüssel und Passwort-Hashes: nur für root lesbar.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		w = f
		defer f.Close()
	}
	rep, err := exportMigration(w, *dataDir, *caddyHome, meta)
	if err != nil {
		if *out != "-" {
			os.Remove(*out)
		}
		log.Fatalf("Export: %v", err)
	}
	if f, ok := w.(*os.File); ok && f != os.Stdout {
		if err := f.Close(); err != nil {
			os.Remove(*out)
			log.Fatalf("Export: %v", err)
		}
		fmt.Fprintf(os.Stderr, "Archiv: %s\n", *out)
	}
	printMigrationReport(os.Stderr, rep, false)
}

// exportMigration schreibt das Archiv. Die Datenbank kommt per VACUUM INTO: ein in sich stimmiger
// Stand, auch während Panel und Caddy weiterlaufen.
func exportMigration(w io.Writer, dataDir, caddyHome string, meta migrationMeta) (migrationReport, error) {
	var rep migrationReport
	src := dbPath(dataDir)
	if _, err := os.Stat(src); err != nil {
		return rep, err
	}
	tmp, err := os.MkdirTemp("", "pk95-export-")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, dbFileName)
	if err := snapshotDB(src, snap); err != nil {
		return rep, fmt.Errorf("Schnappschuss der Datenbank: %w", err)
	}
	// Prüft zugleich, dass dieser Stand die Datenbank fehlerfrei übernimmt.
	if rep, err = prepareMigrationDB(snap, meta.SourceAddrs, false); err != nil {
		return rep, err
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := tarBytes(tw, migrationMetaName, raw, meta.Created); err != nil {
		return rep, err
	}
	if err := tarFile(tw, migrationData+dbFileName, snap); err != nil {
		return rep, err
	}
	err = filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dataDir, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if migrationSkip[rel] || strings.HasPrefix(d.Name(), ".tmp-") || strings.HasPrefix(d.Name(), migrationStage) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		return tarEntry(tw, migrationData+rel, p, d)
	})
	if err != nil {
		return rep, err
	}
	storage := filepath.Join(caddyHome, caddyDataSubdir)
	if _, err := os.Stat(storage); err == nil {
		err = filepath.WalkDir(storage, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(storage, p)
			rel = filepath.ToSlash(rel)
			if rel == "." {
				return nil
			}
			if rel == "locks" {
				return filepath.SkipDir
			}
			return tarEntry(tw, migrationCaddy+rel, p, d)
		})
		if err != nil {
			return rep, err
		}
	}
	if err := tw.Close(); err != nil {
		return rep, err
	}
	return rep, gz.Close()
}

func snapshotDB(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(30000)")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`VACUUM INTO '` + strings.ReplaceAll(dst, "'", "''") + `'`)
	return err
}

func tarEntry(tw *tar.Writer, name, p string, d fs.DirEntry) error {
	switch {
	case d.IsDir():
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o700, ModTime: fi.ModTime()})
	case d.Type().IsRegular():
		return tarFile(tw, name, p)
	default:
		log.Printf("Übersprungen (keine normale Datei): %s", p)
		return nil
	}
}

func tarFile(tw *tar.Writer, name, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: fi.Size(), ModTime: fi.ModTime()}); err != nil {
		return err
	}
	// Wächst die Datei währenddessen, zählt der Stand von Stat.
	_, err = io.CopyN(tw, f, fi.Size())
	return err
}

func tarBytes(tw *tar.Writer, name string, data []byte, mod time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: mod}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func ownAddrs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// --- Datenbank: Übernahme prüfen, Bericht, Bereinigung -------------------------

// prepareMigrationDB öffnet die Datenbank wie das Panel beim Start (Schema, alle Migrationen),
// prüft sie und erstellt den Bericht. Mit apply bereinigt sie zusätzlich für den Container.
func prepareMigrationDB(path string, sourceAddrs []string, apply bool) (migrationReport, error) {
	var rep migrationReport
	db, err := OpenDB(path)
	if err != nil {
		return rep, fmt.Errorf("Datenbank: %w", err)
	}
	defer db.Close()
	for _, m := range []func(*sql.DB) error{migrateHostAccess, migrateHostPasswords, migrateInternalNetworks} {
		if err := m(db.sql); err != nil {
			return rep, fmt.Errorf("Datenbank-Migration: %w", err)
		}
	}
	var check string
	if err := db.sql.QueryRow(`PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		return rep, fmt.Errorf("Datenbank beschädigt: %s %v", check, err)
	}
	rep, disable, err := inspectMigration(db.sql, sourceAddrs)
	if err != nil || !apply {
		return rep, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	// Anmeldungen am alten Panel gelten nicht weiter (im Core-Modus gibt es kein Login).
	// Benutzer und Passwort-Hash bleiben: Sie stören nicht und gelten wieder, falls das Panel
	// einmal ohne Core läuft. Die Position im alten Access-Log passt nicht zum neuen.
	for _, stmt := range []string{
		`DELETE FROM sessions`,
		`DELETE FROM settings WHERE key IN ('tail_inode','tail_offset')`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return rep, err
		}
	}
	now := time.Now().Unix()
	for _, id := range disable {
		if _, err := tx.Exec(`UPDATE hosts SET enabled=0, updated_at=? WHERE id=?`, now, id); err != nil {
			return rep, err
		}
	}
	return rep, tx.Commit()
}

// inspectMigration liefert den Bericht und die Hosts, die auf das alte Panel zeigen. Im Host-Netz
// des Containers läge dort PK95 Core: Ein öffentlicher Host würde dessen Anmeldung freigeben.
func inspectMigration(q querier, sourceAddrs []string) (rep migrationReport, disable []int64, err error) {
	// loopback: im Container derselbe Rechner (Host-Netz), dort laufen aber andere Dienste.
	loopback := func(h string) bool {
		h = strings.Trim(strings.ToLower(h), "[]")
		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
	}
	local := func(h string) bool {
		if loopback(h) {
			return true
		}
		ip := net.ParseIP(strings.Trim(h, "[]"))
		for _, a := range sourceAddrs {
			if other := net.ParseIP(a); ip != nil && other != nil && other.Equal(ip) {
				return true
			}
		}
		return false
	}
	rows, err := q.Query(`SELECT id,domains,kind,upstream_host,upstream_port,enabled FROM hosts ORDER BY id`)
	if err != nil {
		return rep, nil, err
	}
	for rows.Next() {
		var (
			id, port      int64
			domains, kind string
			host          string
			enabled       bool
		)
		if err := rows.Scan(&id, &domains, &kind, &host, &port, &enabled); err != nil {
			rows.Close()
			return rep, nil, err
		}
		rep.Hosts++
		if enabled {
			rep.Enabled++
		}
		if kind != kindProxy || !local(host) {
			continue
		}
		var names []string
		_ = json.Unmarshal([]byte(domains), &names)
		line := fmt.Sprintf("%s → %s", strings.Join(names, ", "), net.JoinHostPort(host, fmt.Sprint(port)))
		if !enabled {
			line += " (schon aus)"
		}
		if port == oldPanelPort && enabled && loopback(host) {
			disable = append(disable, id)
			rep.Disabled = append(rep.Disabled, line)
			continue
		}
		rep.Local = append(rep.Local, line)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, nil, err
	}

	rows, err = q.Query(`SELECT name,protocol,listen_port,target_host,target_port FROM streams ORDER BY id`)
	if err != nil {
		return rep, nil, err
	}
	for rows.Next() {
		var name, proto, host string
		var listen, port int64
		if err := rows.Scan(&name, &proto, &listen, &host, &port); err != nil {
			rows.Close()
			return rep, nil, err
		}
		if local(host) {
			rep.Streams = append(rep.Streams, fmt.Sprintf("%s (%s %d) → %s", name, proto, listen, net.JoinHostPort(host, fmt.Sprint(port))))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, nil, err
	}

	rows, err = q.Query(`SELECT domain FROM acme_certs ORDER BY domain`)
	if err != nil {
		return rep, nil, err
	}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return rep, nil, err
		}
		rep.AcmeExports = append(rep.AcmeExports, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, nil, err
	}
	err = q.QueryRow(`SELECT COUNT(*) FROM custom_certs`).Scan(&rep.CustomCerts)
	return rep, disable, err
}

func printMigrationReport(w io.Writer, rep migrationReport, imported bool) {
	fmt.Fprintf(w, "Hosts: %d, davon %d aktiv. Eigene Zertifikate: %d.\n", rep.Hosts, rep.Enabled, rep.CustomCerts)
	if len(rep.Disabled) > 0 {
		verb := "werden beim Import abgeschaltet"
		if imported {
			verb = "wurden abgeschaltet"
		}
		fmt.Fprintf(w, "\nZiel ist das alte Panel (Port %d). Im Container liegt dort PK95 Core, diese Hosts %s:\n", oldPanelPort, verb)
		for _, l := range rep.Disabled {
			fmt.Fprintf(w, "  - %s\n", l)
		}
	}
	if len(rep.Local) > 0 {
		fmt.Fprintln(w, "\nZiel auf dem alten Rechner selbst. Läuft der Dienst nicht auch auf dem neuen, das Ziel anpassen:")
		for _, l := range rep.Local {
			fmt.Fprintf(w, "  - %s\n", l)
		}
	}
	if len(rep.Streams) > 0 {
		fmt.Fprintln(w, "\nStreams mit Ziel auf dem alten Rechner:")
		for _, l := range rep.Streams {
			fmt.Fprintf(w, "  - %s\n", l)
		}
	}
	if len(rep.AcmeExports) > 0 {
		fmt.Fprintln(w, "\nZertifikate für andere Anwendungen. Skripte, die sie per SSH vom alten Rechner holen")
		fmt.Fprintln(w, "(deploy/fetch-cert.example.sh), müssen auf den neuen umgestellt werden:")
		for _, d := range rep.AcmeExports {
			fmt.Fprintf(w, "  - %s\n", d)
		}
	}
}

// --- Import ------------------------------------------------------------------

type importOptions struct {
	Force bool
	Check bool // nur prüfen und berichten, nichts ersetzen
	// chown setzt Besitzer nach Namen (im Image: die Benutzer des Containers).
	chown func(path, user, group string) error
}

func runImport(args []string) {
	fl := flag.NewFlagSet("import", flag.ExitOnError)
	force := fl.Bool("force", false, "vorhandene Daten im Ziel ersetzen")
	check := fl.Bool("check", false, "nur prüfen und berichten, nichts ändern")
	dataDir := fl.String("data", defaultDataDir, "Datenverzeichnis des Panels")
	caddyHome := fl.String("caddy-home", "/var/lib/caddy", "Home-Verzeichnis von Caddy")
	_ = fl.Parse(args)
	if fl.NArg() > 1 {
		log.Fatal("Aufruf: pk95proxy import [-check] [-force] [datei|-]")
	}
	src := "-"
	if fl.NArg() == 1 {
		src = fl.Arg(0)
	}
	var r io.Reader = os.Stdin
	if src == "-" {
		if isTerminal(os.Stdin) {
			log.Fatal("Archiv als Datei angeben oder per < bzw. | übergeben")
		}
	} else {
		f, err := os.Open(src)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		r = f
	}
	if !*check && os.Geteuid() != 0 {
		log.Fatal("Import nur als root (im Image: docker run … --entrypoint /usr/local/bin/pk95proxy …)")
	}
	rep, err := importMigration(r, *dataDir, *caddyHome, importOptions{Force: *force, Check: *check, chown: chownByName()})
	if err != nil {
		log.Fatalf("Import: %v", err)
	}
	printMigrationReport(os.Stdout, rep, !*check)
	if *check {
		fmt.Println("\nGeprüft, nichts geändert.")
	} else {
		fmt.Println("\nImport fertig. Den Proxy jetzt in PK95 Core starten.")
	}
}

func importMigration(r io.Reader, dataDir, caddyHome string, opt importOptions) (rep migrationReport, err error) {
	var stageData, stageCaddy string
	swapping := false
	if opt.Check {
		if stageData, err = os.MkdirTemp("", "pk95-import-"); err != nil {
			return rep, err
		}
		stageCaddy = filepath.Join(stageData, ".caddy")
		defer os.RemoveAll(stageData)
	} else {
		for _, d := range []string{dataDir, caddyHome} {
			if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
				return rep, fmt.Errorf("%s fehlt (Volume nicht eingebunden?)", d)
			}
		}
		if !opt.Force {
			if hasDatabase(dataDir) {
				return rep, fmt.Errorf("%s enthält schon eine Datenbank, -force ersetzt sie", dataDir)
			}
		}
		// Im selben Volume wie das Ziel: Das Umbenennen danach ist atomar und braucht keinen Platz.
		if stageData, err = os.MkdirTemp(dataDir, migrationStage); err != nil {
			return rep, err
		}
		if stageCaddy, err = os.MkdirTemp(caddyHome, migrationStage); err != nil {
			os.RemoveAll(stageData)
			return rep, err
		}
		// Scheitert das Ersetzen mittendrin, bleibt der entpackte Stand zum Nacharbeiten liegen.
		defer func() {
			if !swapping || err == nil {
				os.RemoveAll(stageData)
				os.RemoveAll(stageCaddy)
			} else {
				err = fmt.Errorf("%w (entpackter Stand liegt noch in %s und %s)", err, stageData, stageCaddy)
			}
		}()
	}
	if err := os.MkdirAll(stageCaddy, 0o700); err != nil {
		return rep, err
	}
	meta, err := extractMigration(r, stageData, stageCaddy)
	if err != nil {
		return rep, err
	}
	// Archive bis Version 1.11 enthalten data/proxypanel.db.
	if err := renameLegacyDB(stageData); err != nil {
		return rep, err
	}
	if rep, err = prepareMigrationDB(filepath.Join(stageData, dbFileName), meta.SourceAddrs, true); err != nil {
		return rep, err
	}
	if opt.Check {
		return rep, nil
	}

	// Ab hier wird ersetzt. Alles im Datenverzeichnis stammt danach aus dem Archiv,
	// nur Verzeichnisse, die der Container selbst anlegt, kommen leer dazu.
	swapping = true
	stageName := filepath.Base(stageData)
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return rep, err
	}
	for _, e := range entries {
		if e.Name() == stageName {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dataDir, e.Name())); err != nil {
			return rep, err
		}
	}
	staged, err := os.ReadDir(stageData)
	if err != nil {
		return rep, err
	}
	for _, e := range staged {
		if err := os.Rename(filepath.Join(stageData, e.Name()), filepath.Join(dataDir, e.Name())); err != nil {
			return rep, err
		}
	}
	for _, d := range []string{"caddy/certs", "caddy/status", acmeExportDirName, "tmp", "streams", "auth"} {
		if err := os.MkdirAll(filepath.Join(dataDir, d), 0o700); err != nil {
			return rep, err
		}
	}
	storage := filepath.Join(caddyHome, caddyDataSubdir)
	if err := os.RemoveAll(storage); err != nil {
		return rep, err
	}
	if err := os.MkdirAll(filepath.Dir(storage), 0o700); err != nil {
		return rep, err
	}
	if err := os.Rename(stageCaddy, storage); err != nil {
		return rep, err
	}
	return rep, fixMigrationOwners(dataDir, caddyHome, opt.chown)
}

// extractMigration entpackt nur, was export erzeugt: normale Dateien und Verzeichnisse unter
// data/ und caddy/, ohne absolute Pfade, „..“ oder Verweise.
func extractMigration(r io.Reader, stageData, stageCaddy string) (migrationMeta, error) {
	var meta migrationMeta
	gz, err := gzip.NewReader(r)
	if err != nil {
		return meta, fmt.Errorf("kein Export-Archiv: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	haveMeta := false
	type stamp struct {
		path string
		mod  time.Time
	}
	var dirs []stamp
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return meta, fmt.Errorf("Archiv: %w", err)
		}
		name := h.Name
		if name == migrationMetaName {
			raw, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				return meta, err
			}
			if err := json.Unmarshal(raw, &meta); err != nil {
				return meta, fmt.Errorf("%s: %w", migrationMetaName, err)
			}
			haveMeta = true
			continue
		}
		clean := path.Clean(strings.TrimSuffix(name, "/"))
		var base, rel string
		switch {
		case strings.HasPrefix(clean, migrationData):
			base, rel = stageData, strings.TrimPrefix(clean, migrationData)
		case strings.HasPrefix(clean, migrationCaddy):
			base, rel = stageCaddy, strings.TrimPrefix(clean, migrationCaddy)
		default:
			return meta, fmt.Errorf("unerwarteter Eintrag %q", name)
		}
		if rel == "" || strings.HasPrefix(rel, "/") || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
			return meta, fmt.Errorf("unzulässiger Pfad %q", name)
		}
		dst := filepath.Join(base, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return meta, err
			}
			dirs = append(dirs, stamp{dst, h.ModTime})
		case tar.TypeReg:
			if total += h.Size; total > maxMigrationBytes {
				return meta, errors.New("Archiv zu groß")
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return meta, err
			}
			f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return meta, err
			}
			_, err = io.CopyN(f, tr, h.Size)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return meta, err
			}
			// Die Länder-Datenbank wird nach ihrem Alter erneuert.
			_ = os.Chtimes(dst, h.ModTime, h.ModTime)
		default:
			return meta, fmt.Errorf("unzulässiger Eintrag %q (nur Dateien und Verzeichnisse)", name)
		}
	}
	if !haveMeta {
		return meta, fmt.Errorf("%s fehlt: kein Archiv von pk95proxy export", migrationMetaName)
	}
	if meta.Format != migrationFormat {
		return meta, fmt.Errorf("Archiv-Format %d, dieses Image kennt %d", meta.Format, migrationFormat)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) })
	for _, d := range dirs {
		_ = os.Chtimes(d.path, d.mod, d.mod)
	}
	return meta, nil
}

// migrationOwner bildet die Rechte von deploy/install.sh und dem Container-Start nach.
// rel ist der Pfad relativ zum Datenverzeichnis ("" für das Verzeichnis selbst).
func migrationOwner(rel string, dir bool) (user, group string, mode os.FileMode) {
	switch {
	case rel == "":
		return "pk95proxy", "caddy", 0o711
	case rel == "caddy" || strings.HasPrefix(rel, "caddy/"):
		// Caddy liest Konfiguration und hochgeladene Zertifikate über die Gruppe.
		if dir {
			return "pk95proxy", "caddy", os.ModeSetgid | 0o750
		}
		return "pk95proxy", "caddy", 0o640
	case rel == acmeExportDirName || strings.HasPrefix(rel, acmeExportDirName+"/"):
		// Schreibt der Exportdienst (Benutzer caddy), lesen darf die Gruppe pk95proxy-certs.
		if dir {
			return "caddy", "pk95proxy-certs", os.ModeSetgid | 0o750
		}
		return "caddy", "pk95proxy-certs", 0o640
	case dir:
		return "pk95proxy", "pk95proxy", 0o700
	default:
		return "pk95proxy", "pk95proxy", 0o600
	}
}

func fixMigrationOwners(dataDir, caddyHome string, chown func(path, user, group string) error) error {
	set := func(p, user, group string, mode os.FileMode) error {
		if err := chown(p, user, group); err != nil {
			return err
		}
		// Nach chown: Das löscht ein gesetztes Setgid-Bit.
		return os.Chmod(p, mode)
	}
	err := filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dataDir, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			rel = ""
		}
		user, group, mode := migrationOwner(rel, d.IsDir())
		return set(p, user, group, mode)
	})
	if err != nil {
		return err
	}
	// Caddys Speicher: wie von Caddy selbst angelegt, nur für caddy.
	for _, p := range []string{filepath.Join(caddyHome, ".local"), filepath.Join(caddyHome, ".local", "share")} {
		if err := set(p, "caddy", "caddy", 0o700); err != nil {
			return err
		}
	}
	return filepath.WalkDir(filepath.Join(caddyHome, caddyDataSubdir), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return set(p, "caddy", "caddy", 0o700)
		}
		return set(p, "caddy", "caddy", 0o600)
	})
}

// chownByName löst Namen über /etc/passwd und /etc/group des Images auf. So passen die IDs
// zu den Benutzern im Container, egal welche das alte System hatte.
func chownByName() func(path, user, group string) error {
	return func(p, user, group string) error {
		uid, _, err := lookupPasswd("/etc/passwd", user)
		if err != nil {
			return fmt.Errorf("Benutzer %s: %w", user, err)
		}
		gid, err := lookupGroupID("/etc/group", group)
		if err != nil {
			return fmt.Errorf("Gruppe %s: %w", group, err)
		}
		return os.Lchown(p, int(uid), int(gid))
	}
}

func lookupGroupID(file, name string) (uint32, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == name {
			return parseID(f[2])
		}
	}
	return 0, os.ErrNotExist
}
