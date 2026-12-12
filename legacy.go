// Bis Version 1.11 hieß PK95 Proxy technisch "proxypanel": Programm, Benutzer, Pfade, Datenbank,
// Umgebungsvariablen und nftables-Tabellen. Die alten Namen stehen nur hier, in den Migrationen der
// Installation (deploy/install.sh) und in den Tests dazu.
//
// Ein neues Image muss auch mit dem bisherigen Katalog von PK95 Core laufen: Volumes unter
// /var/lib/proxypanel und /var/lib/proxypanel-agent, Variablen PROXYPANEL_*. Core rechnet Pfade
// in acme-export über das Mount-Ziel in Host-Pfade um. Darum arbeitet das Panel dann wirklich in
// den alten Verzeichnissen, statt sie über einen Verweis anzusprechen.
package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

const (
	dataDirPath  = "/var/lib/pk95proxy"
	agentDirPath = "/var/lib/pk95proxy-agent"
	dbFileName   = "pk95proxy.db"
	envPrefix    = "PK95PROXY_"

	legacyDataDir   = "/var/lib/proxypanel"
	legacyAgentDir  = "/var/lib/proxypanel-agent"
	legacyDBName    = "proxypanel.db"
	legacyEnvPrefix = "PROXYPANEL_"
	legacyGroup     = "proxypanel"
)

// Alte nftables-Tabellen: Jedes neue Regelwerk löscht seine Vorgängerin im selben atomaren Laden.
const (
	legacyFirewallTable  = "proxypanel_geo"
	legacyBanTable       = "proxypanel_bans"
	legacyBlocklistTable = "proxypanel_blocklists"
)

// Alte Cookie-Namen: Bestehende Anmeldungen gelten nach dem Update weiter.
const (
	legacySessionCookie = "proxypanel_session"
	legacyAuthCookie    = "__Host-proxypanel_auth"
)

// cookieValue liest ein Cookie, ersatzweise unter seinem früheren Namen.
func cookieValue(r *http.Request, name, legacy string) (string, bool) {
	for _, n := range []string{name, legacy} {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			return c.Value, true
		}
	}
	return "", false
}

// Standardverzeichnisse dieses Systems, beim Start einmal bestimmt.
var defaultDataDir, defaultAgentDir = layoutDirs("")

// layoutDirs entscheidet zwischen neuen und alten Verzeichnissen. root ist nur für Tests ein
// Präfix. Die alten gelten, solange unter dem neuen Datenverzeichnis keine Datenbank liegt und das
// alte ein echtes Verzeichnis ist: ein Volume des bisherigen Core-Katalogs (auch ein leeres, bei
// einer Neuinstallation) oder eine noch nicht umgestellte Installation. Nach der Umstellung durch
// install.sh ist /var/lib/proxypanel nur noch ein Verweis auf das neue Verzeichnis.
func layoutDirs(root string) (data, agent string) {
	if useLegacyLayout(root) {
		return legacyDataDir, legacyAgentDir
	}
	return dataDirPath, agentDirPath
}

func useLegacyLayout(root string) bool {
	if hasDatabase(root + dataDirPath) {
		return false
	}
	fi, err := os.Lstat(root + legacyDataDir)
	return err == nil && fi.IsDir()
}

func hasDatabase(dir string) bool {
	for _, name := range []string{dbFileName, legacyDBName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// envValue liest PK95PROXY_<name>, ersatzweise das frühere PROXYPANEL_<name>.
func envValue(name string) string {
	if v, ok := os.LookupEnv(envPrefix + name); ok {
		return v
	}
	return os.Getenv(legacyEnvPrefix + name)
}

// dbPath ist die Datenbank in dir, auch eine noch nicht umbenannte (Export, Größenanzeige).
func dbPath(dir string) string {
	p := filepath.Join(dir, dbFileName)
	if _, err := os.Stat(p); err != nil {
		if _, err := os.Stat(filepath.Join(dir, legacyDBName)); err == nil {
			return filepath.Join(dir, legacyDBName)
		}
	}
	return p
}

// renameLegacyDB benennt proxypanel.db in pk95proxy.db um. Vorher überträgt ein Checkpoint das
// WAL in die Datei, so gehen keine Änderungen verloren, die nur dort stehen. Gibt es schon eine
// neue Datenbank, bleibt die alte unberührt liegen.
func renameLegacyDB(dir string) error {
	oldPath, newPath := filepath.Join(dir, legacyDBName), filepath.Join(dir, dbFileName)
	if _, err := os.Stat(newPath); err == nil {
		if _, err := os.Stat(oldPath); err == nil {
			log.Printf("%s bleibt liegen: %s ist schon da", oldPath, dbFileName)
		}
		return nil
	}
	if _, err := os.Stat(oldPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	sidecars := []string{"-wal", "-shm", "-journal"}
	// Ein abgebrochener Lauf hat die Begleitdateien schon umbenannt: Dann gehört das WAL bereits
	// zum neuen Namen, ein Checkpoint der alten Datei sähe es nicht.
	interrupted := false
	for _, suffix := range sidecars {
		if _, err := os.Stat(newPath + suffix); err == nil {
			interrupted = true
		}
	}
	if !interrupted {
		db, err := sql.Open("sqlite", "file:"+oldPath+"?_pragma=busy_timeout(30000)")
		if err != nil {
			return err
		}
		_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		if cerr := db.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("Checkpoint vor dem Umbenennen: %w", err)
		}
	}
	// Erst die Begleitdateien, die Datenbank zuletzt: Bricht es dazwischen ab, holt der nächste
	// Start den Rest nach, und WAL und Datenbank passen wieder zusammen. Eine schon umbenannte
	// Begleitdatei wird nie überschrieben.
	for _, suffix := range sidecars {
		if _, err := os.Stat(newPath + suffix); err == nil {
			if err := os.Remove(oldPath + suffix); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		if err := os.Rename(oldPath+suffix, newPath+suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	log.Printf("Datenbank umbenannt: %s → %s", legacyDBName, dbFileName)
	return nil
}

// dropLegacyTable hängt an ein nft-Skript das Löschen einer alten Tabelle an. "table" legt sie
// vorher an, falls sie fehlt, so scheitert das Löschen nie. nft lädt das Skript als Ganzes: Die
// neue Tabelle ersetzt die alte ohne Lücke.
func dropLegacyTable(b interface{ WriteString(string) (int, error) }, table string) {
	_, _ = b.WriteString("table inet " + table + "\ndelete table inet " + table + "\n")
}
