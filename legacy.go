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
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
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

// Bis 1.12 stellte die lokale CA von Caddy (App pki, Issuer "internal") ein Ersatzzertifikat für
// unbekannte Namen aus. Ab 1.13 gibt es sie nicht mehr.
const legacyDefaultCertName = "pk95proxy-default.internal"

// stripInternalCA entfernt aus einer Caddy-Konfiguration bis 1.12 die lokale CA: App pki, Issuer
// "internal" (Policies ohne weiteren Issuer fallen weg), das Ersatzzertifikat in automate und die
// Verweise darauf in den TLS-Verbindungsregeln. Alles andere bleibt, auch die Hosts. changed ist
// false, wenn nichts davon vorkam oder raw kein JSON-Objekt ist.
func stripInternalCA(raw []byte) (out []byte, changed bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var cfg map[string]any
	if dec.Decode(&cfg) != nil {
		return raw, false
	}
	apps, _ := cfg["apps"].(map[string]any)
	if apps == nil {
		return raw, false
	}
	if _, ok := apps["pki"]; ok {
		delete(apps, "pki")
		changed = true
	}
	if tlsApp, _ := apps["tls"].(map[string]any); tlsApp != nil {
		if auto, _ := tlsApp["automation"].(map[string]any); auto != nil {
			if policies, ok := auto["policies"].([]any); ok {
				kept := []any{}
				for _, p := range policies {
					pm, _ := p.(map[string]any)
					issuers, hasIssuers := pm["issuers"].([]any)
					if pm == nil || !hasIssuers {
						kept = append(kept, p)
						continue
					}
					rest := []any{}
					for _, iss := range issuers {
						if im, _ := iss.(map[string]any); im != nil && im["module"] == "internal" {
							changed = true
							continue
						}
						rest = append(rest, iss)
					}
					if len(rest) == 0 {
						continue
					}
					pm["issuers"] = rest
					kept = append(kept, pm)
				}
				if len(kept) == 0 {
					delete(tlsApp, "automation")
				} else {
					auto["policies"] = kept
				}
			}
		}
		if certs, _ := tlsApp["certificates"].(map[string]any); certs != nil {
			if names, ok := certs["automate"].([]any); ok {
				kept := []any{}
				for _, n := range names {
					if n == legacyDefaultCertName {
						changed = true
						continue
					}
					kept = append(kept, n)
				}
				if len(kept) == 0 {
					delete(certs, "automate")
				} else {
					certs["automate"] = kept
				}
			}
		}
	}
	if httpApp, _ := apps["http"].(map[string]any); httpApp != nil {
		servers, _ := httpApp["servers"].(map[string]any)
		for _, srv := range servers {
			sm, _ := srv.(map[string]any)
			policies, _ := sm["tls_connection_policies"].([]any)
			for _, p := range policies {
				pm, _ := p.(map[string]any)
				for _, key := range []string{"default_sni", "fallback_sni"} {
					if pm != nil && pm[key] == legacyDefaultCertName {
						delete(pm, key)
						changed = true
					}
				}
			}
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw, false
	}
	return out, true
}

// cleanCaddyConfigFile wendet stripInternalCA auf die gespeicherte Konfiguration an, bevor Caddy
// startet: Caddy läuft sofort ohne lokale CA mit allen Hosts, bis das Panel seine Konfiguration
// schickt. Besitzer und Rechte bleiben.
func cleanCaddyConfigFile(path string) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	out, changed := stripInternalCA(raw)
	if !changed {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, out, fi.Mode().Perm()); err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(path, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	log.Printf("%s: lokale CA aus der gespeicherten Caddy-Konfiguration entfernt", path)
	return nil
}
