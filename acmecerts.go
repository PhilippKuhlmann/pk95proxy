package main

// Let's-Encrypt-Zertifikate für andere Anwendungen. Caddy holt und erneuert sie wie alle anderen. Seine
// Dateien darf nur der Benutzer caddy lesen, und über die Admin-API gibt es keine Schlüssel. Darum kopiert
// ein kleiner Dienst unter genau diesem Benutzer die gewünschten Zertifikate in einen Ordner fürs Panel.
// Er hat kein Netz und vertraut der Wunschliste des Panels nicht: Nur gültige Namen führen zu Dateien.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	acmeExportDirName = "acme-export"
	acmeWantedName    = "acme-wanted.json"
	acmeStatusName    = "status.json"
	acmeChainFile     = "fullchain.pem"
	acmeKeyFile       = "privkey.pem"
	acmeExportEvery   = 15 * time.Second
	acmeMaxCerts      = 100
	acmeMaxPEM        = 1 << 20
	caddyStorageRoot  = "/var/lib/caddy/.local/share/caddy/certificates"
)

type AcmeStatus struct {
	NotBefore   int64  `json:"not_before"`
	NotAfter    int64  `json:"not_after"`
	Issuer      string `json:"issuer"`
	Fingerprint string `json:"fingerprint"`
	UpdatedAt   int64  `json:"updated_at"`
}

// --- Export-Dienst -------------------------------------------------------

type foundCert struct {
	chain, key []byte
	leaf       *x509.Certificate
}

// findStoredCert sucht bei allen Ausstellern und nimmt das am längsten gültige Zertifikat.
func findStoredCert(root, name string) (*foundCert, error) {
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var best *foundCert
	for _, d := range dirs {
		// Zertifikate der lokalen CA (bis 1.12, liegen noch im Speicher): Ihnen vertraut niemand.
		if d.Name() == "local" {
			continue
		}
		base := filepath.Join(root, d.Name(), name, name)
		chain, err := readUntrusted(base+".crt", acmeMaxPEM)
		if err != nil {
			continue
		}
		key, err := readUntrusted(base+".key", acmeMaxPEM)
		if err != nil {
			continue
		}
		block, _ := pem.Decode(chain)
		if block == nil {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || leaf.VerifyHostname(name) != nil {
			continue
		}
		if _, err := tls.X509KeyPair(chain, key); err != nil {
			continue
		}
		if best == nil || leaf.NotAfter.After(best.leaf.NotAfter) {
			best = &foundCert{chain: chain, key: key, leaf: leaf}
		}
	}
	return best, nil
}

func validAcmeName(name string) bool {
	d, err := normalizeDomain(name)
	return err == nil && d == name && strings.Contains(name, ".") && qualifiesForPublicCert(name)
}

// Rechte im Export: Ordner 2750, Dateien 0640. Mit setgid erben neue Ordner und Dateien die Gruppe
// des Ordners acme-export (pk95proxy-certs), auch wenn der Dienst selbst nicht Mitglied ist. Alles
// wird im selben Ordner geschrieben und umbenannt, acme-export darf also ein eigener Mountpunkt sein.
const (
	acmeDirMode  = 0o750 | os.ModeSetgid
	acmeFileMode = 0o640
)

// ensureAcmeDir stellt die Rechte eines Ordners im Export her, soweit der Dienst das darf. setgid darf
// nur setzen, wer zur Gruppe gehört; sonst bleibt das Bit, wie es ist (der Kernel vererbt es beim
// Anlegen). Unter systemd verbietet RestrictSUIDSGID das Setzen, dann bleibt es bei der Vererbung.
func ensureAcmeDir(dir string) {
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	have := fi.Mode() & (os.ModePerm | os.ModeSetgid)
	want := os.FileMode(acmeDirMode)
	if !inFileGroup(fi) {
		want = 0o750 | have&os.ModeSetgid
	}
	if have != want {
		_ = os.Chmod(dir, want)
	}
}

// inFileGroup meldet, ob der Prozess setgid an dieser Datei setzen darf.
func inFileGroup(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if os.Geteuid() == 0 || int(st.Gid) == os.Getegid() {
		return true
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g == int(st.Gid) {
			return true
		}
	}
	return false
}

// exportOnce gleicht den Ordner mit der Wunschliste ab. Dateien ändern sich nur bei einem neuen
// Zertifikat, mit force werden alle neu geschrieben (beim Start: ein leerer Bind-Mount wird befüllt,
// Rechte werden wiederhergestellt).
func exportOnce(root, exportDir string, wanted []string, now time.Time, force bool) (map[string]AcmeStatus, error) {
	ensureAcmeDir(exportDir)
	old := map[string]AcmeStatus{}
	if raw, err := os.ReadFile(filepath.Join(exportDir, acmeStatusName)); err == nil {
		_ = json.Unmarshal(raw, &old)
	}
	status := map[string]AcmeStatus{}
	keep := map[string]bool{}
	for _, name := range wanted {
		if !validAcmeName(name) {
			continue
		}
		keep[name] = true
		found, err := findStoredCert(root, name)
		if err != nil {
			return nil, err
		}
		if found == nil {
			continue
		}
		sum := sha256.Sum256(found.leaf.Raw)
		st := AcmeStatus{NotBefore: found.leaf.NotBefore.Unix(), NotAfter: found.leaf.NotAfter.Unix(), Fingerprint: hex.EncodeToString(sum[:]), Issuer: found.leaf.Issuer.CommonName, UpdatedAt: now.UnixMilli()}
		if len(found.leaf.Issuer.Organization) > 0 {
			st.Issuer = found.leaf.Issuer.Organization[0]
		}
		dir := filepath.Join(exportDir, name)
		prev, known := old[name]
		if known && prev.Fingerprint == st.Fingerprint {
			// Gleiches Zertifikat: Der Zeitstempel bleibt, damit nichts als erneuert gilt.
			st = prev
			if !force && fileExists(filepath.Join(dir, acmeKeyFile)) && fileExists(filepath.Join(dir, acmeChainFile)) {
				status[name] = st
				continue
			}
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		ensureAcmeDir(dir)
		// Erst der Schlüssel, dann das Zertifikat. Das Panel zeigt es erst, wenn der Status beides nennt.
		if err := writeFileAtomic(filepath.Join(dir, acmeKeyFile), found.key, acmeFileMode); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(dir, acmeChainFile), found.chain, acmeFileMode); err != nil {
			return nil, err
		}
		status[name] = st
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		// Nur Ordner, die wie ein Name aussehen. Alles andere gehört nicht uns.
		if e.IsDir() && !keep[e.Name()] && validAcmeName(e.Name()) {
			if err := os.RemoveAll(filepath.Join(exportDir, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return nil, err
	}
	return status, writeFileAtomic(filepath.Join(exportDir, acmeStatusName), raw, acmeFileMode)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readAcmeWanted(path string) ([]string, error) {
	raw, err := readUntrusted(path, acmeMaxPEM)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var wanted []string
	if err := json.Unmarshal(raw, &wanted); err != nil {
		return nil, fmt.Errorf("Wunschliste ungültig: %w", err)
	}
	return wanted, nil
}

// runCertExport ist der Einstieg für "pk95proxy certexport".
func runCertExport(args []string) {
	dataDir := defaultDataDir
	if len(args) == 1 {
		dataDir = args[0]
	}
	wantedPath := filepath.Join(dataDir, "caddy", acmeWantedName)
	exportDir := filepath.Join(dataDir, acmeExportDirName)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Beim Start einmal alles schreiben, bis es einmal geklappt hat.
	force := true
	for ctx.Err() == nil {
		// Ohne lesbare Liste nichts tun: Sonst verschwänden Zertifikate bei einem kurzen Fehler.
		if wanted, err := readAcmeWanted(wantedPath); err != nil {
			log.Printf("Zertifikats-Export: %v", err)
		} else if _, err := exportOnce(caddyStorageRoot, exportDir, wanted, time.Now(), force); err != nil {
			if ctx.Err() == nil {
				log.Printf("Zertifikats-Export: %v", err)
			}
		} else {
			force = false
		}
		select {
		case <-ctx.Done():
		case <-time.After(acmeExportEvery):
		}
	}
}

// --- Panel ---------------------------------------------------------------

type AcmeCert struct {
	ID        int64       `json:"id"`
	Domain    string      `json:"domain"`
	Note      string      `json:"note"`
	CreatedAt int64       `json:"created_at"`
	Path      string      `json:"path,omitempty"`
	Status    *AcmeStatus `json:"status,omitempty"`
}

func (d *DB) listAcmeCerts(q querier) ([]AcmeCert, error) {
	rows, err := q.Query(`SELECT id,domain,note,created_at FROM acme_certs ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AcmeCert{}
	for rows.Next() {
		var c AcmeCert
		if err := rows.Scan(&c.ID, &c.Domain, &c.Note, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (a *App) acmeExportDir() string { return filepath.Join(a.cfg.DataDir, acmeExportDirName) }

func (a *App) readAcmeStatus() map[string]AcmeStatus {
	status := map[string]AcmeStatus{}
	if raw, err := os.ReadFile(filepath.Join(a.acmeExportDir(), acmeStatusName)); err == nil {
		if err := json.Unmarshal(raw, &status); err != nil {
			log.Printf("Zertifikats-Export: %v", err)
		}
	}
	return status
}

// publishAcmeWanted legt die Wunschliste für den Export-Dienst ab.
func (a *App) publishAcmeWanted() error {
	certs, err := a.db.listAcmeCerts(a.db.sql)
	if err != nil {
		return err
	}
	names := make([]string, len(certs))
	for i, c := range certs {
		names[i] = c.Domain
	}
	raw, err := json.Marshal(names)
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(a.cfg.CaddyConfig), acmeWantedName)
	if old, err := os.ReadFile(path); err == nil && string(old) == string(raw) {
		return nil
	}
	return writeFileAtomic(path, raw, 0o640)
}

func (a *App) handleListAcme(w http.ResponseWriter, _ *http.Request, _ string) {
	certs, err := a.db.listAcmeCerts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	status := a.readAcmeStatus()
	for i := range certs {
		certs[i].Path = filepath.Join(a.acmeExportDir(), certs[i].Domain)
		if st, ok := status[certs[i].Domain]; ok {
			st := st
			certs[i].Status = &st
		}
	}
	writeJSON(w, http.StatusOK, certs)
}

func (a *App) handleCreateAcme(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Domain string `json:"domain"`
		Note   string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	domain, err := normalizeDomain(in.Domain)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !validAcmeName(domain) {
		writeError(w, http.StatusBadRequest, "Let's Encrypt stellt nur für öffentliche Domains aus, nicht für einzelne Namen, .internal, .local oder .localhost")
		return
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 200 {
		writeError(w, http.StatusBadRequest, "Die Notiz darf höchstens 200 Zeichen lang sein")
		return
	}
	certs, err := a.db.listAcmeCerts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	if len(certs) >= acmeMaxCerts {
		writeError(w, http.StatusBadRequest, "Es sind höchstens "+strconv.Itoa(acmeMaxCerts)+" Zertifikate möglich")
		return
	}
	for _, c := range certs {
		if c.Domain == domain {
			writeError(w, http.StatusBadRequest, "Für diese Domain gibt es schon einen Eintrag")
			return
		}
	}
	// Ohne DNS-Eintrag kann Let's Encrypt nicht prüfen, und Fehlversuche zählen gegen die Limits.
	lookup := a.lookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Mit Punkt am Ende: Sonst hängt der Resolver die Suchdomain an, und bei einem Wildcard-Eintrag
	// dort sähe jeder erfundene Name gültig aus.
	if _, err := lookup(ctx, domain+"."); err != nil {
		writeError(w, http.StatusBadRequest, domain+" hat keinen DNS-Eintrag. Lege ihn zuerst an, er muss auf diesen Server zeigen")
		return
	}
	var saved AcmeCert
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		now := time.Now().UnixMilli()
		res, err := tx.Exec(`INSERT INTO acme_certs(domain,note,created_at) VALUES(?,?,?)`, domain, in.Note, now)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		saved = AcmeCert{ID: id, Domain: domain, Note: in.Note, CreatedAt: now}
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.publishAcmeWanted(); err != nil {
		log.Printf("Zertifikats-Export: %v", err)
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (a *App) acmeByID(r *http.Request) (AcmeCert, error) {
	var c AcmeCert
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return c, invalid("Ungültige ID")
	}
	err = a.db.sql.QueryRow(`SELECT id,domain,note,created_at FROM acme_certs WHERE id=?`, id).Scan(&c.ID, &c.Domain, &c.Note, &c.CreatedAt)
	return c, err
}

func (a *App) handleDeleteAcme(w http.ResponseWriter, r *http.Request, _ string) {
	c, err := a.acmeByID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM acme_certs WHERE id=?`, c.ID)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.publishAcmeWanted(); err != nil {
		log.Printf("Zertifikats-Export: %v", err)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleDownloadAcme liefert Zertifikat oder Schlüssel. Der Name kommt aus der Datenbank, nie aus der Anfrage.
func (a *App) handleDownloadAcme(w http.ResponseWriter, r *http.Request, user string) {
	c, err := a.acmeByID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	file := r.PathValue("file")
	// Private Schlüssel gibt die Demo nicht heraus.
	if file == acmeKeyFile && a.demoLocked(w) {
		return
	}
	if file != acmeChainFile && file != acmeKeyFile {
		writeError(w, http.StatusNotFound, "Nicht gefunden")
		return
	}
	raw, err := os.ReadFile(filepath.Join(a.acmeExportDir(), c.Domain, file))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "Das Zertifikat ist noch nicht ausgestellt")
			return
		}
		writeErr(w, err)
		return
	}
	if file == acmeKeyFile {
		log.Printf("Zertifikate: %s hat den privaten Schlüssel von %s heruntergeladen (%s)", user, c.Domain, clientIP(r))
	}
	h := w.Header()
	h.Set("Content-Type", "application/x-pem-file")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.%s"`, c.Domain, file))
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

// notifyAcme meldet neue und erneuerte Zertifikate: Andere Anwendungen brauchen dann die neuen Dateien.
func (a *App) notifyAcme(ctx context.Context) {
	status := a.readAcmeStatus()
	raw, _ := getSetting(a.db.sql, "notify_acme")
	known := map[string]string{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &known)
	}
	lines := []string{}
	next := map[string]string{}
	for name, st := range status {
		next[name] = st.Fingerprint
		switch prev, seen := known[name]; {
		case !seen:
			lines = append(lines, name+": ausgestellt")
		case prev != st.Fingerprint:
			lines = append(lines, name+": erneuert")
		}
	}
	if len(lines) > 0 {
		sort.Strings(lines)
		msg := notifyMessage{Subject: "PK95 Proxy: Zertifikate für andere Anwendungen", Text: "🔐 Neue Zertifikate zum Herunterladen\n" + strings.Join(lines, "\n") + "\nBitte in den jeweiligen Anwendungen austauschen.",
			Type: "certificate.issued", Severity: "info"}
		if err := a.deliverAll(ctx, msg); err != nil {
			log.Printf("Zertifikate: Benachrichtigung fehlgeschlagen: %v", err)
			return
		}
	}
	if encoded, err := json.Marshal(next); err == nil && string(encoded) != raw {
		if err := setSetting(a.db.sql, "notify_acme", string(encoded)); err != nil {
			log.Printf("Zertifikate: %v", err)
		}
	}
}
