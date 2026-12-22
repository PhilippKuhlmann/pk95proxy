package main

// Eigene Zertifikate. Caddy bevorzugt geladene Zertifikate und holt für abgedeckte Namen kein
// eigenes. Der private Schlüssel liegt nur in einer Datei für Caddy und verlässt das Panel nie
// wieder, auch nicht über die API.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxCertName        = 80
	certWatchEvery     = time.Hour
	autoCertWarnDays   = 7
	customCertWarnDays = 30
)

var certIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

type CustomCert struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Domains     []string `json:"domains"`
	Issuer      string   `json:"issuer"`
	NotBefore   int64    `json:"not_before"`
	NotAfter    int64    `json:"not_after"`
	Fingerprint string   `json:"fingerprint"`
	Trusted     bool     `json:"trusted"`
	CreatedAt   int64    `json:"created_at"`
}

// parseCertUpload prüft Zertifikat und Schlüssel und liefert normalisierte PEM-Daten, in denen
// nur noch die erwarteten Blöcke stehen.
func parseCertUpload(name, certPEM, keyPEM string, now time.Time) (CustomCert, []byte, []byte, error) {
	var meta CustomCert
	name = strings.TrimSpace(name)
	if len(name) > maxCertName {
		return meta, nil, nil, invalid("Der Name darf höchstens %d Zeichen lang sein", maxCertName)
	}
	var chain [][]byte
	var cleanCert []byte
	for rest := []byte(certPEM); ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
			cleanCert = append(cleanCert, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})...)
		}
	}
	if len(chain) == 0 {
		return meta, nil, nil, invalid("Im Zertifikat wurde kein PEM-Block CERTIFICATE gefunden")
	}
	var cleanKey []byte
	for rest := []byte(keyPEM); ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "ENCRYPTED") || block.Headers["DEK-Info"] != "" {
			return meta, nil, nil, invalid("Der Schlüssel ist mit einem Passwort geschützt. Bitte die unverschlüsselte Fassung hochladen")
		}
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			cleanKey = pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})
			break
		}
	}
	if cleanKey == nil {
		return meta, nil, nil, invalid("Im Schlüssel wurde kein PEM-Block PRIVATE KEY gefunden")
	}
	pair, err := tls.X509KeyPair(cleanCert, cleanKey)
	if err != nil {
		return meta, nil, nil, invalid("Zertifikat und Schlüssel passen nicht zusammen")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return meta, nil, nil, invalid("Das Zertifikat ist nicht lesbar")
	}
	switch key := pair.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() < 2048 {
			return meta, nil, nil, invalid("RSA-Schlüssel müssen mindestens 2048 Bit lang sein")
		}
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
	default:
		return meta, nil, nil, invalid("Dieser Schlüsseltyp wird nicht unterstützt")
	}
	if !leaf.NotAfter.After(now) {
		return meta, nil, nil, invalid("Das Zertifikat ist am %s abgelaufen", leaf.NotAfter.Format("02.01.2006"))
	}
	if len(leaf.DNSNames) == 0 {
		return meta, nil, nil, invalid("Das Zertifikat enthält keine Domains (Subject Alternative Names)")
	}
	domains := make([]string, len(leaf.DNSNames))
	for i, d := range leaf.DNSNames {
		domains[i] = strings.ToLower(d)
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(c)
		}
	}
	_, verifyErr := leaf.Verify(x509.VerifyOptions{Intermediates: intermediates, CurrentTime: now})
	sum := sha256.Sum256(chain[0])
	if name == "" {
		name = domains[0]
	}
	issuer := leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	meta = CustomCert{
		Name: name, Domains: domains, Issuer: truncate(issuer, 120), NotBefore: leaf.NotBefore.Unix(), NotAfter: leaf.NotAfter.Unix(),
		Fingerprint: hex.EncodeToString(sum[:]), Trusted: verifyErr == nil,
	}
	return meta, cleanCert, cleanKey, nil
}

// certCovers prüft wie TLS: Ein Wildcard deckt genau eine Stufe ab.
func certCovers(certDomains []string, domain string) bool {
	for _, c := range certDomains {
		if c == domain {
			return true
		}
		if strings.HasPrefix(c, "*.") {
			if i := strings.IndexByte(domain, '.'); i > 0 && domain[i+1:] == c[2:] {
				return true
			}
		}
	}
	return false
}

func (d *DB) listCustomCerts(q querier) ([]CustomCert, error) {
	rows, err := q.Query(`SELECT id,name,domains,issuer,not_before,not_after,fingerprint,trusted,created_at FROM custom_certs ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomCert{}
	for rows.Next() {
		var c CustomCert
		var domains string
		if err := rows.Scan(&c.ID, &c.Name, &domains, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.Fingerprint, &c.Trusted, &c.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(domains), &c.Domains); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (a *App) certDir() string { return filepath.Join(filepath.Dir(a.cfg.CaddyConfig), "certs") }

func (a *App) certPaths(id string) (string, string) {
	return filepath.Join(a.certDir(), id+".crt"), filepath.Join(a.certDir(), id+".key")
}

// caddySettings ergänzt die Einstellungen um das, was nur die Caddy-Konfiguration braucht.
// Abgelaufene Zertifikate fehlen darin: Für öffentliche Namen übernimmt dann wieder Let's Encrypt.
func (a *App) caddySettings(q querier) (Settings, error) {
	s, err := a.db.GetSettings(q)
	if err != nil {
		return s, err
	}
	s.StatusRoot = a.statusRoot()
	s.WafDir, s.WafLog = a.wafDir(), a.wafLog()
	wafAll, err := a.db.loadWafConfigs(q)
	if err != nil {
		return s, err
	}
	hosts, err := a.db.ListHosts(q)
	if err != nil {
		return s, err
	}
	s.Waf = effectiveWafConfigs(hosts, wafAll, a.wafAvailable())
	ws := a.db.loadWafSettings(q)
	s.WafBypass = globalWafBypass(ws, s.InternalRanges)
	for id, c := range s.Waf {
		s.Waf[id] = effectiveWaf(c, ws.Central, ws.Exceptions)
	}
	blocklists, err := a.db.loadBlocklistConfig(q)
	if err != nil {
		return s, err
	}
	s.Blocklists = len(blocklists.Enabled) > 0
	acme, err := a.db.listAcmeCerts(q)
	if err != nil {
		return s, err
	}
	for _, c := range acme {
		s.ACMENames = append(s.ACMENames, c.Domain)
	}
	lists, _, err := a.db.loadAccessRows(q)
	if err != nil {
		return s, err
	}
	s.AccessRules = make(map[int64]accessRule, len(lists))
	for _, l := range lists {
		s.AccessRules[l.ID] = accessRule{Allow: l.Allow, Deny: l.Deny, HasUsers: len(l.Users) > 0}
	}
	if s.ErrorPages, err = a.db.loadErrorPages(q); err != nil {
		return s, err
	}
	certs, err := a.db.listCustomCerts(q)
	if err != nil {
		return s, err
	}
	now := time.Now().Unix()
	for _, c := range certs {
		if c.NotAfter > now {
			cert, key := a.certPaths(c.ID)
			s.CertFiles = append(s.CertFiles, certFile{Cert: cert, Key: key, Domains: c.Domains})
		}
	}
	// Country rule for hosts served over plain HTTP (see BuildCaddyConfig), only when there are any.
	if len(s.GeoCountries) > 0 {
		for _, h := range hosts {
			if h.Enabled && (h.AllowHTTP || httpOnlyDomain(h.Domains, s.CertFiles) != "") {
				s.GeoHTTPRanges = a.geoHTTPRanges(s.GeoAllow, s.GeoCountries)
				break
			}
		}
	}
	return s, nil
}

type certHostRow struct {
	HostID   int64  `json:"host_id"`
	Domain   string `json:"domain"`
	Kind     string `json:"kind"`
	Enabled  bool   `json:"enabled"`
	Status   string `json:"status"`
	Issuer   string `json:"issuer,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"`
	Source   string `json:"source"` // "auto", "custom", "http" (interner Name ohne Zertifikat) oder "pending"
	CertName string `json:"cert_name,omitempty"`
}

func (a *App) certOverview(ctx context.Context) ([]certHostRow, []CustomCert, error) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return nil, nil, err
	}
	customs, err := a.db.listCustomCerts(a.db.sql)
	if err != nil {
		return nil, nil, err
	}
	byFingerprint := map[string]CustomCert{}
	for _, c := range customs {
		byFingerprint[c.Fingerprint] = c
	}
	checks := map[string]DomainCheck{}
	for _, hc := range a.checks.Check(ctx, hosts) {
		for _, dc := range hc.Domains {
			checks[dc.Domain] = dc
		}
	}
	rows := []certHostRow{}
	for _, h := range hosts {
		for _, d := range h.Domains {
			row := certHostRow{HostID: h.ID, Domain: d, Kind: h.Kind, Enabled: h.Enabled, Status: "off", Source: "pending"}
			if dc, ok := checks[d]; ok && h.Enabled {
				row.Status, row.Issuer, row.NotAfter = dc.Status, dc.Issuer, dc.NotAfter
				if c, custom := byFingerprint[dc.Fingerprint]; custom && dc.Status == "ok" {
					row.Source, row.CertName = "custom", c.Name
				} else if dc.Status == "ok" {
					row.Source = "auto"
				} else if dc.Status == "http" {
					row.Source = "http"
				}
			}
			rows = append(rows, row)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })
	return rows, customs, nil
}

func (a *App) handleGetCerts(w http.ResponseWriter, r *http.Request, _ string) {
	rows, customs, err := a.certOverview(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": rows, "custom": customs})
}

func (a *App) handleUploadCert(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Name        string `json:"name"`
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	now := time.Now()
	meta, certPEM, keyPEM, err := parseCertUpload(in.Name, in.Certificate, in.Key, now)
	if err != nil {
		writeErr(w, err)
		return
	}
	existing, err := a.db.listCustomCerts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	for _, c := range existing {
		if c.Fingerprint == meta.Fingerprint {
			writeError(w, http.StatusBadRequest, "Dieses Zertifikat ist schon hochgeladen")
			return
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, err)
		return
	}
	meta.ID = hex.EncodeToString(raw)
	meta.CreatedAt = now.UnixMilli()
	certPath, keyPath := a.certPaths(meta.ID)
	removeFiles := func() {
		os.Remove(certPath)
		os.Remove(keyPath)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o640); err != nil {
		writeErr(w, err)
		return
	}
	if err := writeFileAtomic(certPath, certPEM, 0o640); err != nil {
		removeFiles()
		writeErr(w, err)
		return
	}
	domains, _ := json.Marshal(meta.Domains)
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO custom_certs(id,name,domains,issuer,not_before,not_after,fingerprint,trusted,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			meta.ID, meta.Name, string(domains), meta.Issuer, meta.NotBefore, meta.NotAfter, meta.Fingerprint, meta.Trusted, meta.CreatedAt)
		return err
	})
	if err != nil {
		removeFiles()
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, meta)
}

func (a *App) handleDeleteCert(w http.ResponseWriter, r *http.Request, _ string) {
	id := r.PathValue("id")
	if !certIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	found := false
	err := a.applyChange(r.Context(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM custom_certs WHERE id=?`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		found = n > 0
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Nicht gefunden")
		return
	}
	// Erst nach dem Neuladen löschen: Caddy kennt die Dateien jetzt nicht mehr.
	certPath, keyPath := a.certPaths(id)
	os.Remove(certPath)
	os.Remove(keyPath)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Überwachung ---------------------------------------------------------

var certWarnSteps = []int{30, 14, 7, 1}

// certWarnStep liefert die erreichte Warnstufe, 0 bedeutet noch keine Warnung.
func certWarnStep(daysLeft, limit int) int {
	step := 0
	for _, s := range certWarnSteps {
		if s <= limit && daysLeft <= s {
			step = s
		}
	}
	return step
}

func composeCertMessage(lines []string) notifyMessage {
	var b strings.Builder
	fmt.Fprintf(&b, "⚠️ %s bald ab\n", plural(len(lines), "Zertifikat läuft", "Zertifikate laufen"))
	for i, l := range lines {
		if i == 10 {
			fmt.Fprintf(&b, "… und %d weitere\n", len(lines)-10)
			break
		}
		b.WriteString(l + "\n")
	}
	return notifyMessage{Subject: "PK95 Proxy: Zertifikate laufen ab", Text: b.String()}
}

// certWatch warnt pro Zertifikat einmal je Stufe. Abgelaufene eigene Zertifikate werden aus
// Caddy entfernt, damit für öffentliche Namen wieder Let's Encrypt übernimmt.
func (a *App) certWatch(ctx context.Context, now time.Time) {
	rows, customs, err := a.certOverview(ctx)
	if err != nil {
		log.Printf("Zertifikate: %v", err)
		return
	}
	state := map[string]int{}
	raw, _ := getSetting(a.db.sql, "notify_certs")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &state)
	}
	next := map[string]int{}
	lines := []string{}
	warn := func(key, label string, notAfter int64, limit int) {
		days := int(time.Unix(notAfter, 0).Sub(now).Hours() / 24)
		step := certWarnStep(days, limit)
		if step == 0 {
			return
		}
		next[key] = step
		if prev, seen := state[key]; !seen || step < prev {
			lines = append(lines, fmt.Sprintf("%s: noch %d Tage", label, days))
		}
	}
	expired := false
	for _, c := range customs {
		if c.NotAfter <= now.Unix() {
			expired = true
			continue
		}
		warn("custom:"+c.ID, "Eigenes Zertifikat "+c.Name, c.NotAfter, customCertWarnDays)
	}
	a.notifyAcme(ctx)
	auto := map[string]bool{}
	for _, r := range rows {
		if r.Source == "auto" {
			auto[r.Domain] = true
			warn("auto:"+r.Domain, r.Domain, r.NotAfter, autoCertWarnDays)
		}
	}
	for name, st := range a.readAcmeStatus() {
		if !auto[name] {
			warn("acme:"+name, name, st.NotAfter, autoCertWarnDays)
		}
	}
	if expired {
		wanted := []string{}
		for _, c := range customs {
			if c.NotAfter <= now.Unix() {
				wanted = append(wanted, c.ID)
			}
		}
		key := strings.Join(wanted, ",")
		if prev, _ := getSetting(a.db.sql, "certs_expired_applied"); prev != key {
			if err := a.syncCaddy(); err != nil {
				log.Printf("Zertifikate: %v", err)
			} else if err := setSetting(a.db.sql, "certs_expired_applied", key); err != nil {
				log.Printf("Zertifikate: %v", err)
			}
		}
	}
	if len(lines) > 0 {
		if err := a.deliverAll(ctx, composeCertMessage(lines)); err != nil {
			log.Printf("Zertifikate: Benachrichtigung fehlgeschlagen: %v", err)
			return
		}
	}
	if encoded, err := json.Marshal(next); err == nil && string(encoded) != raw {
		if err := setSetting(a.db.sql, "notify_certs", string(encoded)); err != nil {
			log.Printf("Zertifikate: %v", err)
		}
	}
}

func (a *App) runCertWatch(ctx context.Context) {
	for {
		// Caddy braucht nach dem Start etwas Zeit, bis alle Zertifikate geladen sind.
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
		a.certWatch(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(certWatchEvery):
		}
	}
}
