package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS hosts(
	id INTEGER PRIMARY KEY,
	domains TEXT NOT NULL,
	scheme TEXT NOT NULL,
	upstream_host TEXT NOT NULL,
	upstream_port INTEGER NOT NULL,
	skip_verify INTEGER NOT NULL DEFAULT 0,
	upstream_host_header INTEGER NOT NULL DEFAULT 0,
	hsts INTEGER NOT NULL DEFAULT 0,
	ip_allow TEXT NOT NULL DEFAULT '[]',
	basic_user TEXT NOT NULL DEFAULT '',
	basic_hash TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	notes TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	access_mode TEXT NOT NULL DEFAULT 'public',
	security_headers TEXT NOT NULL DEFAULT 'basic',
	kind TEXT NOT NULL DEFAULT 'proxy',
	redirect_url TEXT NOT NULL DEFAULT '',
	redirect_code INTEGER NOT NULL DEFAULT 0,
	redirect_keep_path INTEGER NOT NULL DEFAULT 0,
	status_title TEXT NOT NULL DEFAULT '',
	status_hosts TEXT NOT NULL DEFAULT '[]',
	maintenance INTEGER NOT NULL DEFAULT 0,
	maintenance_bypass INTEGER NOT NULL DEFAULT 0,
	maintenance_text TEXT NOT NULL DEFAULT '',
	tls_min TEXT NOT NULL DEFAULT '1.2',
	tls_bsi INTEGER NOT NULL DEFAULT 0,
	allow_http INTEGER NOT NULL DEFAULT 0,
	block_exploits INTEGER NOT NULL DEFAULT 0,
	access_list_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS acme_certs(
	id INTEGER PRIMARY KEY,
	domain TEXT NOT NULL UNIQUE,
	note TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_lists(
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	title TEXT NOT NULL,
	mode TEXT NOT NULL,
	allow TEXT NOT NULL,
	deny TEXT NOT NULL,
	session_hours INTEGER NOT NULL,
	users TEXT NOT NULL,
	use_internal INTEGER NOT NULL DEFAULT 0,
	is_internal INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_certs(
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	domains TEXT NOT NULL,
	issuer TEXT NOT NULL,
	not_before INTEGER NOT NULL,
	not_after INTEGER NOT NULL,
	fingerprint TEXT NOT NULL,
	trusted INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS streams(
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	protocol TEXT NOT NULL,
	listen_port INTEGER NOT NULL,
	target_host TEXT NOT NULL,
	target_port INTEGER NOT NULL,
	access_mode TEXT NOT NULL,
	ip_allow TEXT NOT NULL,
	enabled INTEGER NOT NULL,
	notes TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_bans(
	ip TEXT PRIMARY KEY,
	reason TEXT NOT NULL,
	detail TEXT NOT NULL,
	host TEXT NOT NULL,
	country TEXT NOT NULL,
	source TEXT NOT NULL,
	strikes INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_bans_expires ON ip_bans(expires_at);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL, pw_confirmed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS passkey_users(username TEXT PRIMARY KEY, handle BLOB NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY, username TEXT NOT NULL, name TEXT NOT NULL, credential TEXT NOT NULL,
	created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS requests(
	id INTEGER PRIMARY KEY,
	ts INTEGER NOT NULL,
	host TEXT NOT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	proto TEXT NOT NULL,
	status INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	bytes_in INTEGER NOT NULL DEFAULT 0,
	duration_ms REAL NOT NULL,
	ip TEXT NOT NULL,
	country TEXT NOT NULL,
	client TEXT NOT NULL,
	is_bot INTEGER NOT NULL,
	ua TEXT NOT NULL,
	referer TEXT NOT NULL,
	is_page INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS idx_requests_host_ts ON requests(host, ts);
CREATE INDEX IF NOT EXISTS idx_requests_ip ON requests(ip);
-- Mit der rowid im Index liefert client = ? die Zugriffsliste ohne Sortieren in id-Reihenfolge.
CREATE INDEX IF NOT EXISTS idx_requests_client ON requests(client);
-- Exakte Filter in /api/requests (proto, path, referer); ebenfalls Treffer in id-Reihenfolge.
CREATE INDEX IF NOT EXISTS idx_requests_proto ON requests(proto);
CREATE INDEX IF NOT EXISTS idx_requests_path ON requests(path);
CREATE INDEX IF NOT EXISTS idx_requests_referer ON requests(referer);
CREATE TABLE IF NOT EXISTS health_checks(
	id INTEGER PRIMARY KEY,
	host_id INTEGER NOT NULL,
	ts INTEGER NOT NULL,
	ok INTEGER NOT NULL,
	status INTEGER NOT NULL,
	latency_ms REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_checks_ts ON health_checks(ts);
CREATE TABLE IF NOT EXISTS health_state(
	host_id INTEGER PRIMARY KEY,
	up INTEGER NOT NULL,
	since INTEGER NOT NULL,
	fails INTEGER NOT NULL,
	last_ts INTEGER NOT NULL,
	status INTEGER NOT NULL,
	latency_ms REAL NOT NULL,
	error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS health_events(
	id INTEGER PRIMARY KEY,
	host_id INTEGER NOT NULL,
	ts INTEGER NOT NULL,
	up INTEGER NOT NULL,
	detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_events_ts ON health_events(ts);
`

type DB struct{ sql *sql.DB }

func (d *DB) Close() error { return d.sql.Close() }

func OpenDB(path string) (*DB, error) {
	dsn := "file:" + path + "?_txlock=immediate" +
		"&_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=cache_size(-16000)&_pragma=temp_store(FILE)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema + wafSchema + rollupSchema); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{sql: db}, nil
}

// migrate ergänzt Spalten, die ältere Datenbanken noch nicht haben.
func migrate(db *sql.DB) error {
	for _, m := range []struct{ table, column, stmt string }{
		{"hosts", "access_mode", `ALTER TABLE hosts ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'public';
			UPDATE hosts SET access_mode='custom' WHERE ip_allow <> '[]';`},
		{"hosts", "security_headers", `ALTER TABLE hosts ADD COLUMN security_headers TEXT NOT NULL DEFAULT 'basic';`},
		{"hosts", "kind", `ALTER TABLE hosts ADD COLUMN kind TEXT NOT NULL DEFAULT 'proxy';`},
		{"hosts", "redirect_url", `ALTER TABLE hosts ADD COLUMN redirect_url TEXT NOT NULL DEFAULT '';`},
		{"hosts", "redirect_code", `ALTER TABLE hosts ADD COLUMN redirect_code INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "redirect_keep_path", `ALTER TABLE hosts ADD COLUMN redirect_keep_path INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "status_title", `ALTER TABLE hosts ADD COLUMN status_title TEXT NOT NULL DEFAULT '';`},
		{"hosts", "status_hosts", `ALTER TABLE hosts ADD COLUMN status_hosts TEXT NOT NULL DEFAULT '[]';`},
		{"hosts", "maintenance", `ALTER TABLE hosts ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "maintenance_bypass", `ALTER TABLE hosts ADD COLUMN maintenance_bypass INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "maintenance_text", `ALTER TABLE hosts ADD COLUMN maintenance_text TEXT NOT NULL DEFAULT '';`},
		{"hosts", "tls_min", `ALTER TABLE hosts ADD COLUMN tls_min TEXT NOT NULL DEFAULT '1.2';`},
		{"hosts", "tls_bsi", `ALTER TABLE hosts ADD COLUMN tls_bsi INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "allow_http", `ALTER TABLE hosts ADD COLUMN allow_http INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "block_exploits", `ALTER TABLE hosts ADD COLUMN block_exploits INTEGER NOT NULL DEFAULT 0;`},
		{"hosts", "access_list_id", `ALTER TABLE hosts ADD COLUMN access_list_id INTEGER NOT NULL DEFAULT 0;`},
		{"access_lists", "use_internal", `ALTER TABLE access_lists ADD COLUMN use_internal INTEGER NOT NULL DEFAULT 0;`},
		{"access_lists", "is_internal", `ALTER TABLE access_lists ADD COLUMN is_internal INTEGER NOT NULL DEFAULT 0;`},
		// Ältere Zeilen haben keinen Upload-Wert. Der Zeitpunkt zeigt der Oberfläche, ab wann er gilt.
		{"requests", "bytes_in", `ALTER TABLE requests ADD COLUMN bytes_in INTEGER NOT NULL DEFAULT 0;
			INSERT OR REPLACE INTO settings(key,value) VALUES('bytes_in_since', CAST(strftime('%s','now') AS INTEGER)*1000);`},
		// Vorhandene Zeilen kennen keine Seitenaufrufe; bis zu ihrem Ende schätzt /api/hosts/daily.
		// Neue Zeilen folgen im Log nach der jüngsten, darum gilt die Erfassung ab dort.
		// WAF2 (1.9.0). Ältere Hosts: Erkennungsstufe 0 heißt gleich der Blockstufe.
		{"waf_hosts", "detection_paranoia", `ALTER TABLE waf_hosts ADD COLUMN detection_paranoia INTEGER NOT NULL DEFAULT 0;`},
		{"waf_hosts", "disabled_groups", `ALTER TABLE waf_hosts ADD COLUMN disabled_groups TEXT NOT NULL DEFAULT '[]';`},
		{"waf_hosts", "bypass_cidrs", `ALTER TABLE waf_hosts ADD COLUMN bypass_cidrs TEXT NOT NULL DEFAULT '[]';`},
		{"waf_hosts", "limits", `ALTER TABLE waf_hosts ADD COLUMN limits TEXT NOT NULL DEFAULT '{}';`},
		{"waf_events", "detection_score", `ALTER TABLE waf_events ADD COLUMN detection_score INTEGER NOT NULL DEFAULT 0;`},
		{"waf_events", "min_paranoia", `ALTER TABLE waf_events ADD COLUMN min_paranoia INTEGER NOT NULL DEFAULT 0;`},
		{"waf_events", "block_paranoia", `ALTER TABLE waf_events ADD COLUMN block_paranoia INTEGER NOT NULL DEFAULT 0;`},
		// Der eindeutige Schlüssel der Ausnahmen bekommt target dazu; SQLite ändert ihn nur über eine neue Tabelle.
		{"waf_exclusions", "target", `CREATE TABLE waf_exclusions_v2(id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL, rule_id INTEGER NOT NULL,
			path_prefix TEXT NOT NULL, comment TEXT NOT NULL, created_at INTEGER NOT NULL, target TEXT NOT NULL DEFAULT '',
			UNIQUE(host_id, rule_id, path_prefix, target));
			INSERT INTO waf_exclusions_v2(id, host_id, rule_id, path_prefix, comment, created_at) SELECT id, host_id, rule_id, path_prefix, comment, created_at FROM waf_exclusions;
			DROP TABLE waf_exclusions;
			ALTER TABLE waf_exclusions_v2 RENAME TO waf_exclusions;`},
		// WAF2.1: Hosts mit Standardwerten übernehmen die zentralen Einstellungen, eigene Werte bleiben eigen.
		{"waf_hosts", "inherit", `ALTER TABLE waf_hosts ADD COLUMN inherit INTEGER NOT NULL DEFAULT 0;
			UPDATE waf_hosts SET inherit=1 WHERE paranoia=1 AND detection_paranoia IN (0,1) AND anomaly_threshold=5 AND body_limit_kb=1024
				AND disabled_groups='[]' AND limits IN ('{}', '` + emptyLimitsJSON + `');`},
		// 1.14: Zeitpunkt der letzten Passwort-Bestätigung der Sitzung (Passkeys hinzufügen/entfernen).
		{"sessions", "pw_confirmed", `ALTER TABLE sessions ADD COLUMN pw_confirmed INTEGER NOT NULL DEFAULT 0;`},
		{"requests", "is_page", `ALTER TABLE requests ADD COLUMN is_page INTEGER NOT NULL DEFAULT 0;
			INSERT OR REPLACE INTO settings(key,value) SELECT 'page_tracking_since', MAX(ts)+1 FROM requests HAVING COUNT(*) > 0;`},
	} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, m.table, m.column).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.Exec(m.stmt); err != nil {
			return err
		}
	}
	return nil
}

// querier wird von *sql.DB und *sql.Tx erfüllt.
type querier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

// --- Hosts ---------------------------------------------------------------

type Host struct {
	ID                 int64    `json:"id"`
	AccessListID       int64    `json:"access_list_id"`
	TLSMin             string   `json:"tls_min"`
	TLSBSI             bool     `json:"tls_bsi"`
	AllowHTTP          bool     `json:"allow_http"`
	BlockExploits      bool     `json:"block_exploits"`
	Maintenance        bool     `json:"maintenance"`
	MaintenanceBypass  bool     `json:"maintenance_bypass"`
	MaintenanceText    string   `json:"maintenance_text"`
	Kind               string   `json:"kind"`
	RedirectURL        string   `json:"redirect_url"`
	RedirectCode       int      `json:"redirect_code"`
	RedirectKeepPath   bool     `json:"redirect_keep_path"`
	StatusTitle        string   `json:"status_title"`
	StatusHosts        []int64  `json:"status_hosts"`
	Domains            []string `json:"domains"`
	Scheme             string   `json:"scheme"`
	UpstreamHost       string   `json:"upstream_host"`
	UpstreamPort       int      `json:"upstream_port"`
	SkipVerify         bool     `json:"skip_verify"`
	UpstreamHostHeader bool     `json:"upstream_host_header"`
	HSTS               bool     `json:"hsts"`
	SecurityHeaders    string   `json:"security_headers"`
	Enabled            bool     `json:"enabled"`
	Notes              string   `json:"notes"`
	CreatedAt          int64    `json:"created_at"`
	UpdatedAt          int64    `json:"updated_at"`
	// Nur lesend, für ein Badge: Die Einstellungen stehen unter /api/hosts/{id}/waf.
	WafMode string `json:"waf_mode"`
	// Nur lesend (WAF2.1): Der Host übernimmt die zentralen Einstellungen.
	WafInherit bool `json:"waf_inherit"`
}

// HostInput ist die vom Client gesendete Form eines Hosts.
type HostInput struct {
	AccessListID       int64    `json:"access_list_id"`
	TLSMin             string   `json:"tls_min"`
	TLSBSI             bool     `json:"tls_bsi"`
	AllowHTTP          bool     `json:"allow_http"`
	BlockExploits      bool     `json:"block_exploits"`
	Maintenance        bool     `json:"maintenance"`
	MaintenanceBypass  bool     `json:"maintenance_bypass"`
	MaintenanceText    string   `json:"maintenance_text"`
	Kind               string   `json:"kind"`
	RedirectURL        string   `json:"redirect_url"`
	RedirectCode       int      `json:"redirect_code"`
	RedirectKeepPath   bool     `json:"redirect_keep_path"`
	StatusTitle        string   `json:"status_title"`
	StatusHosts        []int64  `json:"status_hosts"`
	Domains            []string `json:"domains"`
	Scheme             string   `json:"scheme"`
	UpstreamHost       string   `json:"upstream_host"`
	UpstreamPort       int      `json:"upstream_port"`
	SkipVerify         bool     `json:"skip_verify"`
	UpstreamHostHeader bool     `json:"upstream_host_header"`
	HSTS               bool     `json:"hsts"`
	SecurityHeaders    string   `json:"security_headers"`
	Enabled            bool     `json:"enabled"`
	Notes              string   `json:"notes"`
}

var (
	domainRe       = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])$`)
	upstreamHostRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
)

const (
	accessPublic   = "public"
	accessInternal = "internal"
	accessCustom   = "custom"

	tlsMin12 = "1.2"
	tlsMin13 = "1.3"

	kindProxy    = "proxy"
	kindRedirect = "redirect"
	kindDead     = "dead"
	kindStatus   = "status"

	maxStatusTitle = 80

	secHeadersOff    = "off"
	secHeadersBasic  = "basic"
	secHeadersStrict = "strict"

	geoModeBlock = "block"
	geoModeAllow = "allow"

	defaultAction404      = "404"
	defaultActionPage     = "page"
	defaultActionRedirect = "redirect"
	defaultActionDrop     = "drop"
	maxDefaultHTML        = 64 * 1024
)

type validationError struct{ msg string }

func (e validationError) Error() string { return e.msg }
func invalid(format string, args ...any) error {
	return validationError{fmt.Sprintf(format, args...)}
}

func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if strings.HasPrefix(d, "*.") {
		return "", invalid("%q: Wildcards gehen mit dem HTTP-Zertifikatsverfahren nicht, bitte einzelne Hostnamen eintragen", raw)
	}
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", invalid("%q ist kein gültiger Hostname (Umlaute bitte als xn--…)", raw)
	}
	if net.ParseIP(d) != nil {
		return "", invalid("%q: IP-Adressen sind als Domain nicht möglich", raw)
	}
	last := d[strings.LastIndex(d, ".")+1:]
	if _, err := strconv.Atoi(last); err == nil {
		return "", invalid("%q: IP-Adressen sind als Domain nicht möglich", raw)
	}
	return d, nil
}

// normalizeCIDRs wandelt einzelne IPs und CIDR-Bereiche in die kanonische Form um.
func normalizeCIDRs(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var canon string
		if ip := net.ParseIP(s); ip != nil {
			canon = ip.String()
		} else if _, n, err := net.ParseCIDR(s); err == nil {
			canon = n.String()
		} else {
			return nil, invalid("%q ist keine gültige IP-Adresse oder kein gültiger CIDR-Bereich", raw)
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, nil
}

// Validate normalisiert die Eingabe und meldet den ersten Fehler in Klartext.
func (in *HostInput) Validate() error {
	domains := []string{}
	seen := map[string]bool{}
	for _, raw := range in.Domains {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		d, err := normalizeDomain(raw)
		if err != nil {
			return err
		}
		if !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return invalid("Bitte mindestens eine Domain angeben")
	}
	in.Domains = domains

	if in.Kind == "" {
		in.Kind = kindProxy
	}
	switch in.Kind {
	case kindProxy:
		if err := in.validateUpstream(); err != nil {
			return err
		}
	case kindRedirect:
		if err := in.validateRedirect(); err != nil {
			return err
		}
	case kindDead, kindStatus:
	default:
		return invalid("Unbekannte Art von Host")
	}
	if in.Kind != kindProxy {
		in.BlockExploits = false
		in.Scheme, in.UpstreamHost, in.UpstreamPort, in.SkipVerify, in.UpstreamHostHeader = "http", "", 0, false, false
	}
	// Wartung gibt es nur, wo ein Dienst dahintersteht.
	if in.Kind != kindProxy {
		in.Maintenance, in.MaintenanceBypass, in.MaintenanceText = false, false, ""
	}
	in.MaintenanceText = strings.TrimSpace(in.MaintenanceText)
	if len(in.MaintenanceText) > maxErrorText {
		return invalid("Der Wartungstext darf höchstens %d Zeichen lang sein", maxErrorText)
	}
	if in.Kind != kindRedirect {
		in.RedirectURL, in.RedirectCode, in.RedirectKeepPath = "", 0, false
	}
	if in.Kind == kindStatus {
		in.StatusTitle = strings.TrimSpace(in.StatusTitle)
		if len(in.StatusTitle) > maxStatusTitle {
			return invalid("Der Titel darf höchstens %d Zeichen lang sein", maxStatusTitle)
		}
		if len(in.StatusHosts) == 0 {
			return invalid("Bitte mindestens einen Dienst für die Statusseite auswählen")
		}
	} else {
		in.StatusTitle, in.StatusHosts = "", []int64{}
	}
	switch in.SecurityHeaders {
	case "":
		in.SecurityHeaders = secHeadersBasic
	case secHeadersOff, secHeadersBasic, secHeadersStrict:
	default:
		return invalid("Unbekannte Einstellung für die Sicherheits-Header")
	}

	if len(in.Notes) > 500 {
		return invalid("Die Notiz darf höchstens 500 Zeichen lang sein")
	}
	switch in.TLSMin {
	case "":
		in.TLSMin = tlsMin12
	case tlsMin12, tlsMin13:
	default:
		return invalid("Unbekannte TLS-Mindestversion")
	}
	if in.AllowHTTP && in.HSTS {
		return invalid("HSTS verlangt HTTPS. Bitte HTTPS erzwingen oder HSTS abschalten")
	}
	if in.Kind == kindRedirect || in.Kind == kindDead {
		in.AccessListID = 0
	}
	if in.AccessListID < 0 {
		return invalid("Unbekannte Zugriffsliste")
	}
	return nil
}

func (in *HostInput) validateUpstream() error {
	if in.Scheme != "http" && in.Scheme != "https" {
		return invalid("Das Ziel-Protokoll muss http oder https sein")
	}
	in.UpstreamHost = strings.TrimSpace(in.UpstreamHost)
	in.UpstreamHost = strings.TrimSuffix(strings.TrimPrefix(in.UpstreamHost, "["), "]")
	if net.ParseIP(in.UpstreamHost) == nil && !upstreamHostRe.MatchString(in.UpstreamHost) {
		return invalid("%q ist kein gültiges Ziel (Hostname oder IP, ohne http:// und ohne Port)", in.UpstreamHost)
	}
	if in.UpstreamPort < 1 || in.UpstreamPort > 65535 {
		return invalid("Der Ziel-Port muss zwischen 1 und 65535 liegen")
	}
	if in.UpstreamPort == 2019 && isLoopbackHost(in.UpstreamHost) {
		return invalid("Die Caddy-Admin-API darf nicht als Ziel veröffentlicht werden")
	}
	return nil
}

func (in *HostInput) validateRedirect() error {
	in.RedirectURL = strings.TrimSpace(in.RedirectURL)
	u, err := url.Parse(in.RedirectURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(in.RedirectURL, " \t\r\n") {
		return invalid("Das Ziel der Weiterleitung muss eine vollständige Adresse mit http:// oder https:// sein")
	}
	switch in.RedirectCode {
	case 0:
		in.RedirectCode = 302
	case 301, 302, 307, 308:
	default:
		return invalid("Unbekannter Status für die Weiterleitung")
	}
	// Sonst landet der Browser in einer Endlosschleife.
	target := strings.ToLower(u.Hostname())
	for _, d := range in.Domains {
		if d == target && (u.Path == "" || u.Path == "/" || in.RedirectKeepPath) {
			return invalid("Die Weiterleitung zeigt auf sich selbst")
		}
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func headersOrBasic(mode string) string {
	if mode == "" {
		return secHeadersBasic
	}
	return mode
}

const hostColumns = `id, domains, scheme, upstream_host, upstream_port, skip_verify, upstream_host_header, hsts, enabled, notes, created_at, updated_at, security_headers, kind, redirect_url, redirect_code, redirect_keep_path, status_title, status_hosts, maintenance, maintenance_bypass, maintenance_text, tls_min, tls_bsi, allow_http, access_list_id, block_exploits`

func scanHost(s interface{ Scan(...any) error }) (Host, error) {
	var h Host
	var domains, statusHosts string
	err := s.Scan(&h.ID, &domains, &h.Scheme, &h.UpstreamHost, &h.UpstreamPort, &h.SkipVerify, &h.UpstreamHostHeader,
		&h.HSTS, &h.Enabled, &h.Notes, &h.CreatedAt, &h.UpdatedAt, &h.SecurityHeaders, &h.Kind, &h.RedirectURL, &h.RedirectCode, &h.RedirectKeepPath, &h.StatusTitle, &statusHosts, &h.Maintenance, &h.MaintenanceBypass, &h.MaintenanceText, &h.TLSMin, &h.TLSBSI, &h.AllowHTTP, &h.AccessListID, &h.BlockExploits)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal([]byte(domains), &h.Domains); err != nil {
		return h, err
	}
	if err := json.Unmarshal([]byte(statusHosts), &h.StatusHosts); err != nil {
		return h, err
	}
	return h, nil
}

func (d *DB) ListHosts(q querier) ([]Host, error) {
	rows, err := q.Query(`SELECT ` + hostColumns + ` FROM hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := []Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Domains[0] < hosts[j].Domains[0] })
	return hosts, nil
}

func (d *DB) GetHost(q querier, id int64) (Host, error) {
	return scanHost(q.QueryRow(`SELECT `+hostColumns+` FROM hosts WHERE id=?`, id))
}

// checkDomainConflicts meldet Domains, die bereits ein anderer Host belegt.
func checkDomainConflicts(hosts []Host, selfID int64, domains []string) error {
	for _, h := range hosts {
		if h.ID == selfID {
			continue
		}
		for _, have := range h.Domains {
			for _, want := range domains {
				if have == want {
					return invalid("Die Domain %s ist schon bei einem anderen Host eingetragen", want)
				}
			}
		}
	}
	return nil
}

func (d *DB) SaveHost(q querier, id int64, in HostInput) (int64, error) {
	domains, _ := json.Marshal(in.Domains)
	if in.StatusHosts == nil {
		in.StatusHosts = []int64{}
	}
	statusHosts, _ := json.Marshal(in.StatusHosts)
	kind := in.Kind
	if kind == "" {
		kind = kindProxy
	}
	tlsMin := in.TLSMin
	if tlsMin == "" {
		tlsMin = tlsMin12
	}
	now := time.Now().Unix()
	if id == 0 {
		res, err := q.Exec(`INSERT INTO hosts(domains,scheme,upstream_host,upstream_port,skip_verify,upstream_host_header,hsts,enabled,notes,created_at,updated_at,security_headers,kind,redirect_url,redirect_code,redirect_keep_path,status_title,status_hosts,maintenance,maintenance_bypass,maintenance_text,tls_min,tls_bsi,allow_http,access_list_id,block_exploits)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			string(domains), in.Scheme, in.UpstreamHost, in.UpstreamPort, in.SkipVerify, in.UpstreamHostHeader, in.HSTS, in.Enabled, in.Notes, now, now, headersOrBasic(in.SecurityHeaders), kind, in.RedirectURL, in.RedirectCode, in.RedirectKeepPath, in.StatusTitle, string(statusHosts), in.Maintenance, in.MaintenanceBypass, in.MaintenanceText, tlsMin, in.TLSBSI, in.AllowHTTP, in.AccessListID, in.BlockExploits)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	_, err := q.Exec(`UPDATE hosts SET domains=?,scheme=?,upstream_host=?,upstream_port=?,skip_verify=?,upstream_host_header=?,hsts=?,enabled=?,notes=?,updated_at=?,security_headers=?,kind=?,redirect_url=?,redirect_code=?,redirect_keep_path=?,status_title=?,status_hosts=?,maintenance=?,maintenance_bypass=?,maintenance_text=?,tls_min=?,tls_bsi=?,allow_http=?,access_list_id=?,block_exploits=? WHERE id=?`,
		string(domains), in.Scheme, in.UpstreamHost, in.UpstreamPort, in.SkipVerify, in.UpstreamHostHeader, in.HSTS, in.Enabled, in.Notes, now, headersOrBasic(in.SecurityHeaders), kind, in.RedirectURL, in.RedirectCode, in.RedirectKeepPath, in.StatusTitle, string(statusHosts), in.Maintenance, in.MaintenanceBypass, in.MaintenanceText, tlsMin, in.TLSBSI, in.AllowHTTP, in.AccessListID, in.BlockExploits, id)
	return id, err
}

// --- Einstellungen -------------------------------------------------------

type Settings struct {
	ACMEEmail      string   `json:"acme_email"`
	RetentionDays  int      `json:"retention_days"`
	TrustedProxies []string `json:"trusted_proxies"`
	// Kommt aus der Zugriffsliste "Intern" und wird dort gepflegt.
	InternalRanges []string `json:"-"`
	// Antwort auf Anfragen an Hostnamen, die nicht eingerichtet sind.
	DefaultAction   string `json:"default_action"`
	DefaultHTML     string `json:"default_html"`
	DefaultRedirect string `json:"default_redirect"`
	// Haben eine eigene Seite und ein eigenes Speichern, darum nicht Teil der Einstellungs-API.
	// GeoCountries ist die Liste des aktiven Modus, gesperrt oder freigegeben.
	GeoCountries []string `json:"-"`
	// GeoAllow: GeoCountries are the allowed countries, not the blocked ones.
	GeoAllow bool `json:"-"`
	// GeoHTTPRanges: the networks of GeoCountries as prefixes, for the hosts served over plain HTTP
	// (port 80 stays open in nftables for certificate validation). Filled by caddySettings.
	GeoHTTPRanges []string `json:"-"`
	// WAF je Host, wie Caddy sie bekommt (nur aktive Reverse Proxys mit Modus detect oder block).
	Waf    map[int64]WafConfig `json:"-"`
	WafDir string              `json:"-"`
	WafLog string              `json:"-"`
	// Globale Umgehung der WAF (WAF2), mit use_internal_networks samt den Netzen von „Intern“.
	WafBypass  []string `json:"-"`
	HideServer bool     `json:"-"`
	// Nur für die Caddy-Konfiguration, siehe caddySettings.
	StatusRoot string     `json:"-"`
	CertFiles  []certFile `json:"-"`
	ErrorPages ErrorPages `json:"-"`
	ACMENames  []string   `json:"-"`
	// Mit aktiver Blockliste könnten Prüfungen von Let's Encrypt über Port 443 scheitern.
	Blocklists  bool                 `json:"-"`
	AccessRules map[int64]accessRule `json:"-"`
}

var emailRe = regexp.MustCompile(`^[^@\s"]+@[^@\s"]+\.[^@\s"]+$`)

func (s *Settings) Validate() error {
	s.ACMEEmail = strings.TrimSpace(s.ACMEEmail)
	if s.ACMEEmail != "" && !emailRe.MatchString(s.ACMEEmail) {
		return invalid("Die E-Mail-Adresse ist ungültig")
	}
	if s.RetentionDays < 1 || s.RetentionDays > 365 {
		return invalid("Die Aufbewahrung muss zwischen 1 und 365 Tagen liegen")
	}
	cidrs, err := normalizeCIDRs(s.TrustedProxies)
	if err != nil {
		return err
	}
	s.TrustedProxies = cidrs
	switch s.DefaultAction {
	case defaultAction404, defaultActionDrop:
	case defaultActionPage:
		if strings.TrimSpace(s.DefaultHTML) == "" {
			return invalid("Bitte den Inhalt der Standardseite eingeben")
		}
	case defaultActionRedirect:
		s.DefaultRedirect = strings.TrimSpace(s.DefaultRedirect)
		u, err := url.Parse(s.DefaultRedirect)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(s.DefaultRedirect, " \t\r\n") {
			return invalid("Das Ziel der Weiterleitung muss eine vollständige Adresse mit http:// oder https:// sein")
		}
	default:
		return invalid("Unbekannte Einstellung für die Standardseite")
	}
	if len(s.DefaultHTML) > maxDefaultHTML {
		return invalid("Die Standardseite darf höchstens 64 KB groß sein")
	}
	return nil
}

func defaultInternalRanges() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
}

func (d *DB) GetSettings(q querier) (Settings, error) {
	s := Settings{
		RetentionDays: 30, TrustedProxies: []string{}, DefaultAction: defaultAction404, HideServer: true,
		InternalRanges: defaultInternalRanges(),
	}
	rows, err := q.Query(`SELECT key, value FROM settings WHERE key IN ('acme_email','retention_days','trusted_proxies','default_action','default_html','default_redirect','geo_block','geo_allow','geo_mode','hide_server')`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	var geoMode string
	var geoBlock, geoAllow []string
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return s, err
		}
		switch k {
		case "acme_email":
			s.ACMEEmail = v
		case "retention_days":
			if n, err := strconv.Atoi(v); err == nil {
				s.RetentionDays = n
			}
		case "trusted_proxies":
			_ = json.Unmarshal([]byte(v), &s.TrustedProxies)
		case "default_action":
			s.DefaultAction = v
		case "default_html":
			s.DefaultHTML = v
		case "default_redirect":
			s.DefaultRedirect = v
		case "geo_block":
			_ = json.Unmarshal([]byte(v), &geoBlock)
		case "geo_allow":
			_ = json.Unmarshal([]byte(v), &geoAllow)
		case "geo_mode":
			geoMode = v
		case "hide_server":
			s.HideServer = v != "0"
		}
	}
	s.GeoCountries = geoBlock
	if geoMode == geoModeAllow {
		s.GeoCountries = geoAllow
		s.GeoAllow = true
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	// Vor der nächsten Abfrage schließen: Eine Transaktion hat nur eine Verbindung.
	rows.Close()
	var allow string
	err = q.QueryRow(`SELECT allow FROM access_lists WHERE is_internal=1 LIMIT 1`).Scan(&allow)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal([]byte(allow), &s.InternalRanges)
}

func (d *DB) SaveSettings(q querier, s Settings) error {
	proxies, _ := json.Marshal(s.TrustedProxies)
	for k, v := range map[string]string{
		"acme_email":       s.ACMEEmail,
		"retention_days":   strconv.Itoa(s.RetentionDays),
		"trusted_proxies":  string(proxies),
		"default_action":   s.DefaultAction,
		"default_html":     s.DefaultHTML,
		"default_redirect": s.DefaultRedirect,
	} {
		if err := setSetting(q, k, v); err != nil {
			return err
		}
	}
	return nil
}

func setSetting(q querier, key, value string) error {
	_, err := q.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func getSetting(q querier, key string) (string, error) {
	var v string
	err := q.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// --- Änderungen an Hosts und Einstellungen -------------------------------

// applyChange führt mutate in einer Transaktion aus, überträgt das Ergebnis an
// Caddy und schreibt erst dann fest. Lehnt Caddy die Konfiguration ab, bleibt
// die Datenbank unverändert.
func (a *App) applyChange(ctx context.Context, mutate func(tx *sql.Tx) error) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	// Not bound to the request: once Caddy has the new configuration, a client that disconnects
	// must not roll the database back behind Caddy's back.
	tx, err := a.db.sql.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := mutate(tx); err != nil {
		return err
	}
	hosts, err := a.db.ListHosts(tx)
	if err != nil {
		return err
	}
	settings, err := a.caddySettings(tx)
	if err != nil {
		return err
	}
	if err := a.pushConfig(hosts, settings); err != nil {
		return fmt.Errorf("Caddy hat die Änderung nicht übernommen: %w", err)
	}
	if err := tx.Commit(); err != nil {
		// Caddy already runs the change: give it the stored state again.
		if hosts, serr := a.db.ListHosts(a.db.sql); serr == nil {
			if settings, serr := a.caddySettings(a.db.sql); serr == nil {
				if perr := a.pushConfig(hosts, settings); perr != nil {
					log.Printf("Caddy: gespeicherter Stand nicht wiederhergestellt: %v", perr)
				}
			}
		}
		return err
	}
	return nil
}

// hostnameOf entfernt einen eventuellen Port aus einem Host-Header.
func hostnameOf(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

// stripQuery liefert den Pfad ohne Query-String, damit Tokens aus URLs nicht in
// der Statistik-Datenbank landen. Der Pfad bleibt roh, damit kodierte
// Angriffsmuster wie %2e%2e/ erkennbar sind.
func stripQuery(uri string) string {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i]
	}
	return uri
}
