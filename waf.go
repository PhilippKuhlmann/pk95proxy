package main

// Web Application Firewall pro Host: Coraza mit dem OWASP Core Rule Set 4 als Caddy-Modul
// (http.handlers.waf). Nur das Container-Image bringt Caddy mit diesem Modul mit; dort liegen auch
// die Versionen und die CRS-Plugins für Ausschlüsse unter defaultWafDir.
//
// Das Panel erzeugt die Coraza-Direktiven ausschließlich aus geprüften Feldern, freien Regeltext
// gibt es nicht. Lehnt Caddy eine Konfiguration trotzdem ab, läuft nur der betroffene Host ohne
// WAF weiter (fail-open), mit Fehler am Host und einem Ereignis waf.error.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wafModeOff    = "off"
	wafModeDetect = "detect"
	wafModeBlock  = "block"

	defaultWafDir     = "/usr/share/pk95-waf"
	wafMaxExclusions  = 100
	wafMaxBodyLimitKB = 8192
	wafMaxComment     = 200
	wafMaxPathPrefix  = 200
	wafMaxFallbacks   = 20

	// Eigene Regel-IDs im Bereich für lokale Regeln (bis 99 999), weit weg von den CRS-IDs.
	wafSetupRuleID      = 98000
	wafCentralRuleID0   = 97001
	wafExclusionRuleID0 = 98001
	wafSummaryRuleID    = 98999
)

// wafProfiles sind die mitgelieferten CRS-Plugins (deploy/waf/plugins.tsv). Ein Profil gilt nur,
// wenn seine Dateien im Image liegen.
var wafProfiles = []WafProfile{
	{ID: "nextcloud", Name: "Nextcloud", Version: "v1.8.1", Description: "Ausschlüsse für Nextcloud: WebDAV, Dateien, Editoren, Kalender und Kontakte."},
	{ID: "wordpress", Name: "WordPress", Version: "v1.2.0", Description: "Ausschlüsse für WordPress: Beiträge und Seiten bearbeiten, Verwaltung, REST-API."},
	{ID: "dokuwiki", Name: "DokuWiki", Version: "v1.0.0", Description: "Ausschlüsse für DokuWiki: Seiten bearbeiten und Verwaltung."},
	{ID: "drupal", Name: "Drupal", Version: "v1.0.0", Description: "Ausschlüsse für Drupal: Inhalte bearbeiten und Verwaltung."},
	{ID: "phpbb", Name: "phpBB", Version: "v1.0.0", Description: "Ausschlüsse für phpBB: Beiträge schreiben und Verwaltung."},
	{ID: "xenforo", Name: "XenForo", Version: "v1.0.0", Description: "Ausschlüsse für XenForo: Beiträge schreiben und Verwaltung."},
	{ID: "phpmyadmin", Name: "phpMyAdmin", Version: "v1.1.0", Description: "Ausschlüsse für phpMyAdmin: SQL-Abfragen und Tabellen bearbeiten."},
}

type WafProfile struct {
	ID          string `json:"id"`
	Name        string `json:"label"`
	Description string `json:"description"`
	Version     string `json:"version"`
}

type WafExclusion struct {
	ID         int64  `json:"id"`
	RuleID     int    `json:"rule_id"`
	PathPrefix string `json:"path_prefix"`
	Comment    string `json:"note"`
	// Nur diese Stelle, genau wie rules[].target im Protokoll (WAF2); leer heißt die ganze Regel.
	Target    string `json:"target"`
	CreatedAt int64  `json:"created_at"`
}

// WafTuning: die Einstellungen, die ein Host von der zentralen Konfiguration erben kann (WAF2.1).
// Im Host-Objekt und in central stehen sie flach mit denselben Namen.
type WafTuning struct {
	Paranoia          int       `json:"paranoia"`
	DetectionParanoia *int      `json:"detection_paranoia"`
	AnomalyThreshold  int       `json:"anomaly_threshold"`
	BodyLimitKB       int       `json:"body_limit_kb"`
	DisabledGroups    []string  `json:"disabled_groups"`
	Limits            WafLimits `json:"limits"`
}

// WafConfig ist die Ressource /api/hosts/{id}/waf.
type WafConfig struct {
	Mode string `json:"mode"`
	WafTuning
	Profiles    []string       `json:"profiles"`
	Exclusions  []WafExclusion `json:"exceptions"`
	BypassCIDRs []string       `json:"bypass_cidrs"`
	// WAF2.1: true übernimmt die WafTuning-Werte der zentralen Konfiguration; die eigenen bleiben gespeichert.
	Inherit bool `json:"inherit"`
	// Nur für die Direktiven: zentrale Ausnahmen, die vor den eigenen stehen.
	CentralExclusions []WafExclusion `json:"-"`
	// Nur lesend: Grund, warum die WAF dieses Hosts nicht geladen werden konnte.
	Error string `json:"error"`
}

// defaultWafTuning ist der CRS-Standard.
func defaultWafTuning() WafTuning {
	return WafTuning{Paranoia: 1, DetectionParanoia: intp(1), AnomalyThreshold: 5, BodyLimitKB: 1024, DisabledGroups: []string{}}
}

func defaultWafConfig(mode string) WafConfig {
	return WafConfig{Mode: mode, WafTuning: defaultWafTuning(), Profiles: []string{}, Exclusions: []WafExclusion{}, BypassCIDRs: []string{}}
}

func intp(n int) *int { return &n }

// detectionLevel: die Erkennungsstufe, mindestens die Blockstufe.
func (t WafTuning) detectionLevel() int {
	if t.DetectionParanoia == nil || *t.DetectionParanoia < t.Paranoia {
		return t.Paranoia
	}
	return *t.DetectionParanoia
}

// normalized: Erkennungsstufe als Zahl, leere Listen statt null.
func (t WafTuning) normalized() WafTuning {
	t.DetectionParanoia = intp(t.detectionLevel())
	t.DisabledGroups = nonNil(t.DisabledGroups)
	return t
}

// isDefault: entspricht dem CRS-Standard (für die Migration auf inherit).
func (t WafTuning) isDefault() bool {
	return t.Paranoia == 1 && t.detectionLevel() == 1 && t.AnomalyThreshold == 5 && t.BodyLimitKB == 1024 &&
		len(t.DisabledGroups) == 0 && limitsEmpty(t.Limits)
}

func limitsEmpty(l WafLimits) bool {
	return l.AllowedMethods == nil && l.AllowedContentTypes == nil && l.RestrictedExtensions == nil && l.MaxArgs == nil && l.ArgNameLength == nil &&
		l.ArgLength == nil && l.TotalArgLength == nil && l.MaxFileSizeKB == nil && l.CombinedFileSizesKB == nil
}

// effectiveWaf: was für den Host tatsächlich gilt.
func effectiveWaf(c WafConfig, central WafTuning, centralEx []WafExclusion) WafConfig {
	if c.Inherit {
		c.WafTuning = central
	}
	c.CentralExclusions = centralEx
	return c
}

// wafHostResponse ist GET /api/hosts/{id}/waf: die Ressource plus wirksame Werte, Standardwerte und Vorschläge.
type wafHostResponse struct {
	WafConfig
	Effective WafTuning       `json:"effective"`
	Defaults  WafLimits       `json:"defaults"`
	Suggested WafNumberLimits `json:"suggested"`
}

// --- Feldfehler (422) ----------------------------------------------------

// fieldErrors ist das Fehlerformat der WAF-Routen: {"error":…,"fields":{"exceptions.2.path_prefix":…}}.
type fieldErrors map[string]string

func (f fieldErrors) Error() string { return "Bitte die markierten Felder prüfen" }

func writeWafErr(w http.ResponseWriter, err error) {
	var f fieldErrors
	var v validationError
	switch {
	case errors.As(err, &f):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": f.Error(), "fields": map[string]string(f)})
	case errors.As(err, &v):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": v.msg, "fields": map[string]string{}})
	default:
		writeErr(w, err)
	}
}

// validPathPrefix: leer oder ein Pfad, der sich ohne Maskierung in eine Coraza-Regel schreiben lässt.
func validPathPrefix(p string) string {
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		return "Der Pfad muss mit / beginnen"
	}
	if len(p) > wafMaxPathPrefix {
		return fmt.Sprintf("Höchstens %d Zeichen", wafMaxPathPrefix)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c <= ' ' || c >= 0x7f || c == '"' || c == '\'' || c == '\\' {
			return "Nur sichtbare ASCII-Zeichen ohne Leerzeichen, Anführungszeichen und Backslash"
		}
	}
	// Coraza setzt %{…} als Variable ein.
	if strings.Contains(p, "%{") {
		return "%{ ist nicht erlaubt"
	}
	return ""
}

// wafEvaluationRule: Regeln des CRS, die nur Punkte zählen oder berichten. Eine Ausnahme für sie würde
// das Blockieren auf dem Pfad ganz abschalten.
func wafEvaluationRule(id int) bool {
	return (id >= 949000 && id <= 949999) || (id >= 959000 && id <= 959999) || (id >= 980000 && id <= 980999)
}

func validateExclusion(e WafExclusion, prefix string, f fieldErrors) {
	switch {
	case e.RuleID < 1 || e.RuleID > 999999:
		f[prefix+"rule_id"] = "Eine Regel-ID zwischen 1 und 999999"
	case wafEvaluationRule(e.RuleID):
		f[prefix+"rule_id"] = "Diese Regel wertet nur die Punkte aus. Eine Ausnahme würde das Blockieren auf dem Pfad ganz abschalten. Bitte die auslösende Regel ausnehmen."
	}
	if msg := validPathPrefix(e.PathPrefix); msg != "" {
		f[prefix+"path_prefix"] = msg
	}
	if len([]rune(e.Comment)) > wafMaxComment {
		f[prefix+"note"] = fmt.Sprintf("Höchstens %d Zeichen", wafMaxComment)
	}
	if msg := validTarget(e.Target); msg != "" {
		f[prefix+"target"] = msg
	}
}

// validate prüft alle Felder und normalisiert die Profile (sortiert, ohne Doppelte).
func (c *WafConfig) validate(available map[string]bool, wafAvailable, isProxy bool) error {
	f := fieldErrors{}
	switch c.Mode {
	case wafModeOff, wafModeDetect, wafModeBlock:
		if c.Mode != wafModeOff && !isProxy {
			f["mode"] = "Die WAF gibt es nur für Reverse Proxys"
		} else if c.Mode != wafModeOff && !wafAvailable {
			f["mode"] = "Dieser Caddy hat kein WAF-Modul (nur im Container-Image von PK95 Core)"
		}
	default:
		f["mode"] = "off, detect oder block"
	}
	c.WafTuning.validate("", f)
	c.BypassCIDRs = normalizeBypassCIDRs(c.BypassCIDRs, "bypass_cidrs", f)
	seen := map[string]bool{}
	profiles := []string{}
	for i, p := range c.Profiles {
		if !available[p] {
			f["profiles."+strconv.Itoa(i)] = "Unbekanntes Profil"
			continue
		}
		if !seen[p] {
			seen[p] = true
			profiles = append(profiles, p)
		}
	}
	sort.Strings(profiles)
	c.Profiles = profiles
	if c.Exclusions == nil {
		c.Exclusions = []WafExclusion{}
	}
	validateExclusionList(c.Exclusions, f)
	if len(f) > 0 {
		return f
	}
	return nil
}

// validateExclusionList prüft eine Liste von Ausnahmen (Host oder zentral) unter exceptions.N.
func validateExclusionList(list []WafExclusion, f fieldErrors) {
	if len(list) > wafMaxExclusions {
		f["exceptions"] = fmt.Sprintf("Höchstens %d Ausnahmen", wafMaxExclusions)
	}
	dup := map[string]bool{}
	for i, e := range list {
		prefix := "exceptions." + strconv.Itoa(i) + "."
		validateExclusion(e, prefix, f)
		key := wafExclusionKey(e)
		if dup[key] {
			f[prefix+"rule_id"] = "Diese Ausnahme steht schon in der Liste"
		}
		dup[key] = true
	}
}

// validate prüft die erbbaren Werte unter prefix ("" beim Host, "central." zentral) und ordnet
// die Gruppen wie in /api/waf/groups.
func (t *WafTuning) validate(prefix string, f fieldErrors) {
	if t.Paranoia < 1 || t.Paranoia > 4 {
		f[prefix+"paranoia"] = "1 bis 4"
	} else if t.DetectionParanoia != nil && (*t.DetectionParanoia < t.Paranoia || *t.DetectionParanoia > 4) {
		f[prefix+"detection_paranoia"] = fmt.Sprintf("Zwischen der Blockstufe (%d) und 4", t.Paranoia)
	}
	groups := []string{}
	disabled := map[string]bool{}
	for i, id := range t.DisabledGroups {
		if _, ok := wafGroupByID(id); !ok {
			f[prefix+"disabled_groups."+strconv.Itoa(i)] = "Unbekannte Gruppe"
			continue
		}
		disabled[id] = true
	}
	for _, g := range wafGroups {
		if disabled[g.ID] {
			groups = append(groups, g.ID)
		}
	}
	t.DisabledGroups = groups
	validateLimits(t.Limits, prefix+"limits.", f)
	if t.AnomalyThreshold < 2 || t.AnomalyThreshold > 100 {
		f[prefix+"anomaly_threshold"] = "Zwischen 2 und 100"
	}
	if t.BodyLimitKB < 0 || t.BodyLimitKB > wafMaxBodyLimitKB {
		f[prefix+"body_limit_kb"] = fmt.Sprintf("Zwischen 0 und %d", wafMaxBodyLimitKB)
	}
}

// applyDetectionNull setzt detection_paranoia nach den Regeln des Teil-Updates: null heißt gleich der
// Blockstufe; fehlt das Feld und läge es unter der Blockstufe, wird es angehoben.
func (t *WafTuning) applyDetectionNull(keys map[string]json.RawMessage) {
	if v, sent := keys["detection_paranoia"]; !sent {
		if t.DetectionParanoia != nil && *t.DetectionParanoia < t.Paranoia {
			t.DetectionParanoia = intp(t.Paranoia)
		}
	} else if string(v) == "null" {
		t.DetectionParanoia = intp(t.Paranoia)
	}
}

// --- Direktiven ----------------------------------------------------------

// wafDirectives erzeugt die Coraza-Konfiguration eines Hosts. Gleiche Einstellungen ergeben denselben
// Text; Coraza-Caddy nutzt dann dieselbe Instanz für mehrere Hosts.
func wafDirectives(c WafConfig, dir string) string {
	var b strings.Builder
	line := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	line("Include @coraza.conf-recommended")
	if c.Mode == wafModeBlock {
		line("SecRuleEngine On")
	} else {
		line("SecRuleEngine DetectionOnly")
	}
	// Antworten nie prüfen: Streaming (Jellyfin) bleibt ungepuffert.
	line("SecResponseBodyAccess Off")
	if c.BodyLimitKB == 0 {
		line("SecRequestBodyAccess Off")
	} else {
		limit := strconv.Itoa(c.BodyLimitKB * 1024)
		line("SecRequestBodyAccess On")
		line("SecRequestBodyLimit " + limit)
		line("SecRequestBodyInMemoryLimit " + limit)
		// Über der Grenze wird nur der Anfang geprüft und der Rest ungeprüft durchgereicht (Uploads).
		line("SecRequestBodyLimitAction ProcessPartial")
	}
	line("Include @crs-setup.conf.example")
	// Einstellungen vor dem CRS: 901 setzt nur, was hier noch fehlt.
	setup := []string{"id:" + strconv.Itoa(wafSetupRuleID), "phase:1", "pass", "t:none", "nolog",
		"setvar:tx.blocking_paranoia_level=" + strconv.Itoa(c.Paranoia),
		"setvar:tx.detection_paranoia_level=" + strconv.Itoa(c.detectionLevel()),
		"setvar:tx.inbound_anomaly_score_threshold=" + strconv.Itoa(c.AnomalyThreshold)}
	line(`SecAction "` + strings.Join(append(setup, limitSetvars(c.Limits)...), ",") + `"`)
	for _, p := range c.Profiles {
		line("Include " + wafPluginFile(dir, p, "config"))
		if fileExists(wafPluginFile(dir, p, "before")) {
			line("Include " + wafPluginFile(dir, p, "before"))
		}
	}
	// Abgeschaltete Gruppen: alle Regeln mit den Tags der Gruppe heraus, vor dem CRS.
	for i, id := range c.DisabledGroups {
		g, _ := wafGroupByID(id)
		actions := []string{"id:" + strconv.Itoa(wafGroupRuleID0+i), "phase:1", "pass", "t:none", "nolog"}
		for _, tag := range g.tags {
			actions = append(actions, "ctl:ruleRemoveByTag="+tag)
		}
		line(`SecAction "` + strings.Join(actions, ",") + `"`)
	}
	// Ausnahmen mit Pfad oder Stelle laufen vor dem CRS und gelten nur für diese Anfrage; die zentralen
	// (eigene Regel-IDs) vor denen des Hosts.
	scoped := func(list []WafExclusion, firstID int) {
		n := 0
		for _, e := range list {
			if e.PathPrefix == "" && e.Target == "" {
				continue
			}
			ctl := "ctl:ruleRemoveById=" + strconv.Itoa(e.RuleID)
			if e.Target != "" {
				ctl = "ctl:ruleRemoveTargetById=" + strconv.Itoa(e.RuleID) + ";" + e.Target
			}
			id := strconv.Itoa(firstID + n)
			if e.PathPrefix != "" {
				line(`SecRule REQUEST_FILENAME "@beginsWith ` + e.PathPrefix + `" "id:` + id + `,phase:1,pass,t:none,nolog,` + ctl + `"`)
			} else {
				line(`SecAction "id:` + id + `,phase:1,pass,t:none,nolog,` + ctl + `"`)
			}
			n++
		}
	}
	scoped(c.CentralExclusions, wafCentralRuleID0)
	scoped(c.Exclusions, wafExclusionRuleID0)
	line("Include @owasp_crs/*.conf")
	for _, p := range c.Profiles {
		if fileExists(wafPluginFile(dir, p, "after")) {
			line("Include " + wafPluginFile(dir, p, "after"))
		}
	}
	for _, e := range append(append([]WafExclusion{}, c.CentralExclusions...), c.Exclusions...) {
		if e.PathPrefix == "" && e.Target == "" {
			line("SecRuleRemoveById " + strconv.Itoa(e.RuleID))
		}
	}
	// Eine Zeile pro Anfrage mit Treffern: Block- und Erkennungswert, Schwelle, Blockstufe, Host-Header
	// und Methode. Phase 5 läuft auch nach einem Block; das Panel bündelt damit die einzelnen Treffer.
	// Der Erkennungswert umfasst auch Regeln oberhalb der Blockstufe.
	line(fmt.Sprintf(`SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@gt 0" "id:%d,phase:5,pass,t:none,log,noauditlog,severity:'NOTICE',msg:'PK95 summary',logdata:'pk95v2|%%{tx.blocking_inbound_anomaly_score}|%%{tx.inbound_anomaly_score_threshold}|%%{tx.detection_inbound_anomaly_score}|%%{tx.blocking_paranoia_level}|%%{SERVER_NAME}|%%{REQUEST_METHOD}'"`,
		wafSummaryRuleID))
	return b.String()
}

func wafPluginFile(dir, profile, part string) string {
	return filepath.Join(dir, "plugins", profile, profile+"-rule-exclusions-"+part+".conf")
}

func wafHandler(c WafConfig, dir string) obj {
	return obj{"handler": "waf", "load_owasp_crs": true, "directives": wafDirectives(c, dir)}
}

func wafHash(directives string) string {
	sum := sha256.Sum256([]byte(directives))
	return hex.EncodeToString(sum[:8])
}

// --- Laufzeit: Verfügbarkeit, Versionen, Ladefehler ----------------------

type wafVersions struct {
	Caddy  string `json:"caddy"`
	Coraza string `json:"coraza"`
	CRS    string `json:"crs"`
}

type wafHostError struct {
	hash string
	msg  string
}

type wafRuntime struct {
	mu sync.Mutex
	// Letzter erfolgreich geladener Stand je Host (Hash der Direktiven).
	loaded map[int64]string
	// Hosts, deren WAF Caddy mit genau diesem Stand abgelehnt hat. Sie laufen ohne WAF.
	errors map[int64]wafHostError
}

func (a *App) wafDir() string {
	if a.cfg.WafDir != "" {
		return a.cfg.WafDir
	}
	return defaultWafDir
}

func (a *App) wafLog() string {
	if a.cfg.WafLog != "" {
		return a.cfg.WafLog
	}
	return filepath.Join(filepath.Dir(a.cfg.AccessLog), "waf.log")
}

// readWafVersions liefert die Versionen aus dem Image; ohne die Datei gibt es keine WAF.
func readWafVersions(dir string) (wafVersions, bool) {
	var v wafVersions
	raw, err := os.ReadFile(filepath.Join(dir, "versions.json"))
	if err != nil || json.Unmarshal(raw, &v) != nil || v.CRS == "" {
		return v, false
	}
	return v, true
}

// availableWafProfiles: die bekannten Profile, deren Dateien im Image liegen.
func availableWafProfiles(dir string) map[string]bool {
	out := map[string]bool{}
	for _, p := range wafProfiles {
		if fileExists(wafPluginFile(dir, p.ID, "config")) {
			out[p.ID] = true
		}
	}
	return out
}

func (a *App) wafAvailable() bool {
	_, ok := readWafVersions(a.wafDir())
	return ok
}

func (a *App) wafHostErrors() map[int64]wafHostError {
	a.waf.mu.Lock()
	defer a.waf.mu.Unlock()
	out := make(map[int64]wafHostError, len(a.waf.errors))
	for k, v := range a.waf.errors {
		out[k] = v
	}
	return out
}

// --- Datenbank -----------------------------------------------------------

const wafSchema = `
CREATE TABLE IF NOT EXISTS waf_hosts(
	host_id INTEGER PRIMARY KEY,
	mode TEXT NOT NULL,
	paranoia INTEGER NOT NULL,
	anomaly_threshold INTEGER NOT NULL,
	body_limit_kb INTEGER NOT NULL,
	profiles TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	detection_paranoia INTEGER NOT NULL DEFAULT 0,
	disabled_groups TEXT NOT NULL DEFAULT '[]',
	bypass_cidrs TEXT NOT NULL DEFAULT '[]',
	limits TEXT NOT NULL DEFAULT '{}',
	inherit INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS waf_exclusions(
	id INTEGER PRIMARY KEY,
	host_id INTEGER NOT NULL,
	rule_id INTEGER NOT NULL,
	path_prefix TEXT NOT NULL,
	comment TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	UNIQUE(host_id, rule_id, path_prefix, target)
);
CREATE TABLE IF NOT EXISTS waf_events(
	id INTEGER PRIMARY KEY,
	ts INTEGER NOT NULL,
	host_id INTEGER NOT NULL,
	host TEXT NOT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	ip TEXT NOT NULL,
	country TEXT NOT NULL,
	score INTEGER NOT NULL,
	action TEXT NOT NULL,
	rules TEXT NOT NULL,
	rule_ids TEXT NOT NULL,
	detection_score INTEGER NOT NULL DEFAULT 0,
	min_paranoia INTEGER NOT NULL DEFAULT 0,
	block_paranoia INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_waf_events_ts ON waf_events(ts);
CREATE INDEX IF NOT EXISTS idx_waf_events_host_ts ON waf_events(host_id, ts);
`

// loadWafConfigs liefert die gespeicherten Einstellungen aller Hosts mit Zeile; Hosts ohne Zeile
// stehen auf off (Bestand vor der WAF).
func (d *DB) loadWafConfigs(q querier) (map[int64]WafConfig, error) {
	out := map[int64]WafConfig{}
	rows, err := q.Query(`SELECT host_id, mode, paranoia, anomaly_threshold, body_limit_kb, profiles, detection_paranoia, disabled_groups, bypass_cidrs, limits, inherit FROM waf_hosts`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		c := defaultWafConfig(wafModeOff)
		var id int64
		var detection int
		var profiles, groups, bypass, limits string
		if err := rows.Scan(&id, &c.Mode, &c.Paranoia, &c.AnomalyThreshold, &c.BodyLimitKB, &profiles, &detection, &groups, &bypass, &limits, &c.Inherit); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(profiles), &c.Profiles)
		_ = json.Unmarshal([]byte(groups), &c.DisabledGroups)
		_ = json.Unmarshal([]byte(bypass), &c.BypassCIDRs)
		_ = json.Unmarshal([]byte(limits), &c.Limits)
		if c.Profiles == nil {
			c.Profiles = []string{}
		}
		if c.DisabledGroups == nil {
			c.DisabledGroups = []string{}
		}
		if c.BypassCIDRs == nil {
			c.BypassCIDRs = []string{}
		}
		// 0: gespeichert vor 1.9.0, gleich der Blockstufe.
		c.DetectionParanoia = intp(max(detection, c.Paranoia))
		out[id] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(`SELECT id, host_id, rule_id, path_prefix, comment, target, created_at FROM waf_exclusions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e WafExclusion
		var hostID int64
		if err := rows.Scan(&e.ID, &hostID, &e.RuleID, &e.PathPrefix, &e.Comment, &e.Target, &e.CreatedAt); err != nil {
			return nil, err
		}
		// Host 0 sind die zentralen Ausnahmen (loadCentralExceptions).
		if hostID == 0 {
			continue
		}
		c, ok := out[hostID]
		if !ok {
			c = defaultWafConfig(wafModeOff)
			c.Inherit = true
		}
		c.Exclusions = append(c.Exclusions, e)
		out[hostID] = c
	}
	return out, rows.Err()
}

func (d *DB) getWafConfig(q querier, hostID int64) (WafConfig, error) {
	all, err := d.loadWafConfigs(q)
	if err != nil {
		return WafConfig{}, err
	}
	if c, ok := all[hostID]; ok {
		return c, nil
	}
	// Ohne gespeicherte Einstellung: aus, und es gilt die zentrale Konfiguration.
	c := defaultWafConfig(wafModeOff)
	c.Inherit = true
	return c, nil
}

func (d *DB) saveWafSettings(tx *sql.Tx, hostID int64, c WafConfig, now time.Time) error {
	profiles, _ := json.Marshal(c.Profiles)
	groups, _ := json.Marshal(nonNil(c.DisabledGroups))
	bypass, _ := json.Marshal(nonNil(c.BypassCIDRs))
	limits, _ := json.Marshal(c.Limits)
	_, err := tx.Exec(`INSERT INTO waf_hosts(host_id, mode, paranoia, anomaly_threshold, body_limit_kb, profiles, updated_at, detection_paranoia, disabled_groups, bypass_cidrs, limits, inherit)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(host_id) DO UPDATE SET mode=excluded.mode, paranoia=excluded.paranoia, anomaly_threshold=excluded.anomaly_threshold,
		body_limit_kb=excluded.body_limit_kb, profiles=excluded.profiles, updated_at=excluded.updated_at, detection_paranoia=excluded.detection_paranoia,
		disabled_groups=excluded.disabled_groups, bypass_cidrs=excluded.bypass_cidrs, limits=excluded.limits, inherit=excluded.inherit`,
		hostID, c.Mode, c.Paranoia, c.AnomalyThreshold, c.BodyLimitKB, string(profiles), now.UnixMilli(), c.detectionLevel(),
		string(groups), string(bypass), string(limits), c.Inherit)
	return err
}

// replaceWafExclusions übernimmt die Liste aus einem PUT: Einträge mit bekannter id (oder gleicher
// Regel und gleichem Pfad) behalten id und Anlagezeit, neue bekommen eine id, fehlende entfallen.
func (d *DB) replaceWafExclusions(tx *sql.Tx, hostID int64, list []WafExclusion, now time.Time) error {
	cur := map[int64]WafExclusion{}
	byKey := map[string]WafExclusion{}
	rows, err := tx.Query(`SELECT id, rule_id, path_prefix, comment, target, created_at FROM waf_exclusions WHERE host_id=?`, hostID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var e WafExclusion
		if err := rows.Scan(&e.ID, &e.RuleID, &e.PathPrefix, &e.Comment, &e.Target, &e.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		cur[e.ID] = e
		byKey[wafExclusionKey(e)] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM waf_exclusions WHERE host_id=?`, hostID); err != nil {
		return err
	}
	used := map[int64]bool{}
	for _, e := range list {
		prev, ok := cur[e.ID]
		if !ok || used[prev.ID] {
			prev, ok = byKey[wafExclusionKey(e)]
		}
		created := now.UnixMilli()
		var id any
		if ok && !used[prev.ID] {
			id, created = prev.ID, prev.CreatedAt
			used[prev.ID] = true
		}
		if _, err := tx.Exec(`INSERT INTO waf_exclusions(id, host_id, rule_id, path_prefix, comment, target, created_at) VALUES(?,?,?,?,?,?,?)`,
			id, hostID, e.RuleID, e.PathPrefix, e.Comment, e.Target, created); err != nil {
			return err
		}
	}
	return nil
}

// effectiveWafConfigs: die WAF, die Caddy tatsächlich bekommt (Reverse Proxy, aktiv, Modus nicht off).
func effectiveWafConfigs(hosts []Host, all map[int64]WafConfig, available bool) map[int64]WafConfig {
	out := map[int64]WafConfig{}
	if !available {
		return out
	}
	for _, h := range hosts {
		c, ok := all[h.ID]
		if ok && h.Enabled && h.Kind == kindProxy && c.Mode != wafModeOff {
			out[h.ID] = c
		}
	}
	return out
}

// --- Laden mit Rückfall --------------------------------------------------

// loadWithWafFallback lädt die Konfiguration. Scheitert sie und ist die WAF beteiligt, lädt es ohne
// die WAF der zuletzt geänderten Hosts und nimmt sie dann einzeln wieder hinzu. Wer dabei scheitert,
// läuft ohne WAF weiter. Liefert die geladene Konfiguration.
func (a *App) loadWithWafFallback(hosts []Host, settings Settings) ([]byte, error) {
	dir := settings.WafDir
	hashes := map[int64]string{}
	for id, c := range settings.Waf {
		hashes[id] = wafHash(wafDirectives(c, dir))
	}
	a.waf.mu.Lock()
	if a.waf.loaded == nil {
		a.waf.loaded, a.waf.errors = map[int64]string{}, map[int64]wafHostError{}
	}
	// Bekannt fehlerhafte Stände gar nicht erst versuchen.
	try := map[int64]WafConfig{}
	for id, c := range settings.Waf {
		if e, bad := a.waf.errors[id]; bad && e.hash == hashes[id] {
			continue
		}
		try[id] = c
	}
	suspects := []int64{}
	for id := range try {
		if a.waf.loaded[id] != hashes[id] {
			suspects = append(suspects, id)
		}
	}
	a.waf.mu.Unlock()

	load := func(waf map[int64]WafConfig) ([]byte, error) {
		s := settings
		s.Waf = waf
		raw, err := BuildCaddyConfig(hosts, s, a.cfg.AccessLog)
		if err != nil {
			return nil, err
		}
		return raw, a.caddy.Load(raw)
	}
	raw, err := load(try)
	if err == nil {
		a.markWafLoaded(try, hashes, nil)
		return raw, nil
	}
	var down *caddyDownError
	if len(try) == 0 || errors.As(err, &down) {
		return nil, err
	}
	if len(suspects) == 0 {
		for id := range try {
			suspects = append(suspects, id)
		}
	}
	sort.Slice(suspects, func(i, j int) bool { return suspects[i] < suspects[j] })
	good := map[int64]WafConfig{}
	for id, c := range try {
		good[id] = c
	}
	for _, id := range suspects {
		delete(good, id)
	}
	if raw, err = load(good); err != nil {
		// Auch ohne die geänderten Hosts nicht: Der Fehler liegt woanders.
		return nil, err
	}
	failed := map[int64]string{}
	lastOK := true
	for i, id := range suspects {
		if i >= wafMaxFallbacks {
			failed[id] = "Nicht geprüft: zu viele fehlerhafte WAF-Konfigurationen auf einmal"
			continue
		}
		good[id] = try[id]
		r, lerr := load(good)
		if lerr == nil {
			raw, lastOK = r, true
			continue
		}
		delete(good, id)
		failed[id], lastOK = truncate(lerr.Error(), 300), false
	}
	if !lastOK {
		if raw, err = load(good); err != nil {
			return nil, err
		}
	}
	a.markWafLoaded(good, hashes, failed)
	for id, msg := range failed {
		a.reportWafError(hosts, id, msg)
	}
	return raw, nil
}

func (a *App) markWafLoaded(loaded map[int64]WafConfig, hashes map[int64]string, failed map[int64]string) {
	a.waf.mu.Lock()
	defer a.waf.mu.Unlock()
	next := map[int64]string{}
	for id := range loaded {
		next[id] = hashes[id]
		delete(a.waf.errors, id)
	}
	a.waf.loaded = next
	for id, msg := range failed {
		a.waf.errors[id] = wafHostError{hash: hashes[id], msg: msg}
	}
	// Hosts ohne WAF haben auch keinen Fehler mehr.
	for id := range a.waf.errors {
		if _, ok := hashes[id]; !ok {
			delete(a.waf.errors, id)
		}
	}
}

func (a *App) reportWafError(hosts []Host, id int64, msg string) {
	domain := ""
	for _, h := range hosts {
		if h.ID == id && len(h.Domains) > 0 {
			domain = h.Domains[0]
		}
	}
	log.Printf("WAF: %s (Host %d) läuft ohne WAF: %s", domain, id, msg)
	a.emitWafEvent(notifyMessage{
		Subject: "PK95 Proxy: WAF für " + domain + " nicht geladen", Type: "proxy.waf.rules_failed", Severity: "critical",
		Text: "Die Web-Firewall für " + domain + " ließ sich nicht laden. Der Host läuft ohne WAF weiter.\n" + msg,
		Data: map[string]any{"host_id": id, "domain": domain, "error": msg},
	})
}

// emitWafEvent liefert ein WAF-Ereignis im Hintergrund aus (Core oder Benachrichtigungen).
func (a *App) emitWafEvent(msg notifyMessage) {
	if a.wafEventHook != nil {
		a.wafEventHook(msg)
		return
	}
	go func() {
		for attempt := 0; attempt < 3; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := a.deliverAll(ctx, msg)
			cancel()
			if err == nil {
				return
			}
			log.Printf("WAF-Ereignis %s: %v", msg.Type, err)
			time.Sleep(time.Duration(attempt+1) * 10 * time.Second)
		}
	}()
}

// --- API -----------------------------------------------------------------

func (a *App) wafHostFromPath(r *http.Request, q querier) (Host, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return Host{}, sql.ErrNoRows
	}
	return a.db.GetHost(q, id)
}

// wafView ist die Antwort von GET /api/hosts/{id}/waf. Die Felder von WAF2 stehen immer da, auch mit
// Standardwerten: Daran erkennt Core einen Proxy ab 1.9.0.
func (a *App) wafView(h Host, c WafConfig) wafHostResponse {
	if h.Kind != kindProxy {
		c.Mode = wafModeOff
	}
	c.Error = ""
	if e, ok := a.wafHostErrors()[h.ID]; ok {
		c.Error = e.msg
	}
	c.WafTuning = c.WafTuning.normalized()
	c.BypassCIDRs = nonNil(c.BypassCIDRs)
	eff := c.WafTuning
	if c.Inherit {
		eff = a.db.loadWafSettings(a.db.sql).Central.normalized()
	}
	return wafHostResponse{WafConfig: c, Effective: eff, Defaults: wafLimitDefaults(), Suggested: wafLimitSuggested()}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *App) handleGetHostWaf(w http.ResponseWriter, r *http.Request, _ string) {
	h, err := a.wafHostFromPath(r, a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	c, err := a.db.getWafConfig(a.db.sql, h.ID)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.wafView(h, c))
}

// readLenientJSON: Die WAF-Routen ignorieren unbekannte Felder, damit ein neueres Core auch mit einem
// älteren Proxy spricht.
func readLenientJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(dst); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "Ungültige Anfrage", "fields": map[string]string{}})
		return false
	}
	return true
}

// handlePutHostWaf ersetzt die Ressource. error wird ignoriert; Ausnahmen ohne id bekommen eine.
func (a *App) handlePutHostWaf(w http.ResponseWriter, r *http.Request, _ string) {
	h, err := a.wafHostFromPath(r, a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	// Teil-Update: Was fehlt, bleibt. exceptions im PUT ersetzt die Liste, fehlt es, bleibt sie.
	// In limits gilt dasselbe je Feld; null heißt dort CRS-Standard.
	in, err := a.db.getWafConfig(a.db.sql, h.ID)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var keys map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &in) != nil || json.Unmarshal(raw, &keys) != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "Ungültige Anfrage", "fields": map[string]string{}})
		return
	}
	in.Error = ""
	in.WafTuning.applyDetectionNull(keys)
	if h.Kind != kindProxy {
		writeWafErr(w, fieldErrors{"mode": "Die WAF gibt es nur für Reverse Proxys"})
		return
	}
	if err := in.validate(availableWafProfiles(a.wafDir()), a.wafAvailable(), true); err != nil {
		writeWafErr(w, err)
		return
	}
	var before WafConfig
	now := time.Now()
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		var err error
		if before, err = a.db.getWafConfig(tx, h.ID); err != nil {
			return err
		}
		if err := a.db.saveWafSettings(tx, h.ID, in, now); err != nil {
			return err
		}
		return a.db.replaceWafExclusions(tx, h.ID, in.Exclusions, now)
	})
	if err != nil {
		writeWafErr(w, err)
		return
	}
	if before.Mode != in.Mode {
		a.reportWafModeChange(h, before.Mode, in.Mode)
	}
	c, err := a.db.getWafConfig(a.db.sql, h.ID)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.wafView(h, c))
}

func (a *App) reportWafModeChange(h Host, from, to string) {
	domain := ""
	if len(h.Domains) > 0 {
		domain = h.Domains[0]
	}
	labels := map[string]string{wafModeOff: "aus", wafModeDetect: "nur erkennen", wafModeBlock: "blockieren"}
	a.emitWafEvent(notifyMessage{
		Subject: "PK95 Proxy: WAF für " + domain + " auf „" + labels[to] + "“", Type: "proxy.waf.mode_changed", Severity: "info",
		Text: "Web-Firewall für " + domain + ": " + labels[from] + " → " + labels[to],
		Data: map[string]any{"host_id": h.ID, "domain": domain, "from": from, "to": to},
	})
}

var errWafSkip = errors.New("waf: nichts zu tun")

func (a *App) handleAddWafExclusion(w http.ResponseWriter, r *http.Request, _ string) {
	h, err := a.wafHostFromPath(r, a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	a.addWafExclusion(w, r, h.ID)
}

// addWafExclusion legt eine Ausnahme für hostID an (0: zentral) und meldet, ob sie neu ist.
func (a *App) addWafExclusion(w http.ResponseWriter, r *http.Request, hostID int64) bool {
	h := Host{ID: hostID}
	var err error
	var in WafExclusion
	if !readLenientJSON(w, r, &in) {
		return false
	}
	f := fieldErrors{}
	validateExclusion(in, "", f)
	if len(f) > 0 {
		writeWafErr(w, f)
		return false
	}
	in.ID, in.CreatedAt = 0, time.Now().UnixMilli()
	var conflict, full bool
	var existing int64
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(MAX(CASE WHEN rule_id=? AND path_prefix=? AND target=? THEN id END),0) FROM waf_exclusions WHERE host_id=?`,
			in.RuleID, in.PathPrefix, in.Target, h.ID).Scan(&n, &existing); err != nil {
			return err
		}
		if conflict = existing > 0; conflict {
			return errWafSkip
		}
		if full = n >= wafMaxExclusions; full {
			return errWafSkip
		}
		res, err := tx.Exec(`INSERT INTO waf_exclusions(host_id, rule_id, path_prefix, comment, target, created_at) VALUES(?,?,?,?,?,?)`,
			h.ID, in.RuleID, in.PathPrefix, in.Comment, in.Target, in.CreatedAt)
		if err != nil {
			return err
		}
		in.ID, err = res.LastInsertId()
		return err
	})
	switch {
	case conflict:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Diese Ausnahme gibt es für den Host schon", "id": existing})
	case full:
		writeWafErr(w, fieldErrors{"rule_id": fmt.Sprintf("Höchstens %d Ausnahmen pro Host", wafMaxExclusions)})
	case err != nil:
		writeWafErr(w, err)
	default:
		writeJSON(w, http.StatusCreated, in)
		return true
	}
	return false
}

func (a *App) handleDeleteWafExclusion(w http.ResponseWriter, r *http.Request, _ string) {
	h, err := a.wafHostFromPath(r, a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	a.deleteWafExclusion(w, r, h.ID)
}

// deleteWafExclusion löscht eine Ausnahme von hostID (0: zentral) und meldet, ob es sie gab.
func (a *App) deleteWafExclusion(w http.ResponseWriter, r *http.Request, hostID int64) bool {
	h := Host{ID: hostID}
	exid, err := strconv.ParseInt(r.PathValue("exid"), 10, 64)
	if err != nil || exid <= 0 {
		writeError(w, http.StatusNotFound, "Nicht gefunden")
		return false
	}
	missing := false
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM waf_exclusions WHERE id=? AND host_id=?`, exid, h.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			missing = true
			return errWafSkip
		}
		return nil
	})
	switch {
	case missing:
		writeError(w, http.StatusNotFound, "Nicht gefunden")
	case err != nil:
		writeWafErr(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

type wafStatusView struct {
	// false: Caddy ohne Coraza-Modul (Installation ohne Container).
	Module        bool          `json:"module"`
	CRSVersion    string        `json:"crs_version"`
	CorazaVersion string        `json:"coraza_version"`
	RulesLoaded   bool          `json:"rules_loaded"`
	Error         string        `json:"error"`
	Hosts         []wafHostView `json:"hosts"`
	// WAF2 (1.9.0): heute an der WAF vorbeigeleitete Anfragen und die Collections für Ausnahmen.
	// exception_targets zeigt Core zugleich, dass der Proxy WAF2 kann.
	BypassedToday    int64    `json:"bypassed_today"`
	ExceptionTargets []string `json:"exception_targets"`
}

type wafHostView struct {
	HostID        int64  `json:"host_id"`
	Domain        string `json:"domain"`
	Mode          string `json:"mode"`
	Error         string `json:"error"`
	BypassedToday int64  `json:"bypassed_today"`
}

// wafRulesetMissing nennt, was vom Regelwerk im Image fehlt.
func wafRulesetMissing(dir string) []string {
	missing := []string{}
	if _, ok := readWafVersions(dir); !ok {
		missing = append(missing, "versions.json")
	}
	have := availableWafProfiles(dir)
	for _, p := range wafProfiles {
		if !have[p.ID] {
			missing = append(missing, "Profil "+p.ID)
		}
	}
	return missing
}

func (a *App) handleWafStatus(w http.ResponseWriter, r *http.Request, _ string) {
	v, ok := readWafVersions(a.wafDir())
	view := wafStatusView{Module: ok, CorazaVersion: v.Coraza, CRSVersion: v.CRS, Hosts: []wafHostView{}, ExceptionTargets: wafExceptionTargets}
	bypassed, total := a.wafBypassCounts(r.Context(), time.Now())
	view.BypassedToday = total
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	modes, err := a.db.loadWafConfigs(a.db.sql)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	errs := a.wafHostErrors()
	for _, h := range hosts {
		mode := wafModeOff
		if c, has := modes[h.ID]; has && h.Kind == kindProxy {
			mode = c.Mode
		}
		e, bad := errs[h.ID]
		if (mode == wafModeOff && !bad) || len(h.Domains) == 0 {
			continue
		}
		view.Hosts = append(view.Hosts, wafHostView{HostID: h.ID, Domain: h.Domains[0], Mode: mode, Error: e.msg, BypassedToday: bypassed[h.ID]})
		if bad && view.Error == "" {
			view.Error = h.Domains[0] + ": " + e.msg
		}
	}
	switch {
	case !ok:
		view.Error = "Caddy ohne WAF-Modul"
	default:
		if missing := wafRulesetMissing(a.wafDir()); len(missing) > 0 {
			view.Error = "Im Regelwerk fehlt: " + strings.Join(missing, ", ")
		}
	}
	view.RulesLoaded = ok && view.Error == ""
	writeJSON(w, http.StatusOK, view)
}

// handleWafProfiles: die mitgelieferten Profile, die im Image liegen.
func (a *App) handleWafProfiles(w http.ResponseWriter, _ *http.Request, _ string) {
	out := []WafProfile{}
	if a.wafAvailable() {
		have := availableWafProfiles(a.wafDir())
		for _, p := range wafProfiles {
			if have[p.ID] {
				out = append(out, p)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// fillWafModes setzt waf_mode je Host für die Host-Liste (nur lesend, für ein Badge).
func (a *App) fillWafModes(q querier, hosts []Host) error {
	all, err := a.db.loadWafConfigs(q)
	if err != nil {
		return err
	}
	for i := range hosts {
		hosts[i].WafMode, hosts[i].WafInherit = wafModeOff, true
		if c, ok := all[hosts[i].ID]; ok {
			hosts[i].WafInherit = c.Inherit
			if hosts[i].Kind == kindProxy {
				hosts[i].WafMode = c.Mode
			}
		}
	}
	return nil
}

// checkWafRuleset meldet beim Start, wenn das Image eine WAF verspricht, aber Teile fehlen, und wenn
// sich Coraza oder CRS seit dem letzten Start geändert haben.
func (a *App) checkWafRuleset() {
	dir := a.wafDir()
	if _, err := os.Stat(dir); err != nil {
		return // keine WAF in diesem Image
	}
	if missing := wafRulesetMissing(dir); len(missing) > 0 {
		msg := "Im Regelwerk der Web-Firewall fehlt: " + strings.Join(missing, ", ")
		log.Printf("WAF: %s", msg)
		a.emitWafEvent(notifyMessage{Subject: "PK95 Proxy: Regelwerk der WAF unvollständig", Type: "proxy.waf.rules_failed", Severity: "critical",
			Text: msg, Data: map[string]any{"error": msg}})
	}
	v, ok := readWafVersions(dir)
	if !ok {
		return
	}
	raw, _ := getSetting(a.db.sql, "waf_versions")
	var prev wafVersions
	_ = json.Unmarshal([]byte(raw), &prev)
	if prev.CRS == v.CRS && prev.Coraza == v.Coraza {
		return
	}
	if encoded, err := json.Marshal(v); err == nil {
		_ = setSetting(a.db.sql, "waf_versions", string(encoded))
	}
	if raw == "" {
		return // erster Start mit WAF, nichts aktualisiert
	}
	a.emitWafEvent(notifyMessage{Subject: "PK95 Proxy: Regelwerk der WAF aktualisiert", Type: "proxy.waf.rules_updated", Severity: "info",
		Text: "OWASP CRS " + prev.CRS + " → " + v.CRS + ", Coraza " + prev.Coraza + " → " + v.Coraza,
		Data: map[string]any{"crs_version": v.CRS, "coraza_version": v.Coraza, "previous": map[string]any{"crs_version": prev.CRS, "coraza_version": prev.Coraza}}})
}
