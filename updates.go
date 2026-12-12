package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	vulnInterval      = 24 * time.Hour
	vulnStartDelay    = 30 * time.Second
	agentStaleRunning = agentTimeout + 5*time.Minute
)

// deps.txt schreibt der Bau mit "go list -deps": alle wirklich eingebundenen Pakete.
//
//go:embed deps.txt
var usedPackages string

// affectsUsedPackages prüft, ob eine Schwachstelle ein genutztes Paket betrifft. Ohne genaue
// Angabe in der Datenbank zählt sie im Zweifel als betroffen.
func affectsUsedPackages(imports []string, used map[string]bool) bool {
	if len(imports) == 0 || len(used) == 0 {
		return true
	}
	for _, p := range imports {
		if used[p] {
			return true
		}
	}
	return false
}

func usedPackageSet() map[string]bool { return packageSet(usedPackages) }

func packageSet(list string) map[string]bool {
	used := map[string]bool{}
	for _, line := range strings.Fields(list) {
		used[line] = true
	}
	return used
}

// Caddy: dieselbe Prüfung für die Binary, die Caddy ausführt. Das Image legt dazu die Pakete
// ab, die Caddy wirklich einbindet (go list -deps in deploy/caddy). Ohne die Datei, etwa beim
// Caddy aus dem Debian-Paket, zählt jede Schwachstelle der eingebauten Module.
const (
	defaultCaddyBinary = "/usr/bin/caddy"
	defaultCaddyDeps   = "/usr/share/pk95proxy/caddy-deps.txt"
)

// Komponenten einer Schwachstelle. Ältere Berichte haben kein Feld: Sie betreffen das Panel.
const (
	componentPanel = "pk95proxy"
	componentCaddy = "caddy"
)

// caddyModules liest Go-Version und Module aus der Caddy-Binary. Fehlt sie, gibt es nichts zu prüfen.
func (a *App) caddyModules() (string, []ModuleVersion, error) {
	info, err := buildinfo.ReadFile(a.caddyBinary)
	if err != nil {
		return "", nil, err
	}
	return info.GoVersion, moduleVersions(info.Deps), nil
}

// vulnImports fragt die betroffenen Pakete einer Schwachstelle ab.
func (a *App) vulnImports(ctx context.Context, id string) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.osvAPI+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		Affected []struct {
			EcosystemSpecific struct {
				Imports []struct {
					Path string `json:"path"`
				} `json:"imports"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&doc) != nil {
		return nil
	}
	paths := []string{}
	for _, af := range doc.Affected {
		for _, i := range af.EcosystemSpecific.Imports {
			paths = append(paths, i.Path)
		}
	}
	return paths
}

type ModuleVersion struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type Vuln struct {
	Module  string `json:"module"`
	Version string `json:"version"`
	ID      string `json:"id"`
	// Component: pk95proxy (das Panel) oder caddy.
	Component string `json:"component,omitempty"`
}

// notifyKey unterscheidet dieselbe Schwachstelle in Panel und Caddy. Beim Panel bleibt es die
// ID, wie in Berichten vor 1.12.2.
func (v Vuln) notifyKey() string {
	if v.Component == "" || v.Component == componentPanel {
		return v.ID
	}
	return v.Component + ":" + v.ID
}

type VulnReport struct {
	CheckedAt int64  `json:"checked_at"`
	Error     string `json:"error,omitempty"`
	Vulns     []Vuln `json:"vulns"`
	// Caddy: geprüft, wenn die Binary lesbar war; CaddyError, wenn die Prüfung scheiterte.
	CaddyChecked bool   `json:"caddy_checked,omitempty"`
	CaddyError   string `json:"caddy_error,omitempty"`
}

// buildModules liefert die in dieses Programm einkompilierten Versionen.
func buildModules() (string, []ModuleVersion) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", nil
	}
	return info.GoVersion, moduleVersions(info.Deps)
}

func moduleVersions(deps []*debug.Module) []ModuleVersion {
	mods := []ModuleVersion{}
	for _, d := range deps {
		v := d
		if d.Replace != nil {
			v = d.Replace
		}
		mods = append(mods, ModuleVersion{Path: v.Path, Version: v.Version})
	}
	return mods
}

// queryOSV fragt die öffentliche Schwachstellen-Datenbank ab. Übertragen werden nur
// Modulnamen und Versionen.
func (a *App) queryOSV(ctx context.Context, goVersion string, mods []ModuleVersion) ([]Vuln, error) {
	return a.queryOSVFor(ctx, componentPanel, goVersion, mods, usedPackageSet())
}

// queryOSVFor prüft eine Binary. used sind ihre eingebundenen Pakete, leer heißt: alle zählen.
func (a *App) queryOSVFor(ctx context.Context, component, goVersion string, mods []ModuleVersion, used map[string]bool) ([]Vuln, error) {
	type pkg struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	type query struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
	}
	all := append([]ModuleVersion{{Path: "stdlib", Version: strings.TrimPrefix(goVersion, "go")}}, mods...)
	queries := make([]query, len(all))
	for i, m := range all {
		queries[i] = query{pkg{"Go", m.Path}, strings.TrimPrefix(m.Version, "v")}
	}
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.osvAPI+"/v1/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV antwortet mit HTTP %d", resp.StatusCode)
	}
	var out struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.Results) != len(all) {
		return nil, errors.New("unvollständige Antwort von OSV")
	}
	vulns := []Vuln{}
	for i, r := range out.Results {
		for _, v := range r.Vulns {
			if !affectsUsedPackages(a.vulnImports(ctx, v.ID), used) {
				continue
			}
			vulns = append(vulns, Vuln{Module: all[i].Path, Version: all[i].Version, ID: v.ID, Component: component})
		}
	}
	return vulns, nil
}

// checkCaddyVulns prüft die Caddy-Binary. Ohne Binary (Entwicklung) bleibt der Bericht ohne Caddy.
func (a *App) checkCaddyVulns(ctx context.Context, report *VulnReport) {
	goVersion, mods, err := a.caddyModules()
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		report.CaddyError = "Caddy-Binary nicht lesbar: " + err.Error()
		log.Print(report.CaddyError)
		return
	}
	used := map[string]bool{}
	if raw, err := os.ReadFile(a.caddyDeps); err == nil {
		used = packageSet(string(raw))
	}
	vulns, err := a.queryOSVFor(ctx, componentCaddy, goVersion, mods, used)
	if err != nil {
		if ctx.Err() == nil {
			report.CaddyError = "Schwachstellenprüfung für Caddy fehlgeschlagen: " + err.Error()
			log.Print(report.CaddyError)
		}
		return
	}
	report.CaddyChecked = true
	report.Vulns = append(report.Vulns, vulns...)
}

func (a *App) checkVulns(ctx context.Context) {
	goVersion, mods := buildModules()
	if goVersion == "" {
		return
	}
	report := VulnReport{CheckedAt: time.Now().UnixMilli(), Vulns: []Vuln{}}
	vulns, err := a.queryOSV(ctx, goVersion, mods)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		report.Error = "Schwachstellenprüfung fehlgeschlagen: " + err.Error()
		log.Print(report.Error)
	} else {
		report.Vulns = vulns
	}
	a.checkCaddyVulns(ctx, &report)
	if ctx.Err() != nil {
		return
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return
	}
	if err := setSetting(a.db.sql, "vuln_report", string(raw)); err != nil {
		log.Printf("Schwachstellenprüfung: %v", err)
	}
}

func (a *App) runVulnChecks(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(vulnStartDelay):
	}
	for {
		a.checkVulns(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(vulnInterval):
		}
	}
}

func (a *App) loadVulnReport() VulnReport {
	report := VulnReport{Vulns: []Vuln{}}
	if raw, err := getSetting(a.db.sql, "vuln_report"); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &report)
	}
	return report
}

// --- Austausch mit dem Agenten -------------------------------------------

func (a *App) requestPath() string { return filepath.Join(a.cfg.AgentDir, "request", "request") }
func (a *App) policyPath() string  { return filepath.Join(a.cfg.AgentDir, "request", "policy.json") }

func (a *App) readAgentStatus() (*AgentStatus, error) {
	raw, err := os.ReadFile(filepath.Join(a.cfg.AgentDir, "status.json"))
	if err != nil {
		return nil, err
	}
	var s AgentStatus
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	// Ein abgestürzter Lauf darf die Oberfläche nicht dauerhaft sperren.
	if s.Running != "" && time.Since(time.UnixMilli(s.RunningSince)) > agentStaleRunning {
		s.Running, s.RunningSince = "", 0
	}
	return &s, nil
}

func (a *App) readPolicy() AutoPolicy {
	p := defaultPolicy()
	raw, err := os.ReadFile(a.policyPath())
	if err != nil {
		return p
	}
	var loaded AutoPolicy
	if json.Unmarshal(raw, &loaded) == nil && loaded.valid() {
		return loaded
	}
	return p
}

type updatesView struct {
	Agent      *AgentStatus    `json:"agent"`
	AgentError string          `json:"agent_error,omitempty"`
	Queued     bool            `json:"queued"`
	Policy     AutoPolicy      `json:"policy"`
	GoVersion  string          `json:"go_version"`
	Modules    []ModuleVersion `json:"modules"`
	// Caddy-Binary, gelesen beim Abruf (fehlt ohne Binary).
	CaddyGoVersion string          `json:"caddy_go_version,omitempty"`
	CaddyModules   []ModuleVersion `json:"caddy_modules,omitempty"`
	Vulns          VulnReport      `json:"vulns"`
	GeoIPDate      int64           `json:"geoip_date"`
	// CoreMode: Pakete, Caddy und Panel aktualisiert PK95 Core über das Image.
	CoreMode bool `json:"core_mode"`
}

func (a *App) handleGetUpdates(w http.ResponseWriter, _ *http.Request, _ string) {
	view := updatesView{Policy: a.readPolicy(), Vulns: a.loadVulnReport(), CoreMode: a.core.Enabled}
	view.GoVersion, view.Modules = buildModules()
	if goVersion, mods, err := a.caddyModules(); err == nil {
		view.CaddyGoVersion, view.CaddyModules = goVersion, mods
	}
	status, err := a.readAgentStatus()
	switch {
	case err == nil:
		withRunningVersion(status, a.core.Enabled)
		view.Agent = status
	case !os.IsNotExist(err):
		view.AgentError = "Der Status des Update-Dienstes ist nicht lesbar"
		log.Printf("Agent-Status: %v", err)
	}
	if _, err := os.Stat(a.requestPath()); err == nil {
		view.Queued = true
	}
	if fi, err := os.Stat(filepath.Join(a.cfg.DataDir, "geoip.mmdb")); err == nil {
		view.GeoIPDate = fi.ModTime().UnixMilli()
	}
	writeJSON(w, http.StatusOK, view)
}

func (a *App) handleUpdateRequest(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Action string `json:"action"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !validAction(in.Action) {
		writeError(w, http.StatusBadRequest, "Unbekannter Auftrag")
		return
	}
	if a.core.Enabled && !coreAction(in.Action) {
		writeError(w, http.StatusConflict, "Updates übernimmt PK95 Core über das Image")
		return
	}
	switch err := a.queueAgentAction(in.Action); {
	case errors.Is(err, errAgentBusy), errors.Is(err, errAgentQueued):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		log.Printf("Update-Auftrag: %v", err)
		writeError(w, http.StatusBadGateway, "Der Auftrag konnte nicht abgelegt werden")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (a *App) handlePutPolicy(w http.ResponseWriter, r *http.Request, _ string) {
	if a.core.Enabled {
		writeError(w, http.StatusConflict, "Automatische Updates stellt man in PK95 Core ein")
		return
	}
	var in AutoPolicy
	if !readJSON(w, r, &in) {
		return
	}
	if !in.valid() {
		writeError(w, http.StatusBadRequest, "Unbekannte Einstellung für automatische Updates")
		return
	}
	raw, err := json.Marshal(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := writeFileAtomic(a.policyPath(), raw, 0o600); err != nil {
		log.Printf("Update-Einstellung: %v", err)
		writeError(w, http.StatusBadGateway, "Die Einstellung konnte nicht gespeichert werden")
		return
	}
	writeJSON(w, http.StatusOK, in)
}

// --- Benachrichtigung ----------------------------------------------------

func actionLabel(action string) string {
	switch action {
	case actionSecurity:
		return "Sicherheitsupdates"
	case actionAll:
		return "Alle Updates"
	case actionCaddy:
		return "Caddy"
	case actionPanel:
		return "PK95 Proxy"
	case actionGeoIP:
		return "Länder-Datenbank"
	}
	return action
}

func composeRunMessage(r AgentRun) notifyMessage {
	var b strings.Builder
	subject := "PK95 Proxy: " + actionLabel(r.Action) + " installiert"
	if r.OK {
		fmt.Fprintf(&b, "✅ %s installiert (%s)\n", actionLabel(r.Action), r.Trigger)
	} else {
		subject = "PK95 Proxy: " + actionLabel(r.Action) + " fehlgeschlagen"
		fmt.Fprintf(&b, "⚠️ %s fehlgeschlagen (%s)\n%s\n", actionLabel(r.Action), r.Trigger, r.Error)
	}
	const shown = 15
	for i, c := range r.Changes {
		if i == shown {
			fmt.Fprintf(&b, "… und %d weitere\n", len(r.Changes)-shown)
			break
		}
		fmt.Fprintf(&b, "%s: %s → %s\n", c.Package, c.From, c.To)
	}
	msg := notifyMessage{Subject: subject, Text: b.String(), Type: "update.done", Severity: "info"}
	if !r.OK {
		msg.Type, msg.Severity = "update.failed", "critical"
	}
	return msg
}

func composeVulnMessage(vulns []Vuln) notifyMessage {
	var b strings.Builder
	fmt.Fprintf(&b, "⚠️ %s im PK95 Proxy gefunden\n", plural(len(vulns), "neue Schwachstelle", "neue Schwachstellen"))
	for i, v := range vulns {
		if i == 10 {
			fmt.Fprintf(&b, "… und %d weitere\n", len(vulns)-10)
			break
		}
		where := ""
		if v.Component == componentCaddy {
			where = "Caddy: "
		}
		fmt.Fprintf(&b, "%s in %s%s %s\n", v.ID, where, v.Module, v.Version)
	}
	return notifyMessage{Subject: "PK95 Proxy: neue Schwachstellen", Text: b.String(), Type: "vulnerability.found", Severity: "warning"}
}

// deliverAll versendet an alle aktiven Kanäle. Ohne aktiven Kanal gilt das als erledigt,
// damit später eingerichtete Kanäle nicht mit Altlasten starten.
func (a *App) deliverAll(ctx context.Context, msg notifyMessage) error {
	cfg, err := a.db.loadNotifyConfig(a.db.sql)
	if err != nil {
		return err
	}
	var failed error
	sent := 0
	for channel, enabled := range a.notifyChannels(cfg) {
		if !enabled {
			continue
		}
		if err := a.deliver(ctx, channel, cfg, msg); err != nil {
			failed = err
			continue
		}
		sent++
	}
	if sent == 0 {
		return failed
	}
	return nil
}

// notifyUpdates meldet automatische und gescheiterte Läufe sowie neue Schwachstellen.
func (a *App) notifyUpdates(ctx context.Context) {
	if status, err := a.readAgentStatus(); err == nil {
		raw, _ := getSetting(a.db.sql, "notify_update_run")
		cursor, _ := strconv.ParseInt(raw, 10, 64)
		newest := cursor
		pending := []AgentRun{}
		for _, r := range status.Runs {
			if r.ID > newest {
				newest = r.ID
			}
			if r.ID > cursor && raw != "" && (r.Trigger == triggerAuto || !r.OK) {
				pending = append(pending, r)
			}
		}
		delivered := true
		for i := len(pending) - 1; i >= 0; i-- {
			if err := a.deliverAll(ctx, composeRunMessage(pending[i])); err != nil {
				log.Printf("Update-Benachrichtigung: %v", err)
				delivered = false
				break
			}
		}
		if delivered && (newest != cursor || raw == "") {
			if err := setSetting(a.db.sql, "notify_update_run", strconv.FormatInt(newest, 10)); err != nil {
				log.Printf("Update-Benachrichtigung: %v", err)
			}
		}
	}

	report := a.loadVulnReport()
	if report.CheckedAt == 0 || report.Error != "" {
		return
	}
	raw, _ := getSetting(a.db.sql, "notify_vulns")
	known := map[string]bool{}
	var ids []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &ids)
	}
	for _, id := range ids {
		known[id] = true
	}
	fresh := []Vuln{}
	current := []string{}
	for _, v := range report.Vulns {
		current = append(current, v.notifyKey())
		if !known[v.notifyKey()] {
			fresh = append(fresh, v)
		}
	}
	if raw != "" && len(fresh) > 0 {
		if err := a.deliverAll(ctx, composeVulnMessage(fresh)); err != nil {
			log.Printf("Schwachstellen-Benachrichtigung: %v", err)
			return
		}
	}
	if encoded, err := json.Marshal(current); err == nil && string(encoded) != raw {
		if err := setSetting(a.db.sql, "notify_vulns", string(encoded)); err != nil {
			log.Printf("Schwachstellen-Benachrichtigung: %v", err)
		}
	}
}
