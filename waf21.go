package main

// Zentrale WAF-Einstellungen (WAF2.1, 1.9.0): eine zentrale Konfiguration, die Hosts mit inherit
// übernehmen, dazu zentrale Ausnahmen für alle Hosts mit WAF und der Modus für neue Hosts.
// Die zentralen Ausnahmen liegen in waf_exclusions unter host_id 0.

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// emptyLimitsJSON ist WafLimits{} wie gespeichert; die Migration erkennt daran „keine Grenzwerte“.
const emptyLimitsJSON = `{"allowed_methods":null,"allowed_content_types":null,"restricted_extensions":null,"max_args":null,"arg_name_length":null,` +
	`"arg_length":null,"total_arg_length":null,"max_file_size_kb":null,"combined_file_sizes_kb":null}`

// WafSettings: GET/PUT /api/waf/settings.
type WafSettings struct {
	UseInternalNetworks bool      `json:"use_internal_networks"`
	BypassCIDRs         []string  `json:"bypass_cidrs"`
	Central             WafTuning `json:"central"`
	NewHostMode         string    `json:"new_host_mode"`
	// Liegen in waf_exclusions (host_id 0), nicht im gespeicherten JSON.
	Exceptions []WafExclusion `json:"exceptions"`
}

// wafSettingsStored ist der Teil, der als JSON unter waf_settings liegt.
type wafSettingsStored struct {
	UseInternalNetworks bool      `json:"use_internal_networks"`
	BypassCIDRs         []string  `json:"bypass_cidrs"`
	Central             WafTuning `json:"central"`
	NewHostMode         string    `json:"new_host_mode"`
}

type wafSettingsResponse struct {
	WafSettings
	Defaults  WafLimits       `json:"defaults"`
	Suggested WafNumberLimits `json:"suggested"`
}

func defaultWafSettings() WafSettings {
	return WafSettings{BypassCIDRs: []string{}, Central: defaultWafTuning(), NewHostMode: wafModeDetect, Exceptions: []WafExclusion{}}
}

func (d *DB) loadWafSettings(q querier) WafSettings {
	s := defaultWafSettings()
	if raw, err := getSetting(q, "waf_settings"); err == nil && raw != "" {
		stored := wafSettingsStored{Central: s.Central, NewHostMode: s.NewHostMode}
		if json.Unmarshal([]byte(raw), &stored) == nil {
			s.UseInternalNetworks, s.BypassCIDRs, s.Central, s.NewHostMode = stored.UseInternalNetworks, stored.BypassCIDRs, stored.Central, stored.NewHostMode
		}
	}
	s.BypassCIDRs = nonNil(s.BypassCIDRs)
	s.Central = s.Central.normalized()
	if s.NewHostMode == "" {
		s.NewHostMode = wafModeDetect
	}
	s.Exceptions = d.loadCentralExceptions(q)
	return s
}

func (d *DB) loadCentralExceptions(q querier) []WafExclusion {
	out := []WafExclusion{}
	rows, err := q.Query(`SELECT id, rule_id, path_prefix, comment, target, created_at FROM waf_exclusions WHERE host_id=0 ORDER BY id`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e WafExclusion
		if rows.Scan(&e.ID, &e.RuleID, &e.PathPrefix, &e.Comment, &e.Target, &e.CreatedAt) == nil {
			out = append(out, e)
		}
	}
	return out
}

func storeWafSettings(tx *sql.Tx, s WafSettings) error {
	raw, err := json.Marshal(wafSettingsStored{UseInternalNetworks: s.UseInternalNetworks, BypassCIDRs: nonNil(s.BypassCIDRs),
		Central: s.Central, NewHostMode: s.NewHostMode})
	if err != nil {
		return err
	}
	return setSetting(tx, "waf_settings", string(raw))
}

func (a *App) wafSettingsView() wafSettingsResponse {
	return wafSettingsResponse{WafSettings: a.db.loadWafSettings(a.db.sql), Defaults: wafLimitDefaults(), Suggested: wafLimitSuggested()}
}

func (a *App) handleGetWafSettings(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, a.wafSettingsView())
}

// handlePutWafSettings ist ein Teil-Update: Fehlt ein Feld oben, bleibt es. In central gilt dieselbe
// Semantik wie beim Host (fehlend bleibt, limits-Feld null = Standard, detection_paranoia null =
// Blockstufe). exceptions ersetzt die Liste nur, wenn es mitkommt.
func (a *App) handlePutWafSettings(w http.ResponseWriter, r *http.Request, _ string) {
	cur := a.db.loadWafSettings(a.db.sql)
	before := cur
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var keys, centralKeys map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &cur) != nil || json.Unmarshal(raw, &keys) != nil {
		writeWafErr(w, fieldErrors{})
		return
	}
	if c, ok := keys["central"]; ok {
		if json.Unmarshal(c, &centralKeys) != nil {
			writeWafErr(w, fieldErrors{"central": "Ein Objekt"})
			return
		}
		cur.Central.applyDetectionNull(centralKeys)
	}
	_, sentExceptions := keys["exceptions"]
	f := fieldErrors{}
	cur.BypassCIDRs = normalizeBypassCIDRs(cur.BypassCIDRs, "bypass_cidrs", f)
	cur.Central.validate("central.", f)
	switch cur.NewHostMode {
	case wafModeOff, wafModeDetect, wafModeBlock:
	default:
		f["new_host_mode"] = "off, detect oder block"
	}
	if sentExceptions {
		if cur.Exceptions == nil {
			cur.Exceptions = []WafExclusion{}
		}
		validateExclusionList(cur.Exceptions, f)
	}
	if len(f) > 0 {
		writeWafErr(w, f)
		return
	}
	snapshot := a.wafEffectiveSnapshot()
	now := time.Now()
	if err := a.applyChange(r.Context(), func(tx *sql.Tx) error {
		if err := storeWafSettings(tx, cur); err != nil {
			return err
		}
		if sentExceptions {
			return a.db.replaceWafExclusions(tx, 0, cur.Exceptions, now)
		}
		return nil
	}); err != nil {
		writeWafErr(w, err)
		return
	}
	a.wafBypass.reset()
	a.reportWafCentralChange(wafSettingsDiff(before, a.db.loadWafSettings(a.db.sql)), snapshot)
	writeJSON(w, http.StatusOK, a.wafSettingsView())
}

func (a *App) handleAddCentralException(w http.ResponseWriter, r *http.Request, _ string) {
	snapshot := a.wafEffectiveSnapshot()
	if a.addWafExclusion(w, r, 0) {
		a.reportWafCentralChange([]string{"exceptions"}, snapshot)
	}
}

func (a *App) handleDeleteCentralException(w http.ResponseWriter, r *http.Request, _ string) {
	snapshot := a.wafEffectiveSnapshot()
	if a.deleteWafExclusion(w, r, 0) {
		a.reportWafCentralChange([]string{"exceptions"}, snapshot)
	}
}

// wafEffectiveSnapshot hält fest, was je Host mit WAF gilt (Direktiven und Umgehung).
func (a *App) wafEffectiveSnapshot() map[int64]string {
	out := map[int64]string{}
	s, err := a.caddySettings(a.db.sql)
	if err != nil {
		return out
	}
	for id, c := range s.Waf {
		out[id] = wafDirectives(c, s.WafDir) + "\x00" + strings.Join(hostWafBypass(c, s.WafBypass), ",")
	}
	return out
}

// wafSettingsDiff nennt die geänderten Felder als Punktpfade.
func wafSettingsDiff(a, b WafSettings) []string {
	var out []string
	if a.UseInternalNetworks != b.UseInternalNetworks {
		out = append(out, "use_internal_networks")
	}
	if !reflect.DeepEqual(nonNil(a.BypassCIDRs), nonNil(b.BypassCIDRs)) {
		out = append(out, "bypass_cidrs")
	}
	if a.NewHostMode != b.NewHostMode {
		out = append(out, "new_host_mode")
	}
	ca, cb := a.Central.normalized(), b.Central.normalized()
	if ca.Paranoia != cb.Paranoia {
		out = append(out, "central.paranoia")
	}
	if *ca.DetectionParanoia != *cb.DetectionParanoia {
		out = append(out, "central.detection_paranoia")
	}
	if ca.AnomalyThreshold != cb.AnomalyThreshold {
		out = append(out, "central.anomaly_threshold")
	}
	if ca.BodyLimitKB != cb.BodyLimitKB {
		out = append(out, "central.body_limit_kb")
	}
	if !reflect.DeepEqual(ca.DisabledGroups, cb.DisabledGroups) {
		out = append(out, "central.disabled_groups")
	}
	var la, lb map[string]any
	ra, _ := json.Marshal(ca.Limits)
	rb, _ := json.Marshal(cb.Limits)
	_ = json.Unmarshal(ra, &la)
	_ = json.Unmarshal(rb, &lb)
	var limits []string
	for k := range la {
		if !reflect.DeepEqual(la[k], lb[k]) {
			limits = append(limits, "central.limits."+k)
		}
	}
	sort.Strings(limits)
	out = append(out, limits...)
	keys := func(l []WafExclusion) []string {
		var k []string
		for _, e := range l {
			k = append(k, wafExclusionKey(e)+"\x00"+e.Comment)
		}
		return k
	}
	if !reflect.DeepEqual(keys(a.Exceptions), keys(b.Exceptions)) {
		out = append(out, "exceptions")
	}
	return out
}

// reportWafCentralChange: ein Ereignis pro Speichern, mit der Zahl der Hosts, für die sich etwas ändert.
func (a *App) reportWafCentralChange(changed []string, before map[int64]string) {
	if len(changed) == 0 {
		return
	}
	after := a.wafEffectiveSnapshot()
	affected := 0
	for id, v := range after {
		if before[id] != v {
			affected++
		}
	}
	for id := range before {
		if _, ok := after[id]; !ok {
			affected++
		}
	}
	a.emitWafEvent(notifyMessage{
		Subject: "PK95 Proxy: zentrale WAF-Einstellungen geändert", Type: "proxy.waf.central_changed", Severity: "info",
		Text: "Geändert: " + strings.Join(changed, ", ") + ". Betroffene Hosts: " + strconv.Itoa(affected) + ".",
		Data: map[string]any{"changed_fields": changed, "hosts_affected": affected},
	})
}
