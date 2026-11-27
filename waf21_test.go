package main

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func putSettings(t *testing.T, a *App, body string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	a.handlePutWafSettings(rec, httptest.NewRequest("PUT", "/", strings.NewReader(body)), "admin")
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func getSettings(t *testing.T, a *App) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	a.handleGetWafSettings(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return m
}

func centralEvents(events *[]notifyMessage) []notifyMessage {
	var out []notifyMessage
	for _, e := range *events {
		if e.Type == "proxy.waf.central_changed" {
			out = append(out, e)
		}
	}
	return out
}

func TestWaf21SettingsGetAndPartialPut(t *testing.T) {
	a, _, events := wafApp(t)
	m := getSettings(t, a)
	for _, k := range []string{"use_internal_networks", "bypass_cidrs", "central", "new_host_mode", "exceptions", "defaults", "suggested"} {
		if _, ok := m[k]; !ok {
			t.Errorf("Feld %s fehlt: %v", k, m)
		}
	}
	c := m["central"].(map[string]any)
	if c["paranoia"].(float64) != 1 || c["detection_paranoia"].(float64) != 1 || c["anomaly_threshold"].(float64) != 5 || c["body_limit_kb"].(float64) != 1024 ||
		len(c["disabled_groups"].([]any)) != 0 || c["limits"].(map[string]any)["max_args"] != nil || m["new_host_mode"] != "detect" {
		t.Errorf("Standard: %v", m)
	}
	// Teil-Update oben und in central; detection_paranoia null heißt wie die Blockstufe.
	if code, m := putSettings(t, a, `{"central":{"paranoia":2,"detection_paranoia":4,"limits":{"max_args":100}}}`); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	_, m = putSettings(t, a, `{"use_internal_networks":true,"central":{"limits":{"arg_length":400}}}`)
	c = m["central"].(map[string]any)
	if c["paranoia"].(float64) != 2 || c["detection_paranoia"].(float64) != 4 || c["limits"].(map[string]any)["max_args"].(float64) != 100 ||
		c["limits"].(map[string]any)["arg_length"].(float64) != 400 || m["use_internal_networks"] != true {
		t.Errorf("Teil-Update: %v", m)
	}
	_, m = putSettings(t, a, `{"central":{"paranoia":3,"detection_paranoia":null,"limits":{"max_args":null}}}`)
	c = m["central"].(map[string]any)
	if c["detection_paranoia"].(float64) != 3 || c["limits"].(map[string]any)["max_args"] != nil || c["limits"].(map[string]any)["arg_length"].(float64) != 400 {
		t.Errorf("null: %v", c)
	}
	// Ein Ereignis je Speichern, keins ohne Änderung.
	before := len(centralEvents(events))
	putSettings(t, a, `{"central":{"paranoia":3}}`)
	if len(centralEvents(events)) != before {
		t.Error("Ereignis ohne Änderung")
	}
	putSettings(t, a, `{"central":{"anomaly_threshold":7},"new_host_mode":"block"}`)
	ev := centralEvents(events)
	if len(ev) != before+1 || !reflect.DeepEqual(ev[len(ev)-1].Data["changed_fields"], []string{"new_host_mode", "central.anomaly_threshold"}) {
		t.Errorf("Ereignis: %+v", ev)
	}
	// 422 mit Präfix central. und den bekannten Pfaden.
	code, m := putSettings(t, a, `{"new_host_mode":"lernen","bypass_cidrs":["0.0.0.0/0"],"central":{"paranoia":5,"disabled_groups":["x"],"limits":{"max_args":0}},
		"exceptions":[{"rule_id":949110}]}`)
	if code != 422 || !reflect.DeepEqual(fieldKeys(m), []string{"bypass_cidrs.0", "central.disabled_groups.0", "central.limits.max_args", "central.paranoia",
		"exceptions.0.rule_id", "new_host_mode"}) {
		t.Errorf("422: %d %v", code, fieldKeys(m))
	}
	if code, m := putSettings(t, a, `{"central":{"paranoia":3,"detection_paranoia":2}}`); code != 422 || fieldKeys(m)[0] != "central.detection_paranoia" {
		t.Errorf("Erkennung: %d %v", code, m)
	}
}

// inherit true folgt der zentralen Konfiguration, inherit false nicht; effective zeigt, was gilt.
func TestWaf21InheritAndEffective(t *testing.T) {
	a, fc, events := wafApp(t)
	erbt := wafProxyHost(t, a, "erbt.example.de")
	eigen := wafProxyHost(t, a, "eigen.example.de")
	if code, m := putWaf(t, a, eigen.ID, `{"inherit":false,"paranoia":1}`); code != 200 || m["inherit"] != false {
		t.Fatalf("%d %v", code, m)
	}
	if m := getWaf(t, a, erbt.ID); m["inherit"] != true {
		t.Fatalf("neuer Host erbt nicht: %v", m)
	}
	putSettings(t, a, `{"central":{"paranoia":3,"disabled_groups":["php"],"limits":{"max_args":50}}}`)
	cfg := string(fc.last)
	if strings.Count(cfg, "tx.blocking_paranoia_level=3") != 1 || strings.Count(cfg, "tx.blocking_paranoia_level=1") != 1 ||
		strings.Count(cfg, "ctl:ruleRemoveByTag=language-php") != 1 || strings.Count(cfg, "setvar:tx.max_num_args=50") != 1 {
		t.Errorf("Konfiguration folgt nicht nur dem erbenden Host")
	}
	m := getWaf(t, a, erbt.ID)
	eff := m["effective"].(map[string]any)
	if eff["paranoia"].(float64) != 3 || eff["detection_paranoia"].(float64) != 3 || !reflect.DeepEqual(eff["disabled_groups"], []any{"php"}) ||
		eff["limits"].(map[string]any)["max_args"].(float64) != 50 || m["paranoia"].(float64) != 1 {
		t.Errorf("effective erbt: %v / eigene paranoia %v", eff, m["paranoia"])
	}
	if eff := getWaf(t, a, eigen.ID)["effective"].(map[string]any); eff["paranoia"].(float64) != 1 || len(eff["disabled_groups"].([]any)) != 0 {
		t.Errorf("effective eigen: %v", eff)
	}
	if ev := centralEvents(events); len(ev) != 1 || ev[0].Data["hosts_affected"] != 1 {
		t.Errorf("hosts_affected: %+v", ev)
	}
	// Eigene Werte bleiben gespeichert und werden mit inherit false wieder aktiv.
	putWaf(t, a, erbt.ID, `{"paranoia":2}`)
	if eff := getWaf(t, a, erbt.ID)["effective"].(map[string]any); eff["paranoia"].(float64) != 3 {
		t.Errorf("eigener Wert wirkt trotz inherit: %v", eff)
	}
	putWaf(t, a, erbt.ID, `{"inherit":false}`)
	if eff := getWaf(t, a, erbt.ID)["effective"].(map[string]any); eff["paranoia"].(float64) != 2 {
		t.Errorf("nach inherit false: %v", eff)
	}
	rec := httptest.NewRecorder()
	a.handleListHosts(rec, httptest.NewRequest("GET", "/api/hosts", nil), "admin")
	if !strings.Contains(rec.Body.String(), `"waf_inherit":false`) {
		t.Errorf("waf_inherit: %s", rec.Body)
	}
}

// Eine zentrale Ausnahme wirkt auf zwei Hosts, auch auf einen mit eigenen Werten.
func TestWaf21CentralExceptions(t *testing.T) {
	a, fc, events := wafApp(t)
	one := wafProxyHost(t, a, "eins.example.de")
	two := wafProxyHost(t, a, "zwei.example.de")
	putWaf(t, a, two.ID, `{"inherit":false,"exceptions":[{"rule_id":941100,"target":"ARGS:text"}]}`)
	post := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		a.handleAddCentralException(rec, httptest.NewRequest("POST", "/", strings.NewReader(body)), "admin")
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	code, m := post(`{"rule_id":942100,"target":"ARGS:content","note":"Editor"}`)
	if code != 201 || m["target"] != "ARGS:content" {
		t.Fatalf("%d %v", code, m)
	}
	id := itoa(int64(m["id"].(float64)))
	cfg := string(fc.last)
	if strings.Count(cfg, `SecAction \"id:97001,phase:1,pass,t:none,nolog,ctl:ruleRemoveTargetById=942100;ARGS:content\"`) != 2 {
		t.Errorf("zentrale Ausnahme nicht bei beiden Hosts")
	}
	// Vor den Host-Ausnahmen.
	if i, j := strings.LastIndex(cfg, "id:97001"), strings.Index(cfg, "ruleRemoveTargetById=941100;ARGS:text"); i < 0 || j < 0 || j < i {
		t.Errorf("Reihenfolge: %d %d", i, j)
	}
	if ev := centralEvents(events); len(ev) != 1 || !reflect.DeepEqual(ev[0].Data["changed_fields"], []string{"exceptions"}) || ev[0].Data["hosts_affected"] != 2 {
		t.Errorf("Ereignis: %+v", ev)
	}
	if code, m := post(`{"rule_id":942100,"target":"ARGS:content"}`); code != 409 || m["id"] == nil {
		t.Errorf("Duplikat: %d %v", code, m)
	}
	if code, m := post(`{"rule_id":949110}`); code != 422 || fieldKeys(m)[0] != "rule_id" {
		t.Errorf("Auswertungsregel: %d %v", code, m)
	}
	if ex := getSettings(t, a)["exceptions"].([]any); len(ex) != 1 || ex[0].(map[string]any)["note"] != "Editor" {
		t.Errorf("Liste: %v", ex)
	}
	// Die zentralen Ausnahmen erscheinen nicht beim Host.
	if ex := getWaf(t, a, one.ID)["exceptions"].([]any); len(ex) != 0 {
		t.Errorf("Host-Liste: %v", ex)
	}
	// PUT ohne exceptions lässt sie stehen.
	putSettings(t, a, `{"central":{"paranoia":2}}`)
	if ex := getSettings(t, a)["exceptions"].([]any); len(ex) != 1 {
		t.Errorf("PUT ohne exceptions: %v", ex)
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("DELETE", "/", nil)
	r.SetPathValue("exid", id)
	a.handleDeleteCentralException(rec, r, "admin")
	if rec.Code != 204 || strings.Contains(string(fc.last), "id:97001") {
		t.Errorf("DELETE: %d", rec.Code)
	}
}

func TestWaf21NewHostMode(t *testing.T) {
	a, _, _ := wafApp(t)
	putSettings(t, a, `{"new_host_mode":"block"}`)
	h := wafProxyHost(t, a, "neu.example.de")
	if m := getWaf(t, a, h.ID); m["mode"] != "block" || m["inherit"] != true {
		t.Errorf("block: %v", m)
	}
	putSettings(t, a, `{"new_host_mode":"off"}`)
	if m := getWaf(t, a, wafProxyHost(t, a, "aus.example.de").ID); m["mode"] != "off" || m["inherit"] != true {
		t.Errorf("off: %v", m)
	}
	// Weiterleitungen bleiben aus.
	r, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindRedirect, Domains: []string{"weiter.example.de"}, RedirectURL: "https://neu.example.de", RedirectCode: 301, Enabled: true})
	if err != nil || r.WafMode != wafModeOff {
		t.Errorf("Weiterleitung: %q %v", r.WafMode, err)
	}
}

// Bestandshosts: inherit nur, wenn ihre Werte dem Standard entsprechen.
func TestWaf21MigrationInherit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alt.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE waf_hosts(host_id INTEGER PRIMARY KEY, mode TEXT NOT NULL, paranoia INTEGER NOT NULL, anomaly_threshold INTEGER NOT NULL, body_limit_kb INTEGER NOT NULL, profiles TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
		`INSERT INTO waf_hosts VALUES(1,'detect',1,5,1024,'[]',1)`,
		`INSERT INTO waf_hosts VALUES(2,'block',2,5,1024,'[]',1)`,
		`INSERT INTO waf_hosts VALUES(3,'block',1,7,1024,'["nextcloud"]',1)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all, err := db.loadWafConfigs(db.sql)
	if err != nil {
		t.Fatal(err)
	}
	if !all[1].Inherit || all[2].Inherit || all[3].Inherit || all[2].Paranoia != 2 || all[3].AnomalyThreshold != 7 {
		t.Errorf("inherit: %v %v %v", all[1].Inherit, all[2].Inherit, all[3].Inherit)
	}
}
