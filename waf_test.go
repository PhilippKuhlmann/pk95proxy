package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// wafTestDir legt ein Regelwerk wie im Image an: versions.json und die Dateien einiger Profile.
func wafTestDir(t *testing.T, profiles ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "versions.json"), []byte(`{"caddy":"v2.11.4","coraza":"v2.6.2","crs":"4.25.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		parts := []string{"config", "before"}
		if p == "nextcloud" {
			parts = append(parts, "after")
		}
		for _, part := range parts {
			f := wafPluginFile(dir, p, part)
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte("# "+p+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// fakeCaddy nimmt Konfigurationen an und lehnt solche ab, die reject enthalten.
type fakeCaddy struct {
	mu     sync.Mutex
	reject string
	loads  int
	last   []byte
}

func (f *fakeCaddy) serve(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.loads++
		if f.reject != "" && strings.Contains(string(body), f.reject) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"loading new config: http app module: waf: invalid directive"}`))
			return
		}
		f.last = body
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func wafApp(t *testing.T, profiles ...string) (*App, *fakeCaddy, *[]notifyMessage) {
	t.Helper()
	a := testApp(t)
	fc := &fakeCaddy{}
	a.caddy = NewCaddyClient(fc.serve(t))
	a.cfg.CaddyConfig = filepath.Join(a.cfg.DataDir, "caddy.json")
	a.cfg.WafDir = wafTestDir(t, profiles...)
	var mu sync.Mutex
	events := &[]notifyMessage{}
	a.wafEventHook = func(m notifyMessage) { mu.Lock(); *events = append(*events, m); mu.Unlock() }
	return a, fc, events
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestWafValidate(t *testing.T) {
	avail := map[string]bool{"nextcloud": true, "wordpress": true}
	ok := defaultWafConfig(wafModeBlock)
	ok.Profiles = []string{"wordpress", "nextcloud", "wordpress"}
	ok.Exclusions = []WafExclusion{{RuleID: 942100, PathPrefix: "/index.php/apps/text"}, {RuleID: 920350}}
	if err := ok.validate(avail, true, true); err != nil {
		t.Fatalf("gültig: %v", err)
	}
	if !reflect.DeepEqual(ok.Profiles, []string{"nextcloud", "wordpress"}) {
		t.Errorf("Profile nicht normalisiert: %v", ok.Profiles)
	}
	bad := WafConfig{Mode: "lernen", WafTuning: WafTuning{Paranoia: 5, AnomalyThreshold: 1, BodyLimitKB: 9000}, Profiles: []string{"joomla"},
		Exclusions: []WafExclusion{
			{RuleID: 0},
			{RuleID: 1, PathPrefix: "kein/slash"},
			{RuleID: 2, PathPrefix: "/mit leer"},
			{RuleID: 3, PathPrefix: `/a"b`},
			{RuleID: 4, PathPrefix: "/%{tx.x}"},
			{RuleID: 5, Comment: strings.Repeat("ä", 201)},
			{RuleID: 949110},
			{RuleID: 6, PathPrefix: "/x"},
			{RuleID: 6, PathPrefix: "/x"},
		}}
	err := bad.validate(avail, true, true)
	f, isFields := err.(fieldErrors)
	if !isFields {
		t.Fatalf("%T %v", err, err)
	}
	var keys []string
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"anomaly_threshold", "body_limit_kb", "exceptions.0.rule_id", "exceptions.1.path_prefix", "exceptions.2.path_prefix",
		"exceptions.3.path_prefix", "exceptions.4.path_prefix", "exceptions.5.note", "exceptions.6.rule_id", "exceptions.8.rule_id", "mode", "paranoia", "profiles.0"}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("Felder:\n%v\nerwartet\n%v", keys, want)
	}
	// Ohne WAF-Modul oder für eine Weiterleitung: nur off.
	c := defaultWafConfig(wafModeDetect)
	if err := c.validate(avail, false, true); err == nil || err.(fieldErrors)["mode"] == "" {
		t.Errorf("ohne Modul: %v", err)
	}
	if err := c.validate(avail, true, false); err == nil {
		t.Error("Weiterleitung mit WAF")
	}
	off := defaultWafConfig(wafModeOff)
	if err := off.validate(avail, false, false); err != nil {
		t.Errorf("off geht immer: %v", err)
	}
	many := defaultWafConfig(wafModeDetect)
	for i := 0; i <= wafMaxExclusions; i++ {
		many.Exclusions = append(many.Exclusions, WafExclusion{RuleID: 900000 + i})
	}
	if err := many.validate(avail, true, true); err == nil || err.(fieldErrors)["exceptions"] == "" {
		t.Errorf("zu viele Ausnahmen: %v", err)
	}
}

func TestWafDirectives(t *testing.T) {
	dir := wafTestDir(t, "nextcloud", "wordpress")
	c := defaultWafConfig(wafModeBlock)
	c.Paranoia, c.AnomalyThreshold, c.BodyLimitKB = 2, 7, 512
	c.Profiles = []string{"nextcloud", "wordpress"}
	c.Exclusions = []WafExclusion{{RuleID: 942100, PathPrefix: "/api/x"}, {RuleID: 920350}, {RuleID: 941100, PathPrefix: "/editor"}}
	d := wafDirectives(c, dir)
	lines := strings.Split(strings.TrimSpace(d), "\n")
	idx := func(s string) int {
		t.Helper()
		for i, l := range lines {
			if strings.Contains(l, s) {
				return i
			}
		}
		t.Fatalf("fehlt: %s\n%s", s, d)
		return -1
	}
	for _, want := range []string{"SecRuleEngine On", "SecResponseBodyAccess Off", "SecRequestBodyLimit 524288", "SecRequestBodyInMemoryLimit 524288",
		"SecRequestBodyLimitAction ProcessPartial", "tx.blocking_paranoia_level=2", "tx.inbound_anomaly_score_threshold=7"} {
		idx(want)
	}
	crs := idx("Include @owasp_crs/*.conf")
	if idx("Include @crs-setup.conf.example") > idx("id:98000") || idx("id:98000") > crs {
		t.Error("Reihenfolge der Einstellungen")
	}
	if idx("nextcloud-rule-exclusions-config.conf") > crs || idx("wordpress-rule-exclusions-before.conf") > crs || idx("nextcloud-rule-exclusions-after.conf") < crs {
		t.Error("Profile an falscher Stelle")
	}
	if strings.Contains(d, "wordpress-rule-exclusions-after.conf") {
		t.Error("Fehlende after-Datei eingebunden")
	}
	// Mit Pfad vor dem CRS, ohne Pfad danach.
	if idx(`"@beginsWith /api/x" "id:98001,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=942100"`) > crs {
		t.Error("Pfad-Ausnahme nach dem CRS")
	}
	idx(`"@beginsWith /editor" "id:98002,`)
	if idx("SecRuleRemoveById 920350") < crs {
		t.Error("Ausnahme ohne Pfad vor dem CRS")
	}
	if !strings.HasPrefix(lines[len(lines)-1], `SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@gt 0" "id:98999,phase:5`) {
		t.Errorf("Zusammenfassung fehlt am Ende: %s", lines[len(lines)-1])
	}
	detect := defaultWafConfig(wafModeDetect)
	detect.BodyLimitKB = 0
	dd := wafDirectives(detect, dir)
	if !strings.Contains(dd, "SecRuleEngine DetectionOnly") || !strings.Contains(dd, "SecRequestBodyAccess Off") || strings.Contains(dd, "SecRequestBodyLimit ") {
		t.Errorf("detect ohne Body:\n%s", dd)
	}
	// Gleiche Einstellungen, gleicher Text: Coraza nutzt dieselbe Instanz für mehrere Hosts.
	if wafHash(wafDirectives(detect, dir)) != wafHash(dd) {
		t.Error("nicht deterministisch")
	}
}

func TestWafHostAPIAndCaddyConfig(t *testing.T) {
	a, fc, events := wafApp(t, "nextcloud")
	// Ein neuer Reverse Proxy startet im Lernmodus, eine Weiterleitung ohne WAF.
	proxy, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindRedirect, Domains: []string{"alt.example.de"}, RedirectURL: "https://app.example.de", RedirectCode: 301, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if proxy.WafMode != wafModeDetect || redirect.WafMode != wafModeOff {
		t.Errorf("waf_mode: %q %q", proxy.WafMode, redirect.WafMode)
	}
	if !strings.Contains(string(fc.last), `"handler": "waf"`) || !strings.Contains(string(fc.last), "SecRuleEngine DetectionOnly") ||
		!strings.Contains(string(fc.last), `"http.handlers.waf"`) {
		t.Error("WAF fehlt in der Caddy-Konfiguration")
	}
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.SetPathValue("id", strings.Split(strings.TrimPrefix(path, "/api/hosts/"), "/")[0])
		if parts := strings.Split(path, "/exceptions/"); len(parts) == 2 {
			r.SetPathValue("exid", parts[1])
		}
		switch method {
		case "GET":
			a.handleGetHostWaf(rec, r, "admin")
		case "PUT":
			a.handlePutHostWaf(rec, r, "admin")
		case "POST":
			a.handleAddWafExclusion(rec, r, "admin")
		case "DELETE":
			a.handleDeleteWafExclusion(rec, r, "admin")
		}
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	pid := "/api/hosts/" + itoa(proxy.ID) + "/waf"
	code, m := do("GET", pid, "")
	if code != 200 || m["mode"] != "detect" || m["body_limit_kb"].(float64) != 1024 || m["error"] != "" {
		t.Fatalf("GET: %d %v", code, m)
	}
	// Bestand ohne Zeile: Standardwerte mit off.
	if code, m := do("GET", "/api/hosts/"+itoa(redirect.ID)+"/waf", ""); code != 200 || m["mode"] != "off" {
		t.Errorf("Weiterleitung: %d %v", code, m)
	}
	if code, _ := do("GET", "/api/hosts/999/waf", ""); code != 404 {
		t.Errorf("unbekannter Host: %d", code)
	}
	// PUT: Full-Replace, error wird ignoriert, unbekannte Felder auch.
	code, m = do("PUT", pid, `{"mode":"block","paranoia":2,"anomaly_threshold":7,"body_limit_kb":256,"profiles":["nextcloud"],
		"exceptions":[{"rule_id":942100,"path_prefix":"/api/x","note":"Editor"}],"error":"egal","neu_in_core":1}`)
	if code != 200 || m["mode"] != "block" || m["error"] != "" || len(m["exceptions"].([]any)) != 1 {
		t.Fatalf("PUT: %d %v", code, m)
	}
	first := m["exceptions"].([]any)[0].(map[string]any)
	if first["id"].(float64) <= 0 || first["created_at"].(float64) <= 0 {
		t.Errorf("Ausnahme ohne id: %v", first)
	}
	if !strings.Contains(string(fc.last), "SecRuleEngine On") || !strings.Contains(string(fc.last), "ctl:ruleRemoveById=942100") {
		t.Error("Caddy hat die neue WAF nicht bekommen")
	}
	if len(*events) != 1 || (*events)[0].Type != "proxy.waf.mode_changed" || (*events)[0].Data["to"] != "block" {
		t.Errorf("Ereignisse: %+v", *events)
	}
	// Ausnahme mit id bleibt erhalten, ohne id neu.
	code, m = do("PUT", pid, `{"mode":"block","paranoia":2,"anomaly_threshold":7,"body_limit_kb":256,"profiles":[],
		"exceptions":[{"id":`+itoa(int64(first["id"].(float64)))+`,"rule_id":942100,"path_prefix":"/api/x","note":"anders"},{"rule_id":920350}]}`)
	ex, _ := m["exceptions"].([]any)
	if code != 200 || len(ex) != 2 || ex[0].(map[string]any)["id"] != first["id"] || ex[0].(map[string]any)["created_at"] != first["created_at"] ||
		ex[0].(map[string]any)["note"] != "anders" {
		t.Fatalf("Ausnahmen im PUT: %d %v", code, m)
	}
	// 422 mit Punktpfaden.
	code, m = do("PUT", pid, `{"mode":"block","paranoia":1,"anomaly_threshold":5,"body_limit_kb":1024,"exceptions":[{"rule_id":1},{"rule_id":2,"path_prefix":"x"}]}`)
	if code != 422 || m["fields"].(map[string]any)["exceptions.1.path_prefix"] == nil {
		t.Errorf("422: %d %v", code, m)
	}
	// Teil-Update: Ohne exceptions und ohne paranoia bleiben beide stehen.
	code, m = do("PUT", pid, `{"mode":"detect"}`)
	if code != 200 || m["mode"] != "detect" || m["paranoia"].(float64) != 2 || len(m["exceptions"].([]any)) != 2 {
		t.Errorf("Teil-Update: %d %v", code, m)
	}
	// Auswertungsregeln lassen sich nicht ausnehmen, weder im PUT noch per POST.
	for _, id := range []string{"949110", "959100", "980170"} {
		code, m = do("PUT", pid, `{"exceptions":[{"rule_id":`+id+`}]}`)
		if code != 422 || !strings.Contains(fmt.Sprint(m["fields"].(map[string]any)["exceptions.0.rule_id"]), "wertet nur die Punkte aus") {
			t.Errorf("PUT %s: %d %v", id, code, m)
		}
		code, m = do("POST", pid+"/exceptions", `{"rule_id":`+id+`}`)
		if code != 422 || !strings.Contains(fmt.Sprint(m["fields"].(map[string]any)["rule_id"]), "auslösende Regel") {
			t.Errorf("POST %s: %d %v", id, code, m)
		}
	}
	if code, m := do("PUT", "/api/hosts/"+itoa(redirect.ID)+"/waf", `{"mode":"detect"}`); code != 422 || m["fields"].(map[string]any)["mode"] == nil {
		t.Errorf("Weiterleitung: %d %v", code, m)
	}
	// POST/DELETE einzelner Ausnahmen.
	code, m = do("POST", pid+"/exceptions", `{"rule_id":941100,"path_prefix":"/wiki","note":"Editor"}`)
	if code != 201 || m["id"].(float64) <= 0 || m["rule_id"].(float64) != 941100 {
		t.Fatalf("POST: %d %v", code, m)
	}
	newID := itoa(int64(m["id"].(float64)))
	if code, m := do("POST", pid+"/exceptions", `{"rule_id":941100,"path_prefix":"/wiki"}`); code != 409 || itoa(int64(m["id"].(float64))) != newID {
		t.Errorf("doppelt: %d %v", code, m)
	}
	if code, m := do("POST", pid+"/exceptions", `{"rule_id":0}`); code != 422 || m["fields"].(map[string]any)["rule_id"] == nil {
		t.Errorf("POST 422: %d %v", code, m)
	}
	if code, _ := do("DELETE", pid+"/exceptions/"+newID, ""); code != 204 {
		t.Errorf("DELETE: %d", code)
	}
	if code, _ := do("DELETE", pid+"/exceptions/"+newID, ""); code != 404 {
		t.Errorf("DELETE doppelt: %d", code)
	}
	// Host-Liste mit waf_mode; Löschen entfernt die WAF-Zeilen.
	rec := httptest.NewRecorder()
	a.handleListHosts(rec, httptest.NewRequest("GET", "/api/hosts", nil), "admin")
	if !strings.Contains(rec.Body.String(), `"waf_mode":"detect"`) || !strings.Contains(rec.Body.String(), `"waf_mode":"off"`) {
		t.Errorf("Liste: %s", rec.Body)
	}
	del := httptest.NewRequest("DELETE", "/api/hosts/"+itoa(proxy.ID), nil)
	del.SetPathValue("id", itoa(proxy.ID))
	a.handleDeleteHost(httptest.NewRecorder(), del, "admin")
	var n int
	_ = a.db.sql.QueryRow(`SELECT (SELECT COUNT(*) FROM waf_hosts) + (SELECT COUNT(*) FROM waf_exclusions)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d WAF-Zeilen übrig", n)
	}
}

// Die Routen hängen im Router; ohne Token gibt es nichts.
func TestWafRoutes(t *testing.T) {
	a, _ := coreApp(t)
	h := a.routes()
	for _, p := range []string{"/api/waf/status", "/api/waf/profiles", "/api/waf/events", "/api/waf/stats", "/api/hosts/1/waf"} {
		if w := call(h, "GET", p, "", ""); w.Code != 401 {
			t.Errorf("%s ohne Token: %d", p, w.Code)
		}
		if w := call(h, "GET", p, testCoreToken, ""); w.Code == 404 && p != "/api/hosts/1/waf" {
			t.Errorf("%s fehlt: %d", p, w.Code)
		}
	}
}

// Ohne WAF im Image (Installation ohne Container): neue Hosts bleiben auf off, mode≠off ergibt 422.
func TestWafUnavailable(t *testing.T) {
	a, fc, _ := wafApp(t)
	a.cfg.WafDir = filepath.Join(t.TempDir(), "fehlt")
	h, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if h.WafMode != wafModeOff || strings.Contains(string(fc.last), `"handler": "waf"`) {
		t.Errorf("ohne Modul: %q", h.WafMode)
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("PUT", "/", strings.NewReader(`{"mode":"detect"}`))
	r.SetPathValue("id", itoa(h.ID))
	a.handlePutHostWaf(rec, r, "admin")
	if rec.Code != 422 {
		t.Errorf("PUT: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	a.handleWafStatus(rec, httptest.NewRequest("GET", "/", nil), "admin")
	if !strings.Contains(rec.Body.String(), `"module":false`) || !strings.Contains(rec.Body.String(), `"error":"Caddy ohne WAF-Modul"`) ||
		!strings.Contains(rec.Body.String(), `"rules_loaded":false`) {
		t.Errorf("Status: %s", rec.Body)
	}
	rec = httptest.NewRecorder()
	a.handleWafProfiles(rec, httptest.NewRequest("GET", "/", nil), "admin")
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("Profile ohne Modul: %s", rec.Body)
	}
}

// Lehnt Caddy die WAF eines Hosts ab, läuft nur dieser Host ohne WAF weiter.
func TestWafFallbackPerHost(t *testing.T) {
	a, fc, events := wafApp(t, wafProfileIDs()...)
	good, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"gut.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	bad, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"schlecht.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.2", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Caddy lehnt jede Konfiguration mit dieser Ausnahme ab.
	fc.reject = "SecRuleRemoveById 424242"
	put := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
		r.SetPathValue("id", itoa(bad.ID))
		a.handlePutHostWaf(rec, r, "admin")
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	code, m := put(`{"mode":"block","paranoia":1,"anomaly_threshold":5,"body_limit_kb":1024,"exceptions":[{"rule_id":424242}]}`)
	if code != 200 || !strings.Contains(m["error"].(string), "invalid directive") {
		t.Fatalf("PUT: %d %v", code, m)
	}
	cfg := string(fc.last)
	if strings.Contains(cfg, "424242") || !strings.Contains(cfg, "SecRuleEngine DetectionOnly") {
		t.Error("Geladen sein muss der gute Host mit WAF, der schlechte ohne")
	}
	if saved, _ := os.ReadFile(a.cfg.CaddyConfig); string(saved) != cfg {
		t.Error("caddy.json ist nicht der geladene Stand")
	}
	found := false
	for _, ev := range *events {
		found = found || (ev.Type == "proxy.waf.rules_failed" && ev.Data["host_id"] == bad.ID)
	}
	if !found {
		t.Errorf("Ereignisse: %+v", *events)
	}
	rec := httptest.NewRecorder()
	a.handleWafStatus(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var st wafStatusView
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.Module || st.RulesLoaded || !strings.Contains(st.Error, "schlecht.example.de") || len(st.Hosts) != 2 {
		t.Fatalf("Status: %s", rec.Body)
	}
	for _, h := range st.Hosts {
		if (h.Domain == "schlecht.example.de") != (h.Error != "") {
			t.Errorf("Fehler am falschen Host: %+v", h)
		}
	}
	// Weitere Änderungen versuchen den fehlerhaften Stand nicht erneut.
	loads := fc.loads
	if _, err := a.saveHost(t.Context(), good.ID, HostInput{Kind: kindProxy, Domains: []string{"gut.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.3", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if fc.loads != loads+1 {
		t.Errorf("%d Ladeversuche", fc.loads-loads)
	}
	// Repariert: Der Fehler verschwindet.
	if code, m := put(`{"mode":"block","paranoia":1,"anomaly_threshold":5,"body_limit_kb":1024,"exceptions":[]}`); code != 200 || m["error"] != "" ||
		!strings.Contains(string(fc.last), "SecRuleEngine On") {
		t.Errorf("repariert: %d %v", code, m)
	}
	// Ein Fehler außerhalb der WAF wird nicht verschluckt.
	fc.reject = "gut.example.de"
	if _, err := a.saveHost(t.Context(), good.ID, HostInput{Kind: kindProxy, Domains: []string{"gut.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.4", UpstreamPort: 80, Enabled: true}); err == nil {
		t.Error("Fehler ohne WAF-Bezug verschluckt")
	}
}

func TestWafProfilesMatchPluginList(t *testing.T) {
	f, err := os.Open("deploy/waf/plugins.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 3 || len(parts[2]) != 64 {
			t.Fatalf("Zeile: %q", line)
		}
		got[parts[0]] = parts[1]
	}
	if len(got) != len(wafProfiles) {
		t.Fatalf("%d Plugins, %d Profile", len(got), len(wafProfiles))
	}
	for _, p := range wafProfiles {
		if got[p.ID] != p.Version || p.Description == "" || p.Name == "" {
			t.Errorf("%s: %q gegen %q", p.ID, p.Version, got[p.ID])
		}
	}
}

func TestWafStatusAndProfiles(t *testing.T) {
	a, _, _ := wafApp(t, wafProfileIDs()...)
	if _, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{"app.example.de"}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.handleWafStatus(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var st map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st["module"] != true || st["rules_loaded"] != true || st["error"] != "" || st["crs_version"] != "4.25.0" || st["coraza_version"] != "v2.6.2" {
		t.Errorf("Status: %s", rec.Body)
	}
	hosts := st["hosts"].([]any)
	if len(hosts) != 1 || hosts[0].(map[string]any)["mode"] != "detect" || hosts[0].(map[string]any)["domain"] != "app.example.de" {
		t.Errorf("Hosts: %v", hosts)
	}
	rec = httptest.NewRecorder()
	a.handleWafProfiles(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var profiles []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &profiles)
	if len(profiles) != len(wafProfiles) || profiles[0]["id"] != "nextcloud" || profiles[0]["label"] != "Nextcloud" || profiles[0]["description"] == "" {
		t.Errorf("Profile: %s", rec.Body)
	}
	// Fehlt ein Profil im Image, ist das Regelwerk nicht vollständig geladen.
	if err := os.RemoveAll(filepath.Join(a.cfg.WafDir, "plugins", "drupal")); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	a.handleWafStatus(rec, httptest.NewRequest("GET", "/", nil), "admin")
	if !strings.Contains(rec.Body.String(), `"rules_loaded":false`) || !strings.Contains(rec.Body.String(), "Profil drupal") {
		t.Errorf("unvollständig: %s", rec.Body)
	}
}

func wafProfileIDs() []string {
	var ids []string
	for _, p := range wafProfiles {
		ids = append(ids, p.ID)
	}
	return ids
}

// Ändern sich Coraza oder CRS zwischen zwei Starts, kommt einmal proxy.waf.rules_updated.
func TestWafRulesUpdatedEvent(t *testing.T) {
	a, _, events := wafApp(t, wafProfileIDs()...)
	a.checkWafRuleset()
	if len(*events) != 0 {
		t.Fatalf("erster Start: %+v", *events)
	}
	if err := os.WriteFile(filepath.Join(a.cfg.WafDir, "versions.json"), []byte(`{"caddy":"v2.11.4","coraza":"v2.7.0","crs":"4.26.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	a.checkWafRuleset()
	a.checkWafRuleset()
	if len(*events) != 1 || (*events)[0].Type != "proxy.waf.rules_updated" || (*events)[0].Data["crs_version"] != "4.26.0" {
		t.Errorf("%+v", *events)
	}
}
