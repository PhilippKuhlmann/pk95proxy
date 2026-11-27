package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// putWaf schickt ein PUT an /api/hosts/{id}/waf und liefert Status und Antwort.
func putWaf(t *testing.T, a *App, id int64, body string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
	r.SetPathValue("id", itoa(id))
	a.handlePutHostWaf(rec, r, "admin")
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func getWaf(t *testing.T, a *App, id int64) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.SetPathValue("id", itoa(id))
	a.handleGetHostWaf(rec, r, "admin")
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return m
}

func fieldKeys(m map[string]any) []string {
	f, _ := m["fields"].(map[string]any)
	keys := []string{}
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func wafProxyHost(t *testing.T, a *App, domain string) Host {
	t.Helper()
	h, err := a.saveHost(t.Context(), 0, HostInput{Kind: kindProxy, Domains: []string{domain}, Scheme: "http", UpstreamHost: "10.0.0.1", UpstreamPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestWaf2GetAlwaysHasNewFields(t *testing.T) {
	a, _, _ := wafApp(t)
	h := wafProxyHost(t, a, "app.example.de")
	m := getWaf(t, a, h.ID)
	for _, k := range []string{"detection_paranoia", "disabled_groups", "bypass_cidrs", "limits", "defaults", "suggested"} {
		if _, ok := m[k]; !ok {
			t.Errorf("Feld %s fehlt: %v", k, m)
		}
	}
	if m["detection_paranoia"].(float64) != 1 || len(m["disabled_groups"].([]any)) != 0 || len(m["bypass_cidrs"].([]any)) != 0 {
		t.Errorf("Standard: %v", m)
	}
	limits := m["limits"].(map[string]any)
	defaults := m["defaults"].(map[string]any)
	for _, k := range []string{"allowed_methods", "allowed_content_types", "restricted_extensions", "max_args", "arg_name_length", "arg_length",
		"total_arg_length", "max_file_size_kb", "combined_file_sizes_kb"} {
		if v, ok := limits[k]; !ok || v != nil {
			t.Errorf("limits.%s: %v", k, v)
		}
		if _, ok := defaults[k]; !ok {
			t.Errorf("defaults.%s fehlt", k)
		}
	}
	if !reflect.DeepEqual(defaults["allowed_methods"], []any{"GET", "HEAD", "POST", "OPTIONS"}) || defaults["max_args"] != nil ||
		len(defaults["restricted_extensions"].([]any)) < 90 || len(defaults["allowed_content_types"].([]any)) != 6 {
		t.Errorf("defaults: %v", defaults)
	}
	sug := m["suggested"].(map[string]any)
	if sug["max_args"].(float64) != 255 || sug["total_arg_length"].(float64) != 64000 || sug["max_file_size_kb"].(float64) != 1024 || len(sug) != 6 {
		t.Errorf("suggested: %v", sug)
	}
}

func TestWaf2ParanoiaPut(t *testing.T) {
	a, fc, _ := wafApp(t)
	h := wafProxyHost(t, a, "app.example.de")
	// Erkennung über der Blockstufe.
	code, m := putWaf(t, a, h.ID, `{"inherit":false,"paranoia":2,"detection_paranoia":4}`)
	if code != 200 || m["paranoia"].(float64) != 2 || m["detection_paranoia"].(float64) != 4 {
		t.Fatalf("%d %v", code, m)
	}
	if !strings.Contains(string(fc.last), "tx.blocking_paranoia_level=2") || !strings.Contains(string(fc.last), "tx.detection_paranoia_level=4") {
		t.Error("Stufen nicht in der Konfiguration")
	}
	// Fehlt detection_paranoia, bleibt sie, solange sie nicht unter der Blockstufe läge; sonst wird sie angehoben.
	if _, m = putWaf(t, a, h.ID, `{"paranoia":3}`); m["detection_paranoia"].(float64) != 4 {
		t.Errorf("bleibt: %v", m["detection_paranoia"])
	}
	if _, m = putWaf(t, a, h.ID, `{"paranoia":1,"detection_paranoia":1}`); m["detection_paranoia"].(float64) != 1 {
		t.Fatalf("1: %v", m)
	}
	if _, m = putWaf(t, a, h.ID, `{"paranoia":3}`); m["detection_paranoia"].(float64) != 3 {
		t.Errorf("angehoben: %v", m["detection_paranoia"])
	}
	// null heißt wie die Blockstufe.
	putWaf(t, a, h.ID, `{"paranoia":1,"detection_paranoia":4}`)
	if _, m = putWaf(t, a, h.ID, `{"paranoia":2,"detection_paranoia":null}`); m["detection_paranoia"].(float64) != 2 {
		t.Errorf("null: %v", m["detection_paranoia"])
	}
	// Unter der Blockstufe oder außerhalb: Feldfehler auf detection_paranoia bzw. paranoia.
	if code, m = putWaf(t, a, h.ID, `{"paranoia":3,"detection_paranoia":2}`); code != 422 || !reflect.DeepEqual(fieldKeys(m), []string{"detection_paranoia"}) {
		t.Errorf("kleiner: %d %v", code, m)
	}
	if code, m = putWaf(t, a, h.ID, `{"paranoia":5}`); code != 422 || !reflect.DeepEqual(fieldKeys(m), []string{"paranoia"}) {
		t.Errorf("5: %d %v", code, m)
	}
}

func TestWaf2LimitsPut(t *testing.T) {
	a, fc, _ := wafApp(t)
	h := wafProxyHost(t, a, "app.example.de")
	code, m := putWaf(t, a, h.ID, `{"inherit":false,"limits":{"allowed_methods":["GET","POST","PROPFIND"],"restricted_extensions":[".bak",".old"],"max_args":100,"max_file_size_kb":2048}}`)
	if code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	cfg := string(fc.last)
	for _, want := range []string{"setvar:'tx.allowed_methods=GET POST PROPFIND'", "setvar:'tx.restricted_extensions=.bak/ .old/'", "setvar:tx.max_num_args=100",
		"setvar:tx.max_file_size=2097152"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("%s fehlt", want)
		}
	}
	if strings.Contains(cfg, "allowed_request_content_type") || strings.Contains(cfg, "tx.arg_length") {
		t.Error("Standardwerte ohne Grund gesetzt")
	}
	// Teil-Update in limits: Was fehlt, bleibt; null heißt Standard; [] heißt keine Endung gesperrt.
	_, m = putWaf(t, a, h.ID, `{"limits":{"arg_length":400,"max_args":null,"restricted_extensions":[]}}`)
	l := m["limits"].(map[string]any)
	if l["arg_length"].(float64) != 400 || l["max_args"] != nil || l["max_file_size_kb"].(float64) != 2048 ||
		len(l["allowed_methods"].([]any)) != 3 || l["restricted_extensions"] == nil || len(l["restricted_extensions"].([]any)) != 0 {
		t.Errorf("Teil-Update: %v", l)
	}
	if !strings.Contains(string(fc.last), "setvar:'tx.restricted_extensions=/'") {
		t.Error("Leere Endungsliste sperrt nichts")
	}
	// Fehlt limits ganz, bleibt alles.
	if _, m = putWaf(t, a, h.ID, `{"mode":"block"}`); m["limits"].(map[string]any)["arg_length"].(float64) != 400 {
		t.Errorf("ohne limits: %v", m["limits"])
	}
	code, m = putWaf(t, a, h.ID, `{"limits":{"allowed_methods":["GET","TRACE","GET"],"allowed_content_types":["Application/JSON","text/html; charset=utf-8"],
		"restricted_extensions":["bak",".BAK"],"max_args":0,"arg_name_length":10001,"total_arg_length":-1,"combined_file_sizes_kb":2000000}}`)
	want := []string{"limits.allowed_content_types.0", "limits.allowed_content_types.1", "limits.allowed_methods.1", "limits.allowed_methods.2",
		"limits.arg_name_length", "limits.combined_file_sizes_kb", "limits.max_args", "limits.restricted_extensions.0", "limits.restricted_extensions.1",
		"limits.total_arg_length"}
	if code != 422 || !reflect.DeepEqual(fieldKeys(m), want) {
		t.Errorf("Fehler: %d\n%v\nerwartet\n%v", code, fieldKeys(m), want)
	}
	if code, m = putWaf(t, a, h.ID, `{"limits":{"allowed_methods":[]}}`); code != 422 || fieldKeys(m)[0] != "limits.allowed_methods" {
		t.Errorf("leere Methoden: %d %v", code, m)
	}
}

func TestWaf2GroupsAndTargets(t *testing.T) {
	a, fc, _ := wafApp(t)
	h := wafProxyHost(t, a, "app.example.de")
	code, m := putWaf(t, a, h.ID, `{"inherit":false,"disabled_groups":["sqli","php","sqli","windows"],"exceptions":[
		{"rule_id":942100,"target":"ARGS:content"},
		{"rule_id":942100,"path_prefix":"/wiki","target":"ARGS_POST:text"},
		{"rule_id":941100,"target":"REQUEST_HEADERS:User-Agent"},
		{"rule_id":942100,"target":"ARGS:json.user.name"},
		{"rule_id":942100,"target":"ARGS:a[b]"}]}`)
	if code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	// Reihenfolge wie in /api/waf/groups, ohne Doppelte; target unverändert.
	if !reflect.DeepEqual(m["disabled_groups"], []any{"php", "windows", "sqli"}) {
		t.Errorf("Gruppen: %v", m["disabled_groups"])
	}
	if ex := m["exceptions"].([]any); ex[2].(map[string]any)["target"] != "REQUEST_HEADERS:User-Agent" {
		t.Errorf("target verändert: %v", ex[2])
	}
	cfg := string(fc.last)
	for _, want := range []string{
		`SecAction \"id:98101,phase:1,pass,t:none,nolog,ctl:ruleRemoveByTag=language-php\"`,
		`ctl:ruleRemoveByTag=platform-windows,ctl:ruleRemoveByTag=platform-iis,ctl:ruleRemoveByTag=language-aspnet,ctl:ruleRemoveByTag=language-powershell`,
		`ctl:ruleRemoveByTag=attack-sqli`,
		`SecAction \"id:98001,phase:1,pass,t:none,nolog,ctl:ruleRemoveTargetById=942100;ARGS:content\"`,
		`SecRule REQUEST_FILENAME \"@beginsWith /wiki\" \"id:98002,phase:1,pass,t:none,nolog,ctl:ruleRemoveTargetById=942100;ARGS_POST:text\"`,
		`ctl:ruleRemoveTargetById=941100;REQUEST_HEADERS:User-Agent`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("fehlt: %s", want)
		}
	}
	if strings.Contains(cfg, "SecRuleRemoveById 942100") {
		t.Error("Ausnahme mit target nimmt die ganze Regel heraus")
	}
	code, m = putWaf(t, a, h.ID, `{"disabled_groups":["anomaly-evaluation"],"exceptions":[
		{"rule_id":1,"target":"ARGS"},{"rule_id":2,"target":"REQUEST_URI:x"},{"rule_id":3,"target":"ARGS:a b"},{"rule_id":4,"target":"ARGS:/re/"},
		{"rule_id":5,"target":"ARGS:x;y"},{"rule_id":6,"target":"args:x"},{"rule_id":7,"target":"ARGS:`+strings.Repeat("x", 100)+`"},
		{"rule_id":8,"target":"ARGS:x"},{"rule_id":8,"target":"ARGS:x"},{"rule_id":8,"target":"ARGS:y"}]}`)
	want := []string{"disabled_groups.0", "exceptions.0.target", "exceptions.1.target", "exceptions.2.target", "exceptions.3.target",
		"exceptions.4.target", "exceptions.5.target", "exceptions.6.target", "exceptions.8.rule_id"}
	if code != 422 || !reflect.DeepEqual(fieldKeys(m), want) {
		t.Errorf("Fehler: %d\n%v\nerwartet\n%v", code, fieldKeys(m), want)
	}
	// POST: Duplikat exakt auf Regel, Pfad und Stelle.
	post := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.SetPathValue("id", itoa(h.ID))
		a.handleAddWafExclusion(rec, r, "admin")
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	if code, m := post(`{"rule_id":942100,"target":"ARGS:content"}`); code != 409 || m["id"] == nil {
		t.Errorf("Duplikat: %d %v", code, m)
	}
	if code, m := post(`{"rule_id":942100,"target":"ARGS:anders"}`); code != 201 || m["target"] != "ARGS:anders" {
		t.Errorf("andere Stelle: %d %v", code, m)
	}
	if code, m := post(`{"rule_id":942100,"target":"COOKIE:x"}`); code != 422 || fieldKeys(m)[0] != "target" {
		t.Errorf("POST 422: %d %v", code, m)
	}
	// /api/waf/groups ohne tags.
	rec := httptest.NewRecorder()
	a.handleWafGroups(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var groups []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &groups)
	if len(groups) != len(wafGroups) || strings.Contains(rec.Body.String(), "tags") || groups[0]["kind"] != "technology" || groups[0]["label"] == "" {
		t.Errorf("Gruppen: %s", rec.Body)
	}
	for _, g := range groups {
		if g["id"] == "anomaly-evaluation" || g["id"] == "reporting" {
			t.Errorf("nicht abschaltbar: %v", g)
		}
	}
}

func TestWaf2BypassRouteAndSettings(t *testing.T) {
	a, fc, _ := wafApp(t)
	h := wafProxyHost(t, a, "app.example.de")
	code, m := putWaf(t, a, h.ID, `{"bypass_cidrs":["192.0.2.7","198.51.100.0/24","198.51.100.0/24"]}`)
	if code != 200 || !reflect.DeepEqual(m["bypass_cidrs"], []any{"192.0.2.7/32", "198.51.100.0/24"}) {
		t.Fatalf("%d %v", code, m)
	}
	// Globale Liste und, eingeschaltet, die Netze von „Intern“ kommen dazu.
	put := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		a.handlePutWafSettings(rec, httptest.NewRequest("PUT", "/", strings.NewReader(body)), "admin")
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	if code, m := put(`{"use_internal_networks":true,"bypass_cidrs":["203.0.113.0/28"]}`); code != 200 || m["use_internal_networks"] != true {
		t.Fatalf("settings: %d %v", code, m)
	}
	rec := httptest.NewRecorder()
	a.handleGetWafSettings(rec, httptest.NewRequest("GET", "/", nil), "admin")
	if !strings.Contains(rec.Body.String(), `"bypass_cidrs":["203.0.113.0/28"]`) {
		t.Errorf("GET: %s", rec.Body)
	}
	var cfg map[string]any
	_ = json.Unmarshal(fc.last, &cfg)
	raw, _ := json.Marshal(cfg)
	s := string(raw)
	// Die Umgehung liegt vor der WAF und leitet ohne sie zum Ziel.
	bypass := strings.Index(s, `"client_ip":{"ranges":["203.0.113.0/28"`)
	waf := strings.Index(s, `"handler":"waf"`)
	if bypass < 0 || waf < 0 || bypass > waf {
		t.Fatalf("Reihenfolge: bypass %d, waf %d", bypass, waf)
	}
	internal, _ := a.db.GetSettings(a.db.sql)
	_ = internal
	for _, want := range []string{"192.0.2.7/32", "198.51.100.0/24"} {
		if !strings.Contains(s[bypass:waf], want) {
			t.Errorf("%s fehlt in der Umgehung", want)
		}
	}
	settings, _ := a.caddySettings(a.db.sql)
	if len(settings.InternalRanges) == 0 || !strings.Contains(s[bypass:waf], settings.InternalRanges[0]) {
		t.Errorf("interne Netze fehlen: %v", settings.InternalRanges)
	}
	// Fehler: zu weit, ungültig, zu viele.
	if code, m = putWaf(t, a, h.ID, `{"bypass_cidrs":["0.0.0.0/0","::/0","10.0.0.0/7","2001:db8::/15","kein-netz","192.0.2.0/24"]}`); code != 422 ||
		!reflect.DeepEqual(fieldKeys(m), []string{"bypass_cidrs.0", "bypass_cidrs.1", "bypass_cidrs.2", "bypass_cidrs.3", "bypass_cidrs.4"}) {
		t.Errorf("Host: %d %v", code, fieldKeys(m))
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = `"192.0.2.` + itoa(int64(i)) + `"`
	}
	if code, m := put(`{"bypass_cidrs":[` + strings.Join(many, ",") + `]}`); code != 422 || fieldKeys(m)[0] != "bypass_cidrs" {
		t.Errorf("zu viele: %d %v", code, m)
	}
	if code, m := put(`{"bypass_cidrs":["0.0.0.0/0"]}`); code != 422 || fieldKeys(m)[0] != "bypass_cidrs.0" {
		t.Errorf("global: %d %v", code, m)
	}
	// Ohne Netze keine Umgehung.
	put(`{"use_internal_networks":false,"bypass_cidrs":[]}`)
	putWaf(t, a, h.ID, `{"bypass_cidrs":[]}`)
	var after map[string]any
	_ = json.Unmarshal(fc.last, &after)
	raw, _ = json.Marshal(after)
	if s := string(raw); strings.Contains(s[:strings.Index(s, `"handler":"waf"`)], `"client_ip":{"ranges":["192.0.2`) {
		t.Error("Umgehung ohne Netze")
	}
}

func TestWaf2StatusCountsBypass(t *testing.T) {
	a, _, _ := wafApp(t, wafProfileIDs()...)
	h := wafProxyHost(t, a, "app.example.de")
	putWaf(t, a, h.ID, `{"bypass_cidrs":["192.0.2.0/24"]}`)
	now := time.Now()
	if err := a.db.insertRequests(context.Background(), []RequestRow{
		{TS: now.UnixMilli(), Host: "app.example.de", Method: "GET", Path: "/", Status: 200, IP: "192.0.2.5"},
		{TS: now.UnixMilli(), Host: "app.example.de", Method: "GET", Path: "/x", Status: 200, IP: "192.0.2.5"},
		{TS: now.UnixMilli(), Host: "app.example.de", Method: "GET", Path: "/", Status: 200, IP: "203.0.113.9"},
		{TS: now.Add(-48 * time.Hour).UnixMilli(), Host: "app.example.de", Method: "GET", Path: "/", Status: 200, IP: "192.0.2.5"},
	}, 1, 1); err != nil {
		t.Fatal(err)
	}
	a.wafBypass.reset()
	rec := httptest.NewRecorder()
	a.handleWafStatus(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var st wafStatusView
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.BypassedToday != 2 || len(st.Hosts) != 1 || st.Hosts[0].BypassedToday != 2 {
		t.Errorf("Umgangen: %s", rec.Body)
	}
	if !reflect.DeepEqual(st.ExceptionTargets, wafExceptionTargets) || !strings.Contains(rec.Body.String(), `"exception_targets":["ARGS",`) {
		t.Errorf("exception_targets: %s", rec.Body)
	}
}

// Stufe je Regel aus dem CRS-Tag, Blockstufe und Erkennungswert aus der Zusammenfassung.
func TestWaf2ParserParanoia(t *testing.T) {
	p := newWafParser(nil, nil)
	now := time.Now()
	uri := "/x?q=1"
	rule := func(id, level string) string {
		msg := `[client "203.0.113.9"] Coraza: Warning. R [file "x"] [line "1"] [id "` + id + `"] [rev ""] [msg "R"] [data "Matched Data: a found within ARGS:q: a"] [severity "critical"] [ver "OWASP_CRS/4.25.0"] [maturity "0"] [accuracy "0"] [tag "attack-sqli"]`
		if level != "" {
			msg += ` [tag "paranoia-level/` + level + `"]`
		}
		return wafLine(1764150000, msg+` [tag "OWASP_CRS"] [hostname "10.0.0.1"] [uri "`+uri+`"] [unique_id "tx9"]`)
	}
	feed := func(lines ...string) *WafEvent {
		var ev *WafEvent
		for _, l := range lines {
			if e := p.line([]byte(l), now); e != nil {
				ev = e
			}
		}
		return ev
	}
	ev := feed(rule("942432", "3"), rule("942100", "2"), rule("100", ""), wafSummaryLine(1764150000, "tx9", "203.0.113.9", uri, "pk95v2|0|5|8|1|app.example.de|GET"))
	if ev == nil || ev.Rules[0].Paranoia != 3 || ev.Rules[1].Paranoia != 2 || ev.Rules[2].Paranoia != 1 {
		t.Fatalf("%+v", ev)
	}
	if ev.MinParanoia != 1 || ev.BlockParanoia != 1 || ev.DetectionScore != 8 || ev.Score != 0 || ev.Action != wafActionDetected || ev.Host != "app.example.de" || ev.Method != "GET" {
		t.Errorf("Eintrag: %+v", ev)
	}
	// Nur Treffer höherer Stufen: würde erst ab Stufe 3 blocken.
	if ev = feed(rule("942432", "3"), wafSummaryLine(1764150000, "tx9", "203.0.113.9", uri, "pk95v2|0|5|5|1|app.example.de|GET")); ev == nil || ev.MinParanoia != 3 || ev.Action != wafActionDetected {
		t.Errorf("höhere Stufe: %+v", ev)
	}
	// Zusammenfassung von 1.8.0 wird weiter gelesen.
	if ev = feed(rule("942100", "1"), wafSummaryLine(1764150000, "tx9", "203.0.113.9", uri, "pk95|5|5|app.example.de|POST")); ev == nil || ev.Score != 5 ||
		ev.DetectionScore != 5 || ev.BlockParanoia != 0 || ev.Method != "POST" || ev.Host != "app.example.de" {
		t.Errorf("alt: %+v", ev)
	}
}

func TestWaf2EventsAndStatsFields(t *testing.T) {
	a, _, _ := wafApp(t)
	now := time.Now()
	insertWafTestEvents(t, a, []WafEvent{
		{TS: now.UnixMilli(), Host: "a.example.de", HostID: 1, IP: "203.0.113.1", Action: wafActionBlocked, Score: 5, DetectionScore: 8, MinParanoia: 1, BlockParanoia: 2,
			Rules: []WafRule{{ID: 942100, Paranoia: 1}, {ID: 942432, Paranoia: 3}}},
		{TS: now.UnixMilli(), Host: "a.example.de", HostID: 1, IP: "203.0.113.2", Action: wafActionDetected, DetectionScore: 3, MinParanoia: 3, BlockParanoia: 2,
			Rules: []WafRule{{ID: 942432, Paranoia: 3}}},
		{TS: now.UnixMilli(), Host: "a.example.de", HostID: 1, IP: "203.0.113.3", Action: wafActionDetected, Rules: []WafRule{{ID: 1}}},
	})
	rec := httptest.NewRecorder()
	a.handleWafEvents(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var evs []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &evs)
	if len(evs) != 3 {
		t.Fatalf("%s", rec.Body)
	}
	first := evs[2]
	if first["block_paranoia"].(float64) != 2 || first["detection_score"].(float64) != 8 || first["min_paranoia"].(float64) != 1 ||
		first["rules"].([]any)[1].(map[string]any)["paranoia"].(float64) != 3 {
		t.Errorf("Felder: %v", first)
	}
	if evs[0]["min_paranoia"].(float64) != 0 || evs[0]["block_paranoia"].(float64) != 0 {
		t.Errorf("alter Treffer: %v", evs[0])
	}
	rec = httptest.NewRecorder()
	a.handleWafStats(rec, httptest.NewRequest("GET", "/", nil), "admin")
	var st WafStats
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !reflect.DeepEqual(st.HitsByParanoia, map[string]int64{"0": 1, "1": 1, "2": 0, "3": 1, "4": 0}) {
		t.Errorf("hits_by_paranoia: %v", st.HitsByParanoia)
	}
}

// Eine Datenbank von 1.8.0 bekommt die neuen Spalten und den neuen Schlüssel der Ausnahmen.
func TestWaf2Migration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alt.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE waf_hosts(host_id INTEGER PRIMARY KEY, mode TEXT NOT NULL, paranoia INTEGER NOT NULL, anomaly_threshold INTEGER NOT NULL, body_limit_kb INTEGER NOT NULL, profiles TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE waf_exclusions(id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL, rule_id INTEGER NOT NULL, path_prefix TEXT NOT NULL, comment TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(host_id, rule_id, path_prefix))`,
		`CREATE TABLE waf_events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host_id INTEGER NOT NULL, host TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, ip TEXT NOT NULL, country TEXT NOT NULL, score INTEGER NOT NULL, action TEXT NOT NULL, rules TEXT NOT NULL, rule_ids TEXT NOT NULL)`,
		`INSERT INTO waf_hosts VALUES(1,'block',2,5,1024,'[]',1)`,
		`INSERT INTO waf_exclusions VALUES(7,1,942100,'/x','alt',1)`,
		`INSERT INTO waf_events VALUES(1,1,1,'a.example.de','GET','/','203.0.113.1','NL',5,'block','[]',',')`,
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
	c := all[1]
	if c.Mode != "block" || *c.DetectionParanoia != 2 || len(c.Exclusions) != 1 || c.Exclusions[0].ID != 7 || c.Exclusions[0].Target != "" || c.Exclusions[0].Comment != "alt" {
		t.Errorf("migriert: %+v", c)
	}
	// Dieselbe Regel und derselbe Pfad mit einer Stelle sind jetzt eine eigene Ausnahme.
	if _, err := db.sql.Exec(`INSERT INTO waf_exclusions(host_id, rule_id, path_prefix, comment, target, created_at) VALUES(1,942100,'/x','','ARGS:q',2)`); err != nil {
		t.Errorf("neuer Schlüssel: %v", err)
	}
	if _, err := db.sql.Exec(`INSERT INTO waf_exclusions(host_id, rule_id, path_prefix, comment, target, created_at) VALUES(1,942100,'/x','','ARGS:q',3)`); err == nil {
		t.Error("Duplikat angenommen")
	}
	var n int
	if err := db.sql.QueryRow(`SELECT COUNT(*) FROM waf_events WHERE min_paranoia=0 AND block_paranoia=0 AND detection_score=0`).Scan(&n); err != nil || n != 1 {
		t.Errorf("Ereignisse: %d %v", n, err)
	}
}
