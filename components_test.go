package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func agentApp(t *testing.T, core bool) *App {
	t.Helper()
	a := testApp(t)
	a.cfg.AgentDir = t.TempDir()
	a.core.Enabled = core
	if err := os.MkdirAll(filepath.Join(a.cfg.AgentDir, "request"), 0o750); err != nil {
		t.Fatal(err)
	}
	return a
}

func writeAgentStatus(t *testing.T, a *App, s AgentStatus) {
	t.Helper()
	raw, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(a.cfg.AgentDir, "status.json"), raw, 0o640); err != nil {
		t.Fatal(err)
	}
}

func takeRequest(t *testing.T, a *App) string {
	t.Helper()
	raw, err := os.ReadFile(a.requestPath())
	if err != nil {
		return ""
	}
	if err := os.Remove(a.requestPath()); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// Alter Stand einer Prüfung, noch mit Version 1.0.0: Er darf nicht über alle Updates hinweg stehen bleiben.
func oldCoreStatus(at time.Time) AgentStatus {
	return AgentStatus{CheckedAt: at.UnixMilli(), Runs: []AgentRun{}, Upgrades: []Upgrade{}, Components: []Component{
		{Name: "Caddy", Package: "caddy", Installed: "v2.10.0"},
		{Name: "PK95 Proxy", Package: "pk95proxy", Installed: "1.0.0 (go1.26.10)"},
	}}
}

func TestComponentsStale(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	fresh := func(installed string, age time.Duration) *AgentStatus {
		return &AgentStatus{CheckedAt: now.Add(-age).UnixMilli(), Components: []Component{{Package: "pk95proxy", Installed: installed}}}
	}
	core := runningPanelVersion(true)
	for _, c := range []struct {
		name string
		s    *AgentStatus
		core bool
		want bool
	}{
		{"kein Status", nil, true, true},
		{"nie geprüft", &AgentStatus{}, true, true},
		{"aktuell", fresh(core, time.Hour), true, false},
		{"älter als 24 h", fresh(core, 25*time.Hour), true, true},
		{"alte Panel-Version", fresh("1.0.0 (go1.26.10)", time.Minute), true, true},
		{"alte Go-Version", fresh(version+" (go1.0)", time.Minute), true, true},
		{"ohne Panel-Zeile", &AgentStatus{CheckedAt: now.UnixMilli()}, true, true},
		{"außerhalb des Containers aktuell", fresh(runtime.Version(), time.Hour), false, false},
		{"außerhalb des Containers alte Go-Version", fresh("go1.0", time.Hour), false, true},
	} {
		if got := componentsStale(c.s, now, c.core); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestRefreshComponentsOnStartAndWhenStale(t *testing.T) {
	a := agentApp(t, true)
	now := time.Now()

	// Ohne Status: Auftrag.
	if !a.refreshComponents(now, false) || takeRequest(t, a) != actionCheck {
		t.Fatal("Ohne Status keine Prüfung angefordert")
	}
	// Alter Stand: veraltet, auch ohne Start.
	writeAgentStatus(t, a, oldCoreStatus(now.Add(-time.Hour)))
	if !a.refreshComponents(now, false) || takeRequest(t, a) != actionCheck {
		t.Fatal("Alte Version nicht erkannt")
	}
	// Frisch und passend: nichts im Stundentakt, beim Start trotzdem.
	s := oldCoreStatus(now.Add(-time.Hour))
	s.Components[1].Installed = runningPanelVersion(true)
	writeAgentStatus(t, a, s)
	if a.refreshComponents(now, false) || takeRequest(t, a) != "" {
		t.Fatal("Aktuelle Prüfung unnötig wiederholt")
	}
	if !a.refreshComponents(now, true) || takeRequest(t, a) != actionCheck {
		t.Fatal("Beim Start keine Prüfung")
	}
	// Älter als 24 h.
	if !a.refreshComponents(now.Add(25*time.Hour), false) || takeRequest(t, a) != actionCheck {
		t.Fatal("Nach 24 h keine Prüfung")
	}
	// Ein wartender Auftrag wird nicht überschrieben, ein laufender nicht gestört.
	if err := os.WriteFile(a.requestPath(), []byte("geoip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a.refreshComponents(now, true) || takeRequest(t, a) != "geoip" {
		t.Error("Wartender Auftrag überschrieben")
	}
	s.Running, s.RunningSince = actionCheck, now.UnixMilli()
	writeAgentStatus(t, a, s)
	if a.refreshComponents(now, true) || takeRequest(t, a) != "" {
		t.Error("Laufenden Auftrag gestört")
	}
	// Ohne Agent (Entwicklung): nichts.
	a.cfg.AgentDir = ""
	if a.refreshComponents(now, true) {
		t.Error("Ohne Agent-Verzeichnis")
	}
}

// Die Wartung zeigt die laufende Version, auch wenn status.json noch den alten Stand enthält.
func TestUpdatesShowRunningPanelVersion(t *testing.T) {
	get := func(a *App) updatesView {
		t.Helper()
		rec := httptest.NewRecorder()
		a.handleGetUpdates(rec, httptest.NewRequest("GET", "/api/updates", nil), "admin")
		var v updatesView
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v.Agent == nil {
			t.Fatalf("%v %s", err, rec.Body)
		}
		return v
	}
	a := agentApp(t, true)
	old := time.Date(2026, 11, 8, 16, 34, 0, 0, time.Local)
	writeAgentStatus(t, a, oldCoreStatus(old))
	v := get(a)
	if got := v.Agent.Components[1].Installed; got != version+" ("+runtime.Version()+")" {
		t.Errorf("Panel: %q", got)
	}
	// Caddy und der Zeitpunkt bleiben, wie die Prüfung sie ermittelt hat; die neue läuft beim Start.
	if v.Agent.Components[0].Installed != "v2.10.0" || v.Agent.CheckedAt != old.UnixMilli() {
		t.Errorf("Übrige Angaben verändert: %+v", v.Agent)
	}

	// Außerhalb des Containers: Go-Version des Panels; eine bereits erreichte neueste Version ist kein Update.
	b := agentApp(t, false)
	writeAgentStatus(t, b, AgentStatus{CheckedAt: old.UnixMilli(), Components: []Component{
		{Name: "Go (PK95 Proxy)", Package: "pk95proxy", Installed: "go1.26.10", Available: runtime.Version(), Action: actionPanel},
	}})
	if c := get(b).Agent.Components[0]; c.Installed != runtime.Version() || c.Available != "" {
		t.Errorf("Standalone: %+v", c)
	}
	writeAgentStatus(t, b, AgentStatus{CheckedAt: old.UnixMilli(), Components: []Component{
		{Name: "Go (PK95 Proxy)", Package: "pk95proxy", Installed: runtime.Version(), Available: "go9.9.9", Action: actionPanel},
	}})
	if c := get(b).Agent.Components[0]; c.Available != "go9.9.9" {
		t.Errorf("Neuere Go-Version verschwunden: %+v", c)
	}
}

// „Jetzt prüfen“ nutzt denselben Weg und meldet belegte Aufträge wie bisher.
func TestUpdateRequestQueue(t *testing.T) {
	a := agentApp(t, true)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/updates/request", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		a.handleUpdateRequest(rec, r, "admin")
		return rec.Code
	}
	if code := post(`{"action":"check"}`); code != 202 {
		t.Fatalf("check: %d", code)
	}
	if code := post(`{"action":"check"}`); code != 409 {
		t.Errorf("doppelt: %d", code)
	}
	takeRequest(t, a)
	writeAgentStatus(t, a, AgentStatus{Running: actionCheck, RunningSince: time.Now().UnixMilli()})
	if code := post(`{"action":"check"}`); code != 409 {
		t.Errorf("läuft: %d", code)
	}
	if code := post(`{"action":"caddy"}`); code != 409 {
		t.Errorf("Core-Modus: %d", code)
	}
}
