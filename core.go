// Core-Modus: PK95 Core startet das Panel als Container und verwaltet es über seine API
// (siehe docs/app-protocol.md im Repo pk95core). Ohne PK95_CORE_MODE bleibt alles wie bisher.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// version setzt der Image-Bau (-ldflags "-X main.version=…"): 1.2.3 aus dem Release-Tag,
// sonst "main". Ohne Image-Bau (deploy/build.sh, go run) bleibt "dev".
var version = "dev"

const coreTimeout = 10 * time.Second

// CoreConfig kommt aus der Umgebung, die Core jedem App-Container mitgibt.
type CoreConfig struct {
	Enabled bool
	URL     string
	Token   string
}

func coreFromEnv() CoreConfig {
	c := CoreConfig{
		Enabled: os.Getenv("PK95_CORE_MODE") == "1",
		URL:     strings.TrimRight(os.Getenv("PK95_CORE_URL"), "/"),
		Token:   os.Getenv("PK95_CORE_TOKEN"),
	}
	return c
}

// validToken vergleicht in konstanter Zeit (über Hashes gleicher Länge). Ein zu kurzer
// Token gilt nie: Die API bliebe sonst mit einem erratbaren Wert offen.
func (c CoreConfig) validToken(r *http.Request) bool {
	if !c.Enabled || len(c.Token) < 32 {
		return false
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || got == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(c.Token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

type coreMenuItem struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Icon  string `json:"icon"`
}

// coreEventTypes sind die Ereignisse, die das Panel an Core schickt.
var coreEventTypes = []string{"host.down", "host.up", "certificate.issued", "vulnerability.found", "update.done", "update.failed",
	"proxy.waf.spike", "proxy.waf.mode_changed", "proxy.waf.rules_failed", "proxy.waf.rules_updated",
	"proxy.waf.central_changed"}

func coreManifest() map[string]any {
	return map[string]any{
		"id":       "proxy",
		"name":     "PK95 Proxy",
		"version":  version,
		"protocol": 1,
		"icon":     "globe",
		"menu": []coreMenuItem{
			{"overview", "Übersicht", "home"},
			{"log", "Zugriffe", "list"},
			{"hosts", "Hosts", "globe"},
			// Seitenaufrufe pro Host und Tag (/api/hosts/daily), neu in 1.4.0.
			{"views", "Aufrufe", "eye"},
			{"health", "Erreichbarkeit", "signal"},
			{"streams", "Streams", "arrow-right"},
			{"access-lists", "Zugriffslisten", "lock"},
			{"certificates", "Zertifikate", "key"},
			{"security", "Sicherheit", "shield"},
			// Web-Firewall (Protokoll und Zahlen), neu in 1.8.0.
			{"waf", "Web-Firewall", "fire"},
			{"error-pages", "Fehlerseiten", "warn"},
			{"updates", "Wartung", "refresh"},
			{"settings", "Einstellungen", "cog"},
		},
		"capabilities": []string{"events", "backup"},
		"events":       coreEventTypes,
	}
}

// coreRoutes: /core/health ohne Anmeldung, der Rest mit dem Token von Core.
func (a *App) coreRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /core/health", func(w http.ResponseWriter, _ *http.Request) {
		if err := a.db.sql.Ping(); err != nil {
			writeError(w, http.StatusServiceUnavailable, "Datenbank nicht erreichbar")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version})
	})
	mux.Handle("GET /core/manifest", a.auth(func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeJSON(w, http.StatusOK, coreManifest())
	}))
	mux.Handle("POST /core/backup/prepare", a.auth(func(w http.ResponseWriter, _ *http.Request, _ string) {
		if _, err := a.db.sql.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			writeErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// coreWebOff ersetzt im Core-Modus die eigene Oberfläche und die Anmeldung.
func coreWebOff(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusUnauthorized, "Dieses Panel wird über PK95 Core verwaltet")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>PK95 Proxy</title>`+
		`<p style="font-family:system-ui;margin:3rem">PK95 Proxy wird über PK95 Core verwaltet.</p>`)
}

// coreEvent ist ein Ereignis nach Abschnitt 4 des App-Protokolls.
type coreEvent struct {
	Type       string         `json:"type"`
	Severity   string         `json:"severity"`
	Title      string         `json:"title"`
	Body       string         `json:"body,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	OccurredAt string         `json:"occurred_at"`
}

// sendCoreEvent liefert ein Ereignis an Core. Ein Fehler lässt den Lesezeiger des Aufrufers
// stehen, das Ereignis wird dann später erneut versucht.
func (a *App) sendCoreEvent(ctx context.Context, ev coreEvent) error {
	if !a.core.Enabled || a.core.URL == "" {
		return errors.New("Core-Modus ist nicht eingerichtet")
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, coreTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.core.URL+"/api/v1/events", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.core.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("PK95 Core nicht erreichbar: %v", sanitizeNetError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	// 422: Core lehnt das Ereignis inhaltlich ab, ein neuer Versuch ändert daran nichts.
	if resp.StatusCode/100 == 2 || resp.StatusCode == http.StatusUnprocessableEntity {
		return nil
	}
	return fmt.Errorf("PK95 Core antwortet mit HTTP %d", resp.StatusCode)
}

// messageEvent macht aus einer Sammelnachricht (Updates, Zertifikate, Schwachstellen) ein Ereignis.
func messageEvent(msg notifyMessage, now time.Time) coreEvent {
	typ, sev := msg.Type, msg.Severity
	if typ == "" {
		typ = "proxy.notice"
	}
	if sev == "" {
		sev = "info"
	}
	return coreEvent{
		Type: typ, Severity: sev,
		Title:      strings.TrimPrefix(msg.Subject, "PK95 Proxy: "),
		Body:       strings.TrimSpace(msg.Text),
		Data:       msg.Data,
		OccurredAt: now.UTC().Format(time.RFC3339),
	}
}

// hostEvent: ein Ausfall oder eine Erholung eines Hosts.
func hostEvent(e notifyEvent) coreEvent {
	name := e.Domain
	if name == "" {
		name = "gelöschter Host"
	}
	ev := coreEvent{
		Type: "host.down", Severity: "critical",
		Title:      name + " ist ausgefallen",
		Body:       e.Detail,
		Data:       map[string]any{"host_id": e.HostID, "domain": e.Domain},
		OccurredAt: time.UnixMilli(e.TS).UTC().Format(time.RFC3339),
	}
	if e.Up {
		ev.Type, ev.Severity, ev.Title, ev.Body = "host.up", "info", name+" ist wieder erreichbar", ""
		if e.Lasted > 0 {
			ev.Title += ", Ausfalldauer " + germanDuration(e.Lasted)
		}
	}
	return ev
}
