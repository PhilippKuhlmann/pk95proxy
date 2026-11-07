package main

// Fehlerseiten für Browser. Caddy zeigt sie, wenn es selbst einen Fehler erzeugt, etwa 502 bei einem
// ausgefallenen Ziel. Fehler, die eine Anwendung selbst sendet, bleiben unverändert: Sie kennt ihre
// Bedürfnisse besser, und ihre Clients werten solche Antworten oft aus.
//
// Nur Anfragen, die HTML annehmen, bekommen eine Seite. Apps und APIs erhalten wie bisher nur den
// Status. Die Seite nennt außer dem Status nichts vom Server und enthält nichts, was der Client
// gesendet hat, darum kein Cross-Site-Scripting über den Host-Header.

import (
	"database/sql"
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"strings"
)

const (
	errGroupUnavailable = "unavailable"
	errGroupForbidden   = "forbidden"
	errGroupNotFound    = "not_found"
	errGroupOther       = "other"
	errGroupMaintenance = "maintenance"

	maxErrorTitle = 120
	maxErrorText  = 1000
	errorCodeMark = "{{code}}"
	errorTextMark = "{{text}}"
)

var errorGroups = []struct {
	key    string
	codes  []any
	reload bool
}{
	{errGroupUnavailable, []any{"502", "503", "504"}, true},
	{errGroupForbidden, []any{"401", "403"}, false},
	{errGroupNotFound, []any{"404"}, false},
	{errGroupOther, nil, false},
	// Keine Fehlerroute: Die Wartungsseite steht direkt in der Route des Hosts.
	{errGroupMaintenance, []any{"503"}, true},
}

type ErrorPage struct {
	Title string `json:"title"`
	Text  string `json:"text"`
	// Eigene HTML-Seite, ersetzt Titel und Text.
	HTML string `json:"html"`
}

type ErrorPages struct {
	Enabled bool                 `json:"enabled"`
	Pages   map[string]ErrorPage `json:"pages"`
}

func defaultErrorPages() ErrorPages {
	return ErrorPages{Enabled: true, Pages: map[string]ErrorPage{
		errGroupUnavailable: {Title: "Dienst gerade nicht erreichbar", Text: "Dieser Dienst antwortet im Moment nicht. Die Seite versucht es automatisch weiter."},
		errGroupForbidden:   {Title: "Kein Zugriff", Text: "Du hast von hier aus keinen Zugriff auf diesen Dienst."},
		errGroupNotFound:    {Title: "Seite nicht gefunden", Text: "Unter dieser Adresse gibt es nichts."},
		errGroupOther:       {Title: "Etwas ist schiefgelaufen", Text: "Die Anfrage konnte nicht bearbeitet werden."},
		errGroupMaintenance: {Title: "Wartungsarbeiten", Text: "Dieser Dienst wird gerade gewartet und ist bald wieder da. Die Seite lädt sich automatisch neu."},
	}}
}

func (e *ErrorPages) Validate() error {
	clean := map[string]ErrorPage{}
	defaults := defaultErrorPages()
	for _, g := range errorGroups {
		p, ok := e.Pages[g.key]
		if !ok {
			p = defaults.Pages[g.key]
		}
		p.Title, p.Text = strings.TrimSpace(p.Title), strings.TrimSpace(p.Text)
		// Leere Felder fallen auf die Vorgabe zurück, sonst stünde dort eine leere Seite.
		if p.Title == "" {
			p.Title = defaults.Pages[g.key].Title
		}
		if p.Text == "" {
			p.Text = defaults.Pages[g.key].Text
		}
		if len(p.Title) > maxErrorTitle {
			return invalid("Der Titel darf höchstens %d Zeichen lang sein", maxErrorTitle)
		}
		if len(p.Text) > maxErrorText {
			return invalid("Der Text darf höchstens %d Zeichen lang sein", maxErrorText)
		}
		if len(p.HTML) > maxDefaultHTML {
			return invalid("Eine Fehlerseite darf höchstens 64 KB groß sein")
		}
		if strings.TrimSpace(p.HTML) == "" {
			p.HTML = ""
		}
		clean[g.key] = p
	}
	for key := range e.Pages {
		if _, ok := clean[key]; !ok {
			return invalid("Unbekannte Fehlerseite")
		}
	}
	e.Pages = clean
	return nil
}

func (d *DB) loadErrorPages(q querier) (ErrorPages, error) {
	e := defaultErrorPages()
	raw, err := getSetting(q, "error_pages")
	if err != nil || raw == "" {
		return e, err
	}
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		return defaultErrorPages(), err
	}
	if err := e.Validate(); err != nil {
		return defaultErrorPages(), nil
	}
	return e, nil
}

var errorPageTemplate = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
{{if .Reload}}<meta http-equiv="refresh" content="30">
{{end}}<title>{{.Title}}</title>
<style>
:root { --page:#f5f5f7; --ink:#1d1d1f; --muted:#6e6e73; }
@media (prefers-color-scheme: dark) { :root { --page:#000; --ink:#f5f5f7; --muted:#98989d; } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; padding:24px 16px; background:var(--page); color:var(--ink); font:17px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif; -webkit-font-smoothing:antialiased; }
main { max-width:520px; text-align:center; }
.code { color:var(--muted); font-size:15px; font-weight:600; font-variant-numeric:tabular-nums; margin:0 0 8px; }
h1 { margin:0 0 10px; font-size:30px; font-weight:700; letter-spacing:-.022em; line-height:1.15; text-wrap:balance; }
p { margin:0; color:var(--muted); }
</style>
</head>
<body>
<main>
<p class="code">{{.Label}}</p>
<h1>{{.Title}}</h1>
<p>{{.Text}}</p>
</main>
</body>
</html>
`))

const errorCodeToken = "PROXYPANELERRORCODE"

// renderErrorPage liefert die Seite. Der Status steht als Marke darin, die der Aufrufer ersetzt.
func renderErrorPage(p ErrorPage, reload bool, label string) string {
	if p.HTML != "" {
		page := strings.ReplaceAll(p.HTML, errorCodeMark, errorCodeToken)
		return strings.ReplaceAll(page, errorTextMark, html.EscapeString(p.Text))
	}
	var b strings.Builder
	// Titel und Text kommen aus den Einstellungen, das Template maskiert sie.
	_ = errorPageTemplate.Execute(&b, struct {
		Title, Text, Label string
		Reload             bool
	}{p.Title, p.Text, label, reload})
	return b.String()
}

// maintenanceRoutes zeigt allen Besuchern die Wartungsseite, auf Wunsch außer den internen Netzen.
// Status 503 mit Retry-After sagt auch Suchmaschinen und Clients, dass das nur vorübergehend ist.
func maintenanceRoutes(h Host, s Settings) []any {
	p, ok := s.ErrorPages.Pages[errGroupMaintenance]
	if !ok {
		p = defaultErrorPages().Pages[errGroupMaintenance]
	}
	if h.MaintenanceText != "" {
		p.Text = h.MaintenanceText
	}
	body := strings.ReplaceAll(caddyLiteral(renderErrorPage(p, true, "Wartung")), errorCodeToken, "503")
	headers := obj{
		"Content-Type":  []any{"text/html; charset=utf-8"},
		"Cache-Control": []any{"no-store"},
		"Retry-After":   []any{"300"},
	}
	if p.HTML == "" {
		headers["Content-Security-Policy"] = []any{errorPageCSP}
	}
	browser := obj{"header": obj{"Accept": []any{"*text/html*"}}}
	page := obj{"handle": []any{obj{"handler": "static_response", "status_code": 503, "body": body, "headers": headers}}, "terminal": true}
	plain := obj{"handle": []any{obj{"handler": "static_response", "status_code": 503, "headers": obj{"Retry-After": []any{"300"}}}}, "terminal": true}
	if h.MaintenanceBypass && len(s.InternalRanges) > 0 {
		outside := []any{obj{"client_ip": obj{"ranges": s.InternalRanges}}}
		browser["not"] = outside
		plain["match"] = []any{obj{"not": outside}}
	}
	page["match"] = []any{browser}
	return []any{page, plain}
}

const errorPageCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// caddyErrorRoutes erzeugt die Fehlerbehandlung des Servers. nil bedeutet: Es gibt nichts zu tun.
func caddyErrorRoutes(s Settings) obj {
	routes := []any{}
	if s.HideServer {
		routes = append(routes, hideServerRoute())
	}
	if s.ErrorPages.Enabled {
		for _, g := range errorGroups {
			p, ok := s.ErrorPages.Pages[g.key]
			if !ok || g.key == errGroupMaintenance {
				continue
			}
			// Klammern wären sonst Caddy-Platzhalter, auch {env.*} und {file.*}. Nur der Status ist einer.
			body := strings.ReplaceAll(caddyLiteral(renderErrorPage(p, g.reload, "Fehler "+errorCodeToken)), errorCodeToken, "{http.error.status_code}")
			headers := obj{
				"Content-Type":  []any{"text/html; charset=utf-8"},
				"Cache-Control": []any{"no-store"},
			}
			// Eine eigene Seite darf Bilder und Stile von anderswo laden.
			if p.HTML == "" {
				headers["Content-Security-Policy"] = []any{errorPageCSP}
			}
			match := obj{"header": obj{"Accept": []any{"*text/html*"}}}
			if g.codes != nil {
				match["vars"] = obj{"{http.error.status_code}": g.codes}
			}
			routes = append(routes, obj{
				"match":    []any{match},
				"handle":   []any{obj{"handler": "static_response", "status_code": "{http.error.status_code}", "body": body, "headers": headers}},
				"terminal": true,
			})
		}
	}
	if len(routes) == 0 {
		return nil
	}
	// Alle anderen Clients bekommen den Status ohne Inhalt.
	routes = append(routes, obj{"handle": []any{obj{"handler": "static_response", "status_code": "{http.error.status_code}"}}})
	return obj{"routes": routes}
}

// errorHandler löst die Fehlerbehandlung aus, damit auch 403 und 404 die Seiten nutzen.
func errorHandler(code int, msg string) obj {
	return obj{"handler": "error", "status_code": code, "error": msg}
}

// --- API -----------------------------------------------------------------

func (a *App) handleGetErrorPages(w http.ResponseWriter, _ *http.Request, _ string) {
	e, err := a.db.loadErrorPages(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": e, "defaults": defaultErrorPages().Pages})
}

func (a *App) handlePutErrorPages(w http.ResponseWriter, r *http.Request, _ string) {
	var e ErrorPages
	if !readJSON(w, r, &e) {
		return
	}
	if err := e.Validate(); err != nil {
		writeErr(w, err)
		return
	}
	raw, err := json.Marshal(e)
	if err != nil {
		writeErr(w, err)
		return
	}
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error { return setSetting(tx, "error_pages", string(raw)) })
	if err != nil {
		writeErr(w, err)
		return
	}
	a.logPublishAuth()
	writeJSON(w, http.StatusOK, e)
}

// handlePreviewErrorPage zeigt eine gespeicherte Seite. Eigenes HTML läuft in einer Sandbox, damit
// ein Skript darin nicht mit der Anmeldung im Panel arbeiten kann.
func (a *App) handlePreviewErrorPage(w http.ResponseWriter, r *http.Request, _ string) {
	key := r.PathValue("group")
	e, err := a.db.loadErrorPages(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	for _, g := range errorGroups {
		if g.key != key {
			continue
		}
		code := "500"
		if g.codes != nil {
			code = g.codes[len(g.codes)-1].(string)
		}
		// In der Vorschau soll die Seite stehen bleiben, darum ohne automatisches Neuladen.
		label := "Fehler " + errorCodeToken
		if key == errGroupMaintenance {
			label = "Wartung"
		}
		page := strings.ReplaceAll(renderErrorPage(e.Pages[key], false, label), errorCodeToken, html.EscapeString(code))
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; img-src * data:; style-src 'unsafe-inline' *; font-src *; sandbox")
		_, _ = w.Write([]byte(page))
		return
	}
	writeError(w, http.StatusNotFound, "Nicht gefunden")
}
