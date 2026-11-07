package main

// Öffentliche Statusseiten. Das Panel erzeugt alle 60 Sekunden eine statische HTML-Datei, die
// Caddy direkt ausliefert. Das Panel selbst bleibt so aus dem Internet unerreichbar, und die Seite
// enthält nur Namen und Zustände: keine Ziele, keine internen Adressen, keine Fehlertexte.

import (
	"bytes"
	"context"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (a *App) statusRoot() string {
	return filepath.Join(filepath.Dir(a.cfg.CaddyConfig), "status")
}

type statusBar struct {
	Class string
	Title string
}

type statusRow struct {
	Name     string
	State    string
	Class    string
	Uptime7  string
	Uptime30 string
	Bars     []statusBar
}

type statusEvent struct {
	When string
	Name string
	Text string
	Up   bool
}

type statusView struct {
	Title     string
	Summary   string
	Class     string
	Rows      []statusRow
	Events    []statusEvent
	UpdatedAt string
}

var statusTemplate = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta http-equiv="refresh" content="60">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>
:root { --page:#f5f5f7; --card:#fff; --ink:#1d1d1f; --muted:#6e6e73; --line:#e5e5ea; --none:#e5e5ea; --good:#34c759; --warn:#ff9f0a; --bad:#ff3b30; --good-ink:#0b7a2e; --warn-ink:#a85f00; --bad-ink:#c5000f; --maint:#0071e3; --maint-ink:#0066cc; }
@media (prefers-color-scheme: dark) { :root { --page:#000; --card:#1c1c1e; --ink:#f5f5f7; --muted:#98989d; --line:#38383a; --none:#38383a; --good:#30d158; --warn:#ff9f0a; --bad:#ff453a; --good-ink:#30d158; --warn-ink:#ff9f0a; --bad-ink:#ff7b72; --maint:#0a84ff; --maint-ink:#64b0ff; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--page); color:var(--ink); font:15px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif; -webkit-font-smoothing:antialiased; }
main { max-width:760px; margin:0 auto; padding:40px 16px; display:grid; gap:16px; }
h1 { margin:0; font-size:28px; font-weight:700; letter-spacing:-.022em; }
h2 { margin:0 0 10px; font-size:17px; font-weight:600; }
.card { background:var(--card); border-radius:18px; padding:20px; }
.summary { display:flex; align-items:center; gap:10px; font-size:17px; font-weight:600; }
.dot { width:10px; height:10px; border-radius:50%; flex:none; background:var(--muted); }
.dot.good { background:var(--good); } .dot.warn { background:var(--warn); } .dot.bad { background:var(--bad); } .dot.maint { background:var(--maint); }
.row { padding:14px 0; border-top:1px solid var(--line); display:grid; gap:8px; }
.row:first-child { border-top:0; padding-top:0; } .row:last-child { padding-bottom:0; }
.head { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }
.name { font-weight:600; overflow-wrap:anywhere; min-width:0; }
.state { display:inline-flex; align-items:center; gap:6px; font-size:14px; }
.state.good { color:var(--good-ink); } .state.warn { color:var(--warn-ink); } .state.bad { color:var(--bad-ink); } .state.maint { color:var(--maint-ink); }
.bars { display:flex; gap:2px; height:24px; }
.bars i { flex:1 1 0; min-width:1px; border-radius:2px; background:var(--none); }
.bars i.good { background:var(--good); } .bars i.warn { background:var(--warn); } .bars i.bad { background:var(--bad); }
.meta { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; color:var(--muted); font-size:13px; font-variant-numeric:tabular-nums; }
ul { list-style:none; margin:0; padding:0; display:grid; gap:8px; }
li { display:grid; grid-template-columns:110px minmax(0,1fr); gap:10px; font-size:14px; }
li time { color:var(--muted); font-variant-numeric:tabular-nums; }
footer { color:var(--muted); font-size:13px; }
@media (max-width:480px) { li { grid-template-columns:minmax(0,1fr); gap:0; } }
</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
<section class="card summary"><i class="dot {{.Class}}"></i>{{.Summary}}</section>
<section class="card">
{{range .Rows}}<div class="row">
<div class="head"><span class="name">{{.Name}}</span><span class="state {{.Class}}"><i class="dot {{.Class}}"></i>{{.State}}</span></div>
<div class="bars" role="img" aria-label="Verlauf der letzten 24 Stunden">{{range .Bars}}<i class="{{.Class}}" title="{{.Title}}"></i>{{end}}</div>
<div class="meta"><span>Letzte 24 Stunden</span><span>{{if .Uptime7}}7 Tage: {{.Uptime7}}{{end}}{{if .Uptime30}} · 30 Tage: {{.Uptime30}}{{end}}</span></div>
</div>
{{else}}<p>Es sind keine Dienste ausgewählt.</p>{{end}}
</section>
{{if .Events}}<section class="card"><h2>Ereignisse</h2><ul>{{range .Events}}<li><time>{{.When}}</time><span>{{.Name}}: {{.Text}}</span></li>{{end}}</ul></section>{{end}}
<footer>Stand {{.UpdatedAt}}. Aktualisiert sich jede Minute.</footer>
</main>
</body>
</html>
`))

// formatUptime rundet ab, damit ein Ausfall nie als 100 % erscheint.
func formatUptime(v *float64) string {
	if v == nil {
		return ""
	}
	cut := float64(int64(*v*100)) / 100
	return strings.Replace(strconv.FormatFloat(cut, 'f', 2, 64), ".", ",", 1) + " %"
}

// buildStatusView übernimmt aus dem Bericht nur, was öffentlich sein darf.
func buildStatusView(h Host, report *HealthReport, now time.Time) statusView {
	title := h.StatusTitle
	if title == "" {
		title = "Status"
	}
	view := statusView{Title: title, UpdatedAt: now.Format("02.01.2006, 15:04") + " Uhr", Rows: []statusRow{}}
	selected := map[int64]bool{}
	for _, id := range h.StatusHosts {
		selected[id] = true
	}
	names := map[int64]string{}
	down, unknown, total, maintenance := 0, 0, 0, 0
	for _, hh := range report.Hosts {
		if !selected[hh.HostID] || !hh.Enabled {
			continue
		}
		name := hh.Domains[0]
		names[hh.HostID] = name
		total++
		row := statusRow{Name: name, Uptime7: formatUptime(hh.Uptime7d), Uptime30: formatUptime(hh.Uptime30d)}
		switch {
		case hh.Maintenance:
			row.State, row.Class = "Wartung", "maint"
			maintenance++
		case !hh.Known:
			row.State, row.Class = "Noch nicht geprüft", ""
			unknown++
		case !hh.Up:
			row.State, row.Class = "Gestört", "bad"
			down++
		case hh.Fails > 0:
			row.State, row.Class = "Wird geprüft", "warn"
		default:
			row.State, row.Class = "Läuft", "good"
		}
		for _, b := range hh.Timeline {
			bar := statusBar{Title: time.UnixMilli(b.TS).Format("15:04") + " Uhr: keine Daten"}
			if b.Total > 0 {
				switch {
				case b.OK == b.Total:
					bar.Class, bar.Title = "good", time.UnixMilli(b.TS).Format("15:04")+" Uhr: erreichbar"
				case b.OK == 0:
					bar.Class, bar.Title = "bad", time.UnixMilli(b.TS).Format("15:04")+" Uhr: gestört"
				default:
					bar.Class, bar.Title = "warn", time.UnixMilli(b.TS).Format("15:04")+" Uhr: teilweise gestört"
				}
			}
			row.Bars = append(row.Bars, bar)
		}
		view.Rows = append(view.Rows, row)
	}
	switch {
	case total == 0:
		view.Summary = "Keine Dienste ausgewählt"
	case down == 1:
		view.Summary, view.Class = "Ein Dienst ist gestört", "bad"
	case down > 1 && down == total:
		view.Summary, view.Class = "Alle Dienste sind gestört", "bad"
	case down > 1:
		view.Summary, view.Class = strconv.Itoa(down)+" Dienste sind gestört", "bad"
	case maintenance == total:
		view.Summary, view.Class = "Alle Dienste werden gewartet", "maint"
	case maintenance == 1:
		view.Summary, view.Class = "Ein Dienst wird gewartet, alle anderen laufen", "maint"
	case maintenance > 1:
		view.Summary, view.Class = strconv.Itoa(maintenance)+" Dienste werden gewartet, alle anderen laufen", "maint"
	case unknown > 0:
		view.Summary, view.Class = "Prüfung läuft", "warn"
	default:
		view.Summary, view.Class = "Alle Dienste laufen", "good"
	}
	// Die Ereignistexte können Adressen enthalten, darum nur Art und Zeitpunkt.
	cutoff := now.Add(-7 * 24 * time.Hour).UnixMilli()
	for _, e := range report.Events {
		name, ok := names[e.HostID]
		if !ok || e.TS < cutoff || len(view.Events) >= 15 {
			continue
		}
		text := "ausgefallen"
		if e.Up {
			text = "wieder erreichbar"
		}
		view.Events = append(view.Events, statusEvent{When: time.UnixMilli(e.TS).Format("02.01., 15:04"), Name: name, Text: text, Up: e.Up})
	}
	return view
}

// renderStatusPages schreibt alle Seiten und entfernt die Verzeichnisse gelöschter Seiten.
func (a *App) renderStatusPages(ctx context.Context) error {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return err
	}
	root := a.statusRoot()
	active := map[string]bool{}
	var report *HealthReport
	now := time.Now()
	for _, h := range hosts {
		if h.Kind != kindStatus || !h.Enabled {
			continue
		}
		if report == nil {
			if report, err = a.healthReport(ctx); err != nil {
				return err
			}
		}
		var buf bytes.Buffer
		if err := statusTemplate.Execute(&buf, buildStatusView(h, report, now)); err != nil {
			return err
		}
		name := strconv.FormatInt(h.ID, 10) + ".html"
		active[name] = true
		// Das Verzeichnis legt install.sh an: Es braucht setgid, damit Caddy die Dateien lesen darf,
		// und das darf das Panel wegen RestrictSUIDSGID nicht selbst setzen.
		if err := writeFileAtomic(filepath.Join(root, name), buf.Bytes(), 0o640); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".html") && !active[e.Name()] {
			if err := os.Remove(filepath.Join(root, e.Name())); err != nil {
				log.Printf("Statusseite: %v", err)
			}
		}
	}
	return nil
}

func (a *App) runStatusPages(ctx context.Context) {
	for {
		if err := a.renderStatusPages(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Statusseite: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-a.statusKick:
		case <-time.After(time.Minute):
		}
	}
}

func (a *App) kickStatusPages() {
	select {
	case a.statusKick <- struct{}{}:
	default:
	}
}
