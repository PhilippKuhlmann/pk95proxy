package main

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// demoReadOnlyApp: die Demo mit Beispieldaten, aber ohne Hintergrunddienste. So ändert sich nur
// etwas, wenn eine Anfrage es tut.
func demoReadOnlyApp(t *testing.T) (a *App, h http.Handler, token string) {
	t.Helper()
	a = newDemoApp(t.TempDir(), "127.0.0.1:0")
	t.Cleanup(func() { a.db.Close() })
	if err := seedDemo(a, time.Now()); err != nil {
		t.Fatal(err)
	}
	h = a.routes()
	return a, h, demoLogin(t, h)
}

func demoLogin(t *testing.T, h http.Handler) string {
	t.Helper()
	c, csrf := loginPage(t, h)
	w := postLogin(h, c, csrf, demoUser, demoPassword, nil)
	s := cookieNamed(w, sessionCookie)
	if w.Code != http.StatusSeeOther || s == nil {
		t.Fatalf("Anmeldung demo: %d %s", w.Code, w.Body)
	}
	return s.Value
}

// demoState: Prüfsumme je Tabelle und je Datei im Datenverzeichnis (ohne die Datenbankdateien).
func demoState(t *testing.T, a *App) map[string]string {
	t.Helper()
	out := map[string]string{}
	rows, err := a.db.sql.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	for _, name := range tables {
		rows, err := a.db.sql.Query(`SELECT * FROM "` + name + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		sum := sha256.New()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(sum, "%v\n", vals)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		out["Tabelle "+name] = fmt.Sprintf("%x", sum.Sum(nil))
	}
	err = filepath.WalkDir(a.cfg.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.Contains(d.Name(), ".db") {
			return err
		}
		raw, err := os.ReadFile(path)
		out["Datei "+strings.TrimPrefix(path, a.cfg.DataDir)] = fmt.Sprintf("%x", sha256.Sum256(raw))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) < 10 {
		t.Fatalf("nur %d Tabellen gefunden", len(tables))
	}
	return out
}

func compareDemoState(t *testing.T, name string, before, after map[string]string) {
	t.Helper()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s: %s geändert", name, k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("%s: %s neu angelegt", name, k)
		}
	}
}

// demoPath setzt für die Platzhalter einer Route vorhandene Werte ein.
func demoPath(path string) string {
	return strings.NewReplacer("{id}", "1", "{exid}", "1", "{file}", acmeChainFile, "{group}", "404", "{$}", "").Replace(path)
}

// Die Demo ist schreibgeschützt: Jede Route außer GET, die nicht in demoAllowedWrites steht,
// antwortet mit 403 und ändert nichts. Die Liste der Routen kommt aus dem Router selbst, eine neue
// Route ist also ohne Zutun dabei.
func TestDemoReadOnlyRoutes(t *testing.T) {
	a, h, token := demoReadOnlyApp(t)
	table := a.routeTable()
	before := demoState(t, a)

	known := map[string]bool{}
	locked, gets := 0, 0
	for _, pattern := range table.patterns {
		known[pattern] = true
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Errorf("Route %q ohne Methode: Sie nähme auch schreibende Anfragen an", pattern)
			continue
		}
		if method == http.MethodGet {
			gets++
			if w := get(h, demoPath(path), token); w.Code >= 500 {
				t.Errorf("%s: %d %s", pattern, w.Code, w.Body)
			}
			continue
		}
		if demoAllowedWrites[pattern] {
			continue
		}
		locked++
		for _, mods := range [][]func(*http.Request){{withSession(token)}, nil} {
			w := pkRequest(h, method, demoPath(path), map[string]any{"enabled": false}, mods...)
			if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != `{"error":"`+msgDemo+`"}` {
				t.Errorf("%s (angemeldet %v): %d %s", pattern, mods != nil, w.Code, w.Body)
			}
		}
	}
	if locked < 30 || gets < 30 {
		t.Errorf("nur %d gesperrte Routen und %d Abfragen geprüft", locked, gets)
	}
	for pattern := range demoAllowedWrites {
		if !known[pattern] {
			t.Errorf("Freigabe für unbekannte Route %q", pattern)
		}
	}
	// Andere Methoden, unbekannte Adressen und Umwege über den Pfad.
	for _, r := range [][2]string{{"PATCH", "/api/hosts/1"}, {"OPTIONS", "/api/hosts"}, {"POST", "/api/neu"},
		{"DELETE", "//api/hosts/1"}, {"DELETE", "/login/../api/hosts/1"}, {"DELETE", "/api/hosts/%31"}, {"PUT", "/login"}} {
		if w := pkRequest(h, r[0], r[1], nil, withSession(token)); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), msgDemo) {
			t.Errorf("%s %s: %d %s", r[0], r[1], w.Code, w.Body)
		}
	}
	// Umbenannte Methode im Kopf zählt nicht, es bleibt bei der Anmeldung.
	pkRequest(h, "POST", "/login", nil, withSession(token), func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") })

	compareDemoState(t, "Routen", before, demoState(t, a))
}

// Die Freigaben antworten und ändern nichts, was andere Besucher sehen.
func TestDemoAllowedWrites(t *testing.T) {
	a, h, other := demoReadOnlyApp(t)
	// Ein Angriff in den Zugriffen, damit der Probelauf etwas findet.
	now := time.Now()
	stmt, err := a.db.sql.Prepare(demoInsertRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	var rows []RequestRow
	for i := range 60 {
		rows = append(rows, RequestRow{TS: now.Add(-time.Duration(60-i) * time.Second).UnixMilli(), Host: "wiki.muster.example", Method: "GET",
			Path: fmt.Sprintf("/wp-admin/%d.php", i), Proto: "HTTP/2.0", Status: 404, DurationMS: 1, IP: "203.0.113.50", Country: "BR"})
	}
	if err := insertDemoRows(stmt, rows); err != nil {
		t.Fatal(err)
	}
	before := demoState(t, a)

	for _, logout := range []string{"/logout", "/api/logout"} {
		token := demoLogin(t, h)
		if w := get(h, "/api/me", token); w.Code != http.StatusOK {
			t.Fatalf("angemeldet: %d", w.Code)
		}
		w := pkRequest(h, "POST", logout, map[string]any{}, withSession(token))
		if w.Code != http.StatusSeeOther && w.Code != http.StatusOK {
			t.Errorf("POST %s: %d %s", logout, w.Code, w.Body)
		}
		if w := get(h, "/api/me", token); w.Code != http.StatusUnauthorized {
			t.Errorf("nach %s noch angemeldet: %d", logout, w.Code)
		}
	}
	if w := get(h, "/api/me", other); w.Code != http.StatusOK {
		t.Errorf("Abmelden beendet auch andere Sitzungen: %d", w.Code)
	}

	w := pkRequest(h, "POST", "/api/security/guard/scan", map[string]any{"apply": false}, withSession(other))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "203.0.113.50") || !strings.Contains(w.Body.String(), `"added":0`) {
		t.Errorf("Probelauf: %d %s", w.Code, w.Body)
	}
	w = pkRequest(h, "POST", "/api/security/guard/scan", map[string]any{"apply": true}, withSession(other))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), msgDemo) {
		t.Errorf("Probelauf mit Sperren: %d %s", w.Code, w.Body)
	}
	compareDemoState(t, "Freigaben", before, demoState(t, a))
}

// Dieselben Anfragen an dieselben Daten schreiben, sobald die Demo aus ist: Es ist wirklich die
// Sperre, die sie aufhält, und außerhalb der Demo (auch unter Core) ändert sich nichts.
func TestWritesOutsideDemo(t *testing.T) {
	a, _, token := demoReadOnlyApp(t)
	a.demo = false
	h := a.routes()
	for _, r := range [][2]string{{"DELETE", "/api/hosts/8"}, {"DELETE", "/api/streams/1"}} {
		if w := pkRequest(h, r[0], r[1], nil, withSession(token)); w.Code >= 300 {
			t.Errorf("%s %s: %d %s", r[0], r[1], w.Code, w.Body)
		}
	}
	if w := pkRequest(h, "POST", "/api/security/guard/scan", map[string]any{"apply": true}, withSession(token)); w.Code != http.StatusOK {
		t.Errorf("Probelauf mit Sperren: %d %s", w.Code, w.Body)
	}
	var left int
	if err := a.db.sql.QueryRow(`SELECT (SELECT COUNT(*) FROM hosts WHERE id=8) + (SELECT COUNT(*) FROM streams WHERE id=1)`).Scan(&left); err != nil || left != 0 {
		t.Errorf("nicht gelöscht: %d %v", left, err)
	}
}
