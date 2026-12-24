package main

// The pages of the own web interface in PK95 Design: templates, assets with cache busting, headers.
//
//	web/ui/                    PK95 Design, a copy of ~/code/pk95design/ui (only Proxy's logo and plan), never edited
//	web/templates/layout.html  the frame (top bar, sidebar, demo banner), "head" for every page
//	web/templates/login.html   login; error.html the error pages (403, 404, 419, 429, 500)
//	web/templates/partials/    shared blocks of the pages
//	web/templates/pages/X.html the page X: {{define "content"}}, optional {{define "scripts"}}
//	web/static/proxy.css       the little CSS PK95 Design leaves to Proxy ("missing block" comments)
//	web/static/proxy.js        Proxy's own shared JS (window.px): API, escaping, formats, live refresh, field errors
//	web/static/pages/X.js      the script of page X, loaded by the frame when it exists

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- assets

// uiAssets serves web/ui and web/static. Every file has an ETag (hash of its
// content); pages link it as path?v=<that hash> (asset), which may stay a week in the browser. A
// request without the right ?v= (the fonts of fonts.css, an old tab) revalidates by the ETag, so
// an update never shows an old file.
type uiAssets struct {
	files http.Handler
	tags  map[string]string // "/static/proxy.js" → hash
}

var assetDirs = []string{"ui", "static"}

func loadAssets(webRoot fs.FS) (*uiAssets, error) {
	a := &uiAssets{files: http.FileServerFS(webRoot), tags: map[string]string{}}
	for _, dir := range assetDirs {
		err := fs.WalkDir(webRoot, dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(webRoot, p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			a.tags["/"+p] = hex.EncodeToString(sum[:6])
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return a, nil
}

// url: the address of an asset with its version; an unknown file is an error (a typo fails the page test).
func (a *uiAssets) url(p string) (template.URL, error) {
	tag, ok := a.tags[p]
	if !ok {
		return "", fmt.Errorf("asset %q does not exist", p)
	}
	return template.URL(p + "?v=" + tag), nil
}

func (a *uiAssets) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tag, ok := a.tags[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("v") == tag {
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("ETag", `"`+tag+`"`)
	a.files.ServeHTTP(w, r)
}

// ---------------------------------------------------------------- templates

// uiTemplates: per page the finished set of frame and page; login and error pages.
type uiTemplates struct {
	pages   map[string]*template.Template
	scripts map[string]template.URL // page key → its script
	login   *template.Template
	errors  *template.Template
	assets  *uiAssets
}

// webUI: the templates and assets, parsed once (they are embedded and never change).
var webUI = sync.OnceValues(func() (*uiTemplates, error) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	return loadUITemplates(sub)
})

// spriteIcons: the symbols of ui/icons.svg; {{icon}} refuses others.
func spriteIcons(webRoot fs.FS) (map[string]bool, error) {
	b, err := fs.ReadFile(webRoot, "ui/icons.svg")
	if err != nil {
		return nil, err
	}
	icons := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol[^>]* id="([a-z0-9-]+)"`).FindAllSubmatch(b, -1) {
		icons[string(m[1])] = true
	}
	if len(icons) == 0 {
		return nil, fmt.Errorf("no symbols in ui/icons.svg")
	}
	return icons, nil
}

func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, fmt.Errorf("dict: odd number of arguments")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict: key %v is not a string", kv[i])
		}
		m[k] = kv[i+1]
	}
	return m, nil
}

// designFuncs: the template functions of the pages in PK95 Design.
func designFuncs(assets *uiAssets, icons map[string]bool) template.FuncMap {
	sprite, _ := assets.url("/ui/icons.svg")
	return template.FuncMap{
		// asset: the address of a file under /ui/ or /static/ with its version
		"asset": assets.url,
		// icon: a symbol of ui/icons.svg (site/bausteine/symbole.html)
		"icon": func(name string) (template.HTML, error) {
			if !icons[name] {
				return "", fmt.Errorf("icon %q is not in ui/icons.svg", name)
			}
			return template.HTML(`<svg class="pk-icon" aria-hidden="true"><use href="` + template.HTMLEscapeString(string(sprite)) + `#` + name + `"/></svg>`), nil
		},
		"sprite": func() template.URL { return sprite },
		"dict":   dict,
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			return string(b), err
		},
	}
}

func loadUITemplates(webRoot fs.FS) (*uiTemplates, error) {
	assets, err := loadAssets(webRoot)
	if err != nil {
		return nil, err
	}
	icons, err := spriteIcons(webRoot)
	if err != nil {
		return nil, err
	}
	funcs := designFuncs(assets, icons)
	base, err := template.New("").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	t := &uiTemplates{pages: map[string]*template.Template{}, scripts: map[string]template.URL{}, assets: assets}
	for _, p := range append(uiPages(), accountPage) {
		pt, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := pt.ParseFS(webRoot, "templates/pages/"+p.Key+".html"); err != nil {
			return nil, fmt.Errorf("page %s: %w", p.Key, err)
		}
		t.pages[p.Key] = pt
		if u, err := assets.url("/static/pages/" + p.Key + ".js"); err == nil {
			t.scripts[p.Key] = u
		}
	}
	if t.errors, err = template.New("").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/error.html"); err != nil {
		return nil, err
	}
	if t.login, err = template.New("").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/login.html"); err != nil {
		return nil, err
	}
	return t, nil
}

// ---------------------------------------------------------------- page headers and pages

// pageHeaders for the HTML pages; the API keeps the strict rule of securityHeaders.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// Mit no-referrer schicken Browser bei Formularen "Origin: null", sameOrigin wiese sie ab.
	h.Set("Referrer-Policy", "same-origin")
}

func (a *App) renderPage(w http.ResponseWriter, r *http.Request, tpl *uiTemplates, page uiPage) {
	user, token, ok := a.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	_, err := os.Stat(a.initialPasswordPath())
	view := uiView{
		Page: page, Pages: uiPages(), Version: version, User: user, Initials: initials(user),
		CSRF: csrfFor(token), Script: tpl.scripts[page.Key], MustChangePassword: err == nil && !a.demo, Demo: a.demo,
	}
	var buf bytes.Buffer
	if err := tpl.pages[page.Key].ExecuteTemplate(&buf, "layout", view); err != nil {
		log.Printf("Seite %s: %v", page.Key, err)
		tpl.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	pageHeaders(w)
	_, _ = w.Write(buf.Bytes())
}

// ---------------------------------------------------------------- error pages

// errorView: an error page of PK95 Design (site/seiten/fehler*.html), web/templates/error.html.
type errorView struct {
	Title, Text, Href, Button string
	Code, Wait                int
}

// errorPages: what each error of the web interface says and the one way on.
var errorPages = map[int]errorView{
	http.StatusForbidden: {Title: "Kein Zugriff", Text: "Diese Anfrage ist für dein Konto nicht erlaubt.", Href: "/", Button: "Zur Übersicht"},
	http.StatusNotFound: {Title: "Diese Seite gibt es nicht", Text: "Vielleicht ist die Adresse falsch geschrieben. Alle Seiten von PK95 Proxy erreichst du über die Übersicht.",
		Href: "/", Button: "Zur Übersicht"},
	419: {Title: "Formular abgelaufen", Text: "Das Formular war zu lange offen oder du bist inzwischen abgemeldet. Lade die Seite neu und versuche es noch einmal.",
		Href: "/", Button: "Neu laden"},
	http.StatusTooManyRequests: {Title: "Zu viele Versuche", Text: "Zum Schutz vor fremden Zugriffen ist die Anmeldung kurz gesperrt.", Href: "/login", Button: "Zur Anmeldung"},
	http.StatusInternalServerError: {Title: "Da ist etwas schiefgelaufen", Text: "Der Fehler liegt an PK95 Proxy, nicht an dir. Kommt er wieder, steht der Grund im Protokoll.",
		Href: "", Button: "Neu laden"},
}

// msgForeignForm: the 403 page for a form of another site (sameOrigin).
const msgForeignForm = "Das Formular kam von einer fremden Seite und wurde zum Schutz abgewiesen. Öffne PK95 Proxy direkt und versuche es dort noch einmal."

// errorPage writes the error page of code; text replaces the standard text when not empty.
func (t *uiTemplates) errorPage(w http.ResponseWriter, r *http.Request, code int, text string) {
	v, ok := errorPages[code]
	if !ok {
		v = errorPages[http.StatusInternalServerError]
	}
	v.Code = code
	if text != "" {
		v.Text = text
	}
	t.writeError(w, r, v)
}

// lockedPage: the 429 page after too many failed logins; its button counts down the wait.
func (t *uiTemplates) lockedPage(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	v := errorPages[http.StatusTooManyRequests]
	v.Code = http.StatusTooManyRequests
	v.Wait = int(math.Ceil(wait.Seconds()))
	minutes := int(math.Ceil(wait.Minutes()))
	if minutes <= 1 {
		v.Text += " Versuche es in einer Minute noch einmal."
	} else {
		v.Text += fmt.Sprintf(" Versuche es in %d Minuten noch einmal.", minutes)
	}
	t.writeError(w, r, v)
}

func (t *uiTemplates) writeError(w http.ResponseWriter, r *http.Request, v errorView) {
	var buf bytes.Buffer
	if err := t.errors.ExecuteTemplate(&buf, "error", v); err != nil {
		log.Printf("Fehlerseite %d: %v", v.Code, err)
		http.Error(w, v.Title, v.Code)
		return
	}
	pageHeaders(w)
	w.WriteHeader(v.Code)
	_, _ = w.Write(buf.Bytes())
}

// wantsPage: a browser asking for a page (not the API, not a script asking for JSON).
func wantsPage(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// notFound answers every GET that no route takes: the API keeps JSON, a browser gets the page.
func (t *uiTemplates) notFound(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api" || strings.HasPrefix(p, "/api/") || p == "/core" || strings.HasPrefix(p, "/core/"):
		writeError(w, http.StatusNotFound, "Nicht gefunden")
	case wantsPage(r):
		t.errorPage(w, r, http.StatusNotFound, "")
	default:
		http.NotFound(w, r)
	}
}

// refusedForm: the 403 page for a form of the interface (login, logout) that came from another
// site; sameOrigin calls it. Without the templates it stays the JSON answer.
func refusedForm(w http.ResponseWriter, r *http.Request) bool {
	t, err := webUI()
	if err != nil || !wantsPage(r) {
		return false
	}
	t.errorPage(w, r, http.StatusForbidden, msgForeignForm)
	return true
}
