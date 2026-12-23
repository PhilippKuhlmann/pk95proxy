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
//	web/legacy/, web/js/       the old UI kit and the scripts of the pages in legacyPages; go with the last of them

import (
	"bytes"
	"math"
	"time"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
)

// legacyPages: pages still in the old UI kit (web/legacy, frame web/legacy/templates/layout.html,
// scripts web/js/pages). A converted page leaves this list; with the last one go web/legacy, web/js,
// legacyFuncs and the 'unsafe-eval' of the old kit (TestUIDesignOnly checks both directions).
var legacyPages = map[string]bool{
	"overview": true, "log": true, "hosts": true, "views": true, "health": true, "streams": true,
	"access-lists": true, "certificates": true, "security": true, "waf": true, "error-pages": true,
	"updates": true, "settings": true, "account": true,
	// not a page of the menu: the login (web/templates/login.html)
	"login": true,
}

// ---------------------------------------------------------------- assets

// uiAssets serves web/ui, web/static and the legacy folders. Every file has an ETag (hash of its
// content); pages link it as path?v=<that hash> (asset), which may stay a week in the browser. A
// request without the right ?v= (the fonts of fonts.css, an old tab) revalidates by the ETag, so
// an update never shows an old file.
type uiAssets struct {
	files http.Handler
	tags  map[string]string // "/static/proxy.js" → hash
}

var assetDirs = []string{"ui", "static", "js", "legacy"}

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

// uiClasses: the Tailwind classes of the old UI kit for {{cls}} on the legacy pages.
var uiClasses = map[string]string{
	"btn":       "items-center justify-center gap-1.5 rounded-lg font-DINPro-bold shadow-xs transition-colors focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-gray-800",
	"md":        "inline-flex px-4 py-2 text-sm",
	"sm":        "inline-flex px-3 py-1.5 text-xs",
	"blue":      "bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500",
	"red":       "bg-red-600 text-white hover:bg-red-700 focus:ring-red-500",
	"gray":      "bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600",
	"panel":     "rounded-xl border border-gray-200 bg-white shadow-xs dark:border-gray-700 dark:bg-gray-800",
	"p-normal":  "p-5",
	"p-eng":     "p-4",
	"p-weit":    "p-10",
	"input":     "rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500 mt-1 w-full",
	"select":    "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500 mt-1",
	"textarea":  "w-full min-w-0 resize-y font-mono text-xs leading-relaxed rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500 mt-1",
	"label":     "block font-medium text-sm text-gray-900 dark:text-gray-100",
	"field":     "flex min-w-0 flex-col",
	"hilfe":     "mt-1 block text-xs text-gray-500 dark:text-gray-400",
	"checkbox":  "mt-0.5 rounded border-gray-300 text-cerulean-600 focus:ring-cerulean-500 dark:border-gray-600 dark:bg-gray-700",
	"thead":     "border-b border-gray-200 text-xs uppercase tracking-wide text-gray-500 dark:border-gray-700 dark:text-gray-400",
	"tbody":     "divide-y divide-gray-100 dark:divide-gray-700",
	"section":   "flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-4 mt-6 dark:border-gray-700",
	"sectionT":  "text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400",
	"h2":        "font-DINPro-bold text-gray-900 dark:text-gray-100",
	"muted":     "text-gray-500 dark:text-gray-400",
	"callout":   "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-700/60 dark:bg-amber-900/20",
	"calloutH":  "font-DINPro-bold text-amber-900 dark:text-amber-200",
	"calloutT":  "text-sm text-amber-800 dark:text-amber-300",
	"info":      "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-cerulean-200 bg-cerulean-50 hover:border-cerulean-400 dark:bg-cerulean-900/10 dark:border-cerulean-800 dark:hover:border-cerulean-600",
	"infoH":     "font-DINPro-bold text-cerulean-900 dark:text-cerulean-200",
	"infoT":     "text-sm text-cerulean-700 dark:text-cerulean-400",
	"switch":    "relative inline-flex h-6 w-11 shrink-0 items-center rounded-md p-[3px] transition-colors focus:outline-hidden focus:ring-2 focus:ring-cerulean-500 focus:ring-offset-2 dark:focus:ring-offset-gray-800",
	"knob":      "inline-block size-4.5 rounded-sm bg-white transition-transform",
	"header":    "flex flex-wrap w-full items-center justify-between gap-3 px-3 pt-4 pb-1",
	"h1":        "flex flex-wrap items-center gap-3 text-2xl font-CoconPro text-gray-900 dark:text-gray-100",
	"modalFoot": "max-sm:min-h-11",
}

// legacyFuncs: the template functions of the old UI kit (icons.json, Tailwind classes of uiClasses).
func legacyFuncs(webRoot fs.FS) (template.FuncMap, error) {
	icons := map[string]string{}
	raw, err := fs.ReadFile(webRoot, "legacy/icons.json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &icons); err != nil {
		return nil, fmt.Errorf("icons.json: %w", err)
	}
	return template.FuncMap{
		"icon": func(name, class string) (template.HTML, error) {
			d, ok := icons[name]
			if !ok {
				return "", fmt.Errorf("unbekanntes Symbol %q", name)
			}
			return template.HTML(`<svg class="` + template.HTMLEscapeString(class) +
				`" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="` +
				template.HTMLEscapeString(d) + `" /></svg>`), nil
		},
		"cls": func(names ...string) (string, error) {
			out := make([]string, 0, len(names))
			for _, n := range names {
				c, ok := uiClasses[n]
				if !ok {
					return "", fmt.Errorf("unbekannte Klasse %q", n)
				}
				out = append(out, c)
			}
			return strings.Join(out, " "), nil
		},
		"dict": dict,
	}, nil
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
	old, err := legacyFuncs(webRoot)
	if err != nil {
		return nil, err
	}
	base, err := template.New("").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	legacyBase, err := template.New("layout.html").Funcs(old).ParseFS(webRoot, "legacy/templates/layout.html", "legacy/templates/blocks.html")
	if err != nil {
		return nil, err
	}
	t := &uiTemplates{pages: map[string]*template.Template{}, scripts: map[string]template.URL{}, assets: assets}
	for _, p := range append(uiPages(), accountPage) {
		from := base
		if legacyPages[p.Key] {
			from = legacyBase
		}
		pt, err := from.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := pt.ParseFS(webRoot, "templates/pages/"+p.Key+".html"); err != nil {
			return nil, fmt.Errorf("page %s: %w", p.Key, err)
		}
		t.pages[p.Key] = pt
		if !legacyPages[p.Key] {
			if u, err := assets.url("/static/pages/" + p.Key + ".js"); err == nil {
				t.scripts[p.Key] = u
			}
		}
	}
	if t.errors, err = template.New("").Funcs(funcs).ParseFS(webRoot, "templates/layout.html", "templates/error.html"); err != nil {
		return nil, err
	}
	loginFuncs := funcs
	if legacyPages["login"] {
		loginFuncs = old
	}
	if t.login, err = template.New("login.html").Funcs(loginFuncs).ParseFS(webRoot, "templates/login.html"); err != nil {
		return nil, err
	}
	return t, nil
}

// ---------------------------------------------------------------- page headers and pages

// pageHeaders for the HTML pages; the API keeps the strict rule of securityHeaders. The old UI kit
// (Alpine) evaluates expressions with Function() and needs 'unsafe-eval', PK95 Design does not.
func pageHeaders(w http.ResponseWriter, legacy bool) {
	script := "script-src 'self'"
	if legacy {
		script += " 'unsafe-eval'"
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; "+script+"; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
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
	legacy := legacyPages[page.Key]
	name := "layout"
	if legacy {
		name = "layout.html"
	}
	var buf bytes.Buffer
	if err := tpl.pages[page.Key].ExecuteTemplate(&buf, name, view); err != nil {
		log.Printf("Seite %s: %v", page.Key, err)
		tpl.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	pageHeaders(w, legacy)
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
	pageHeaders(w, false)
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
