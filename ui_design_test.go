package main

import (
	"io/fs"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The old UI kit and what belongs to it: its files, Tailwind classes, Alpine attributes.
var (
	oldKitFiles  = []string{"pk95.css", "pk95.js", "icons.json", "common.js"}
	alpineAttr   = regexp.MustCompile(`\s(x-[a-z]+(?:[.:][a-z.-]+)?|:[a-z-]+|@[a-z]+(?:\.[a-z.]+)?)=|Alpine|\$store|\$wire`)
	hexColour    = regexp.MustCompile(`#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}(?:[0-9a-fA-F]{2})?)?\b`)
	classAttr    = regexp.MustCompile(`class(?:Name)?\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	templateExpr = regexp.MustCompile(`\$\{[^}]*\}|\{\{[^}]*\}\}`)
)

// designClass: a class of PK95 Design (pk, pk-…), of web/static/proxy.css (px-…) or one of the two
// plain names the design's blocks use (a red entry of pk-menu, a blue confirm icon).
func designClass(c string) bool {
	return c == "pk" || strings.HasPrefix(c, "pk-") || strings.HasPrefix(c, "px-") || c == "red" || c == "blue"
}

// checkDesignOnly reports what of the old kit or which colour as a hex value is in text.
func checkDesignOnly(t *testing.T, where, text string) {
	t.Helper()
	for _, m := range classAttr.FindAllStringSubmatch(text, -1) {
		for _, c := range strings.Fields(templateExpr.ReplaceAllString(m[1]+" "+m[2], " ")) {
			if regexp.MustCompile(`^[a-z][a-z0-9_-]*$`).MatchString(c) && !designClass(c) {
				t.Errorf("%s: Klasse %q ist nicht aus PK95 Design", where, c)
			}
		}
	}
	if m := alpineAttr.FindString(text); m != "" {
		t.Errorf("%s: Alpine ist zurück: %q", where, m)
	}
	if m := hexColour.FindString(text); m != "" {
		t.Errorf("%s: Farbe als Hexwert: %q", where, m)
	}
	for _, old := range oldKitFiles {
		if strings.Contains(text, old) {
			t.Errorf("%s nennt %s des alten Kits", where, old)
		}
	}
}

// TestUIDesignOnly: the pages in PK95 Design use it alone, without the old UI kit (pk95.css,
// pk95.js, icons.json, common.js, Tailwind classes, Alpine) and without colours as hex values.
// The pages in legacyPages (ui_web.go) still have the old kit and are skipped; a converted page
// leaves that list, and once it is empty the old kit itself must be gone.
func TestUIDesignOnly(t *testing.T) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	// web/ui is the package of PK95 Design and nothing else.
	for _, want := range []string{"ui/pk95-ui.js", "ui/pk95-ui.css", "ui/components.css", "ui/tokens.css", "ui/fonts.css", "ui/icons.svg", "ui/theme.js", "ui/logos/proxy.svg"} {
		if _, err := fs.Stat(sub, want); err != nil {
			t.Errorf("%s von PK95 Design fehlt", want)
		}
	}
	for _, old := range oldKitFiles {
		if _, err := fs.Stat(sub, "ui/"+old); err == nil {
			t.Errorf("ui/%s des alten Kits liegt noch in web/ui", old)
		}
	}
	if logos, _ := fs.ReadDir(sub, "ui/logos"); len(logos) != 1 {
		t.Errorf("web/ui/logos: nur das Logo von Proxy, nicht %d Dateien", len(logos))
	}

	// legacyPages: only real pages, and the old kit only while one of them is left.
	known := map[string]bool{"login": true, accountPage.Key: true}
	for _, p := range uiPages() {
		known[p.Key] = true
	}
	for key := range legacyPages {
		if !known[key] {
			t.Errorf("legacyPages: %q ist keine Seite", key)
		}
	}
	if len(legacyPages) == 0 {
		for _, dir := range []string{"legacy", "js"} {
			if _, err := fs.Stat(sub, dir); err == nil {
				t.Errorf("web/%s: Keine Seite braucht das alte Kit mehr, es muss weg", dir)
			}
		}
	}

	// The files of the pages in PK95 Design ...
	files := []string{"templates/layout.html", "templates/error.html"}
	if !legacyPages["login"] {
		files = append(files, "templates/login.html")
	}
	for _, p := range append(uiPages(), accountPage) {
		if !legacyPages[p.Key] {
			files = append(files, "templates/pages/"+p.Key+".html")
		}
	}
	partials, _ := fs.Glob(sub, "templates/partials/*.html")
	files = append(files, partials...)
	_ = fs.WalkDir(sub, "static", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	for _, f := range files {
		b, err := fs.ReadFile(sub, f)
		if err != nil {
			if f != "templates/error.html" {
				t.Errorf("%s: %v", f, err)
			}
			continue
		}
		checkDesignOnly(t, "web/"+f, string(b))
	}

	// ... and what they render.
	a, h := uiApp(t)
	a.demo = true
	h = a.routes()
	pages := map[string]string{}
	if !legacyPages["login"] {
		pages["/login"] = get(h, "/login", "").Body.String()
	}
	token := login(t, h)
	for _, p := range append(uiPages(), accountPage) {
		if legacyPages[p.Key] {
			continue
		}
		w := get(h, p.Path, token)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", p.Path, w.Code)
		}
		pages[p.Path] = w.Body.String()
	}
	for _, path := range slices.Sorted(maps.Keys(pages)) {
		checkDesignOnly(t, path, pages[path])
	}
}
