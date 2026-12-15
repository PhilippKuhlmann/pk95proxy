package main

// Demo-Modus nach ui-kit/README.md → „Demo mode“ (PK95 Core v1.39.0): PK95_DEMO=1 startet statt
// des Panels die Demo (runDemo) mit Beispieldaten in einem temporären Verzeichnis. Nichts verlässt
// die App: kein Caddy, kein Agent, keine Downloads, keine Benachrichtigungen.
// Besucher können nur lesen (demoReadOnly). Unter Core ohne Wirkung.

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

const (
	demoUser = "demo"
	msgDemo  = "In der Demo nicht möglich."
)

// demoRequested: PK95_DEMO ist gesetzt (1, true, yes, on).
func demoRequested() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PK95_DEMO"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// demoMode: PK95_DEMO gilt nur ohne Core. Unter Core bleibt alles wie immer, mit Hinweis im Log.
func demoMode() bool {
	if !demoRequested() {
		return false
	}
	if coreFromEnv().Enabled {
		log.Printf("PK95_DEMO ignoriert: Die App läuft unter PK95 Core")
		return false
	}
	return true
}

// errDemoOffline: Verbindung nach außen im Demo-Modus abgewiesen.
var errDemoOffline = errors.New("im Demo-Modus geht keine Verbindung nach außen")

// netGuard weist im Demo-Modus jede Verbindung ab, die nicht zum eigenen Rechner geht, und merkt
// sich das Ziel (für den Test, der prüft, dass keine Anfrage die App verlässt).
var netGuard struct {
	mu      sync.Mutex
	on      bool
	refused []string
}

// guardOn schaltet die Sperre ein, auch für alle HTTP-Clients ohne eigenen Transport.
func guardOn() {
	netGuard.mu.Lock()
	netGuard.on = true
	netGuard.mu.Unlock()
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.DialContext = guardedDial(&net.Dialer{})
	}
}

// guardCheck: nil, wenn addr (host:port) erreicht werden darf.
func guardCheck(addr string) error {
	netGuard.mu.Lock()
	defer netGuard.mu.Unlock()
	if !netGuard.on {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		return nil
	}
	netGuard.refused = append(netGuard.refused, addr)
	return errDemoOffline
}

// guardedDial: DialContext, das vor jeder Verbindung guardCheck fragt.
func guardedDial(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := guardCheck(addr); err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, addr)
	}
}

// refusedDials: abgewiesene Ziele seit dem Start (für Tests).
func refusedDials() []string {
	netGuard.mu.Lock()
	defer netGuard.mu.Unlock()
	return append([]string(nil), netGuard.refused...)
}

// demoLocked antwortet im Demo-Modus mit 403 {"error": "In der Demo nicht möglich."}; die
// Oberfläche zeigt das als Toast.
func (a *App) demoLocked(w http.ResponseWriter) bool {
	if !a.demo {
		return false
	}
	writeError(w, http.StatusForbidden, msgDemo)
	return true
}

// demoLock: Abfrage (GET), die im Demo-Modus gesperrt ist. Schreibende Routen sperrt demoReadOnly.
func (a *App) demoLock(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.demoLocked(w) {
			return
		}
		h(w, r)
	}
}

// demoAllowedWrites: die einzigen Routen außer GET und HEAD, die in der Demo antworten. Alles andere
// sperrt demoReadOnly, auch jede neue Route. Hier steht nur, was nichts speichert, was andere
// Besucher sehen.
var demoAllowedWrites = map[string]bool{
	// Anmelden legt nur die eigene Sitzung an; die Sperre nach Fehlversuchen gilt weiter.
	"POST /login": true,
	// Abmelden löscht nur die eigene Sitzung.
	"POST /logout":     true,
	"POST /api/logout": true,
	// Probelauf der IP-Sperre: liest die Zugriffe und zeigt, wen die gespeicherten Regeln träfen.
	// Mit "apply" legte er Sperren an, das weist handleGuardScan in der Demo ab.
	"POST /api/security/guard/scan": true,
}

// demoReadOnly macht die Demo schreibgeschützt: Jede Anfrage außer GET und HEAD bekommt 403 mit
// msgDemo, wenn ihre Route nicht in demoAllowedWrites steht. Das gilt vor Anmeldung und Prüfung der
// Eingaben.
func demoReadOnly(table *routeTable, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if _, pattern := table.Handler(r); !demoAllowedWrites[pattern] {
				writeError(w, http.StatusForbidden, msgDemo)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
