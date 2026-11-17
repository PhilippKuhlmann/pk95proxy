package main

import (
	"context"
	"errors"
	"log"
	"os"
	"runtime"
	"time"
)

// --- Komponentenprüfung aktuell halten -------------------------------------
//
// Das Ergebnis der Prüfung legt der Agent in status.json ab, und die Datei überdauert Neustarts und
// neue Images (eigenes Volume). Ohne neuen Lauf zeigte die Wartung darum noch Wochen später die
// Versionen von damals. Das Panel stößt die Prüfung deshalb bei jedem Start an und erneuert sie,
// sobald sie älter als einen Tag ist oder nicht zur laufenden Version passt.

const (
	componentMaxAge     = 24 * time.Hour
	componentStartDelay = 5 * time.Second
	componentEvery      = time.Hour
)

var (
	errAgentBusy   = errors.New("Es läuft bereits ein Update")
	errAgentQueued = errors.New("Es wartet bereits ein Auftrag")
)

// queueAgentAction legt einen Auftrag für den Agenten ab, wenn keiner wartet und keiner läuft.
func (a *App) queueAgentAction(action string) error {
	if status, err := a.readAgentStatus(); err == nil && status.Running != "" {
		return errAgentBusy
	}
	if _, err := os.Stat(a.requestPath()); err == nil {
		return errAgentQueued
	}
	return writeFileAtomic(a.requestPath(), []byte(action+"\n"), 0o600)
}

// runningPanelVersion ist, was die Prüfung für das laufende Panel eintragen würde: im Container
// Version und Go-Version, sonst die Go-Version (die Panel-Version steht dort im Kopf der Seite).
func runningPanelVersion(core bool) string {
	if core {
		return version + " (" + runtime.Version() + ")"
	}
	return runtime.Version()
}

// componentsStale meldet, ob die gespeicherte Prüfung erneuert werden muss.
func componentsStale(s *AgentStatus, now time.Time, core bool) bool {
	if s == nil || s.CheckedAt == 0 || now.Sub(time.UnixMilli(s.CheckedAt)) > componentMaxAge {
		return true
	}
	for _, c := range s.Components {
		if c.Package == "proxypanel" {
			return c.Installed != runningPanelVersion(core)
		}
	}
	return true
}

// withRunningVersion setzt die Zeile des Panels auf die laufende Binary, nie auf einen alten Stand.
func withRunningVersion(s *AgentStatus, core bool) {
	if s == nil {
		return
	}
	running := runningPanelVersion(core)
	for i := range s.Components {
		c := &s.Components[i]
		if c.Package != "proxypanel" {
			continue
		}
		c.Installed = running
		// Außerhalb des Containers ist Available die neueste Go-Version; ist sie schon da, gibt es nichts.
		if c.Available == running {
			c.Available = ""
		}
	}
}

// refreshComponents fordert eine Prüfung an: mit force immer (Start), sonst nur bei veraltetem Ergebnis.
// Meldet, ob ein Auftrag abgelegt wurde.
func (a *App) refreshComponents(now time.Time, force bool) bool {
	if a.cfg.AgentDir == "" {
		return false
	}
	status, err := a.readAgentStatus()
	if err != nil && !os.IsNotExist(err) {
		log.Printf("Komponentenprüfung: %v", err)
	}
	if !force && !componentsStale(status, now, a.core.Enabled) {
		return false
	}
	switch err := a.queueAgentAction(actionCheck); {
	case err == nil:
		return true
	case errors.Is(err, errAgentBusy), errors.Is(err, errAgentQueued):
		// Ein laufender oder wartender Auftrag prüft am Ende ohnehin neu.
	default:
		log.Printf("Komponentenprüfung: %v", err)
	}
	return false
}

func (a *App) runComponentChecks(ctx context.Context) {
	// Kurz warten, bis im Container der Agent seinen Auftragsordner beobachtet.
	select {
	case <-ctx.Done():
		return
	case <-time.After(componentStartDelay):
	}
	a.refreshComponents(time.Now(), true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(componentEvery):
		}
		a.refreshComponents(time.Now(), false)
	}
}
