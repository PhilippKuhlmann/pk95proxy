package main

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// demoListPassword: Passwort aller Benutzer der Demo-Zugriffslisten (nur für die Demo).
const demoListPassword = "demo-passwort"

// seedDemoAccessLists: die Zugriffslisten der Muster GmbH (ids 1–3) wie im Demo von PK95 Core. Läuft
// aus seedDemoHosts, weil Hosts auf sie verweisen. „Intern“ (id 1) gibt es schon, sie bekommt die
// Netze von Büro und VPN.
func seedDemoAccessLists(s *demoSeed) error {
	rec, err := s.call(http.MethodGet, "/api/access-lists", nil)
	if err != nil {
		return err
	}
	var lists []AccessList
	if err := json.Unmarshal(rec.Body.Bytes(), &lists); err != nil {
		return err
	}
	if len(lists) != 1 || lists[0].ID != 1 || !lists[0].IsInternal {
		return fmt.Errorf("Demo: Zugriffsliste „Intern“ mit id 1 erwartet, gefunden: %+v", lists)
	}
	if _, err := s.call(http.MethodPut, "/api/access-lists/1", map[string]any{
		"name": internalListName, "allow": []string{"192.168.10.0/24", "10.8.0.0/24"}, "session_hours": 12,
	}); err != nil {
		return err
	}
	users := func(names ...string) []AccessUser {
		out := make([]AccessUser, len(names))
		for i, n := range names {
			out[i] = AccessUser{Username: n, Password: demoListPassword}
		}
		return out
	}
	for _, l := range []AccessList{
		{ID: 2, Name: "IT-Admins", Title: "Muster GmbH – IT-Zugang", Mode: authModeAny, Allow: []string{"192.168.10.0/24"},
			SessionHours: 12, Users: users("t.becker", "d.koch")},
		{ID: 3, Name: "Buchhaltung", Title: "Paperless – Anmeldung Buchhaltung", Mode: authModeAny, Allow: []string{"192.168.10.0/24", "10.8.0.0/24"},
			Deny: []string{"203.0.113.77"}, SessionHours: 168, Users: users("a.schmidt", "l.fischer", "j.schaefer")},
	} {
		id, err := s.post("/api/access-lists", l)
		if err != nil {
			return err
		}
		if id != l.ID {
			return fmt.Errorf("Demo-Zugriffsliste %s bekam id %d statt %d", l.Name, id, l.ID)
		}
	}
	return nil
}
