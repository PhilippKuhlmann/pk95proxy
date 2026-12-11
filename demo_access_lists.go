package main

import (
	"encoding/json"
	"fmt"
	"net/http"
)

func init() {
	demoSeeders = append(demoSeeders, seedDemoAccessLists)
}

// seedDemoAccessLists: zwei Zugriffslisten (Benutzer mit Beispielpasswort, IP-Regeln aus
// 198.51.100.0/24); die erste schützt wiki.example.com.
func seedDemoAccessLists(s *demoSeed) error {
	team, err := s.post("/api/access-lists", map[string]any{
		"name": "Team", "title": "Anmeldung Team", "mode": "any", "session_hours": 24,
		"allow": []string{"198.51.100.0/24"}, "deny": []string{"198.51.100.66"},
		"users": []map[string]string{{"username": "team", "password": "beispiel-passwort"}},
	})
	if err != nil {
		return err
	}
	if _, err := s.post("/api/access-lists", map[string]any{
		"name": "Büro", "mode": "all", "session_hours": 12,
		"allow": []string{"198.51.100.0/25"},
	}); err != nil {
		return err
	}
	// PUT erwartet den ganzen Host ohne die Felder, die nur die Antwort hat.
	rec, err := s.call(http.MethodGet, "/api/hosts", nil)
	if err != nil {
		return err
	}
	var hosts []Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		return err
	}
	for _, h := range hosts {
		if len(h.Domains) == 0 || h.Domains[0] != "wiki.example.com" {
			continue
		}
		raw, _ := json.Marshal(h)
		var in HostInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		in.AccessListID = team
		_, err := s.call(http.MethodPut, fmt.Sprintf("/api/hosts/%d", h.ID), in)
		return err
	}
	return nil
}
