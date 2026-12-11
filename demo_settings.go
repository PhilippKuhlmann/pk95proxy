package main

import (
	"encoding/json"
	"net/http"
)

// Demo der Einstellungen: E-Mail für Let's Encrypt und ein eingerichteter, aber ausgeschalteter
// Mailversand, damit die Felder und das write-only Passwort („gesetzt“) etwas zeigen. Ausgeschaltet,
// weil der Demo-Modus nichts ins Netz schicken darf. Telegram bleibt leer (keine Tokens).
func init() { demoSeeders = append(demoSeeders, seedDemoSettings) }

func seedDemoSettings(s *demoSeed) error {
	rec, err := s.call(http.MethodGet, "/api/settings", nil)
	if err != nil {
		return err
	}
	settings := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil {
		return err
	}
	settings["acme_email"] = "admin@example.com"
	if _, err := s.call(http.MethodPut, "/api/settings", settings); err != nil {
		return err
	}
	_, err = s.call(http.MethodPut, "/api/notifications", map[string]any{
		"telegram": map[string]any{"enabled": false, "chat_id": ""},
		"email": map[string]any{
			"enabled": false, "host": "smtp.example.com", "port": 587, "security": "starttls",
			"username": "proxy@example.com", "password": "nur-fuer-die-demo",
			"from": "proxy@example.com", "to": "admin@example.com",
		},
	})
	return err
}
