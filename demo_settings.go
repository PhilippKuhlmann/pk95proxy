package main

import (
	"encoding/json"
	"net/http"
)

// Demo der Einstellungen und Fehlerseiten wie im Demo von PK95 Core (settings(), errorConfig()). Dazu
// ein eingerichteter, aber ausgeschalteter Mailversand, damit die Felder und das write-only Passwort
// („gesetzt“) etwas zeigen. Ausgeschaltet, weil der Demo-Modus nichts ins Netz schicken darf. Telegram
// bleibt leer (keine Tokens).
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
	settings["acme_email"] = "it@muster.example"
	settings["retention_days"] = 30
	settings["trusted_proxies"] = []string{}
	settings["default_action"] = defaultAction404
	if _, err := s.call(http.MethodPut, "/api/settings", settings); err != nil {
		return err
	}

	pages := defaultErrorPages()
	pages.Pages[errGroupUnavailable] = ErrorPage{Title: "Dienst kurz nicht verfügbar",
		Text: "Dieser Dienst der Muster GmbH antwortet gerade nicht. Die IT ist informiert, die Seite versucht es automatisch weiter."}
	pages.Pages[errGroupForbidden] = ErrorPage{Title: "Nur im Firmennetz",
		Text: "Dieser Dienst ist nur im Büro oder über das VPN der Muster GmbH erreichbar. Fragen? it@muster.example"}
	pages.Pages[errGroupMaintenance] = ErrorPage{Title: "Wartungsarbeiten",
		Text: "Wir spielen gerade ein Update ein. In wenigen Minuten ist der Dienst wieder da."}
	if _, err := s.call(http.MethodPut, "/api/error-pages", pages); err != nil {
		return err
	}

	_, err = s.call(http.MethodPut, "/api/notifications", map[string]any{
		"telegram": map[string]any{"enabled": false, "chat_id": ""},
		"email": map[string]any{
			"enabled": false, "host": "smtp.muster.example", "port": 587, "security": "starttls",
			"username": "proxy@muster.example", "password": "nur-fuer-die-demo",
			"from": "proxy@muster.example", "to": "it@muster.example",
		},
	})
	return err
}
