# Entwicklung

[Zurück zur Übersicht](../README.md)

## Aufbau

```
Internet → Caddy (:80, :443) → Dienste im Netz
             │ access.log (JSON)
             ▼
         proxypanel (:8080) ── SQLite ── Web-Oberfläche
             │ Admin-API (localhost:2019)
             └──────────────► Caddy
```

- **Der Proxy hängt nicht am Panel.** Caddy startet aus `/var/lib/proxypanel/caddy/caddy.json`. Fällt
  das Panel aus, laufen alle Hosts weiter, es fehlt nur die Verwaltung.
- **Änderungen sind atomar.** Eine Änderung wird erst gespeichert, wenn Caddy sie angenommen hat.
- **Keine doppelten Zählungen.** Der Leseversatz im Log wird zusammen mit den Zeilen gespeichert.

| Datei | Inhalt |
|---|---|
| `store.go` | Datenbank, Hosts, Validierung |
| `caddy.go` | Erzeugung der Caddy-Konfiguration |
| `ingest.go` | Einlesen des Access-Logs, Wartung, GeoIP |
| `stats.go` | Statistik, Zugriffsliste, Zertifikatsprüfung |
| `daily.go` | Seitenaufrufe pro Host und Tag (`/api/hosts/daily`) |
| `stats_rollup.go` | Verdichtete Statistik für `/api/stats` und `/api/hosts/daily` |
| `health.go` | Health Checks und deren Auswertung |
| `notify.go` | Benachrichtigungen über Telegram und E-Mail |
| `agent.go` | Root-Dienst für Updates |
| `updates.go` | Update-Seite und Schwachstellenprüfung |
| `firewall.go` | Länder sperren oder freigeben |
| `guard.go` | Automatische IP-Sperre |
| `accesslists.go`, `authsvc.go` | Zugriffslisten und Anmeldedienst |
| `acmecerts.go` | Let's Encrypt für andere Anwendungen und Export-Dienst |
| `blocklists.go` | Blocklisten: Download, Zusammenführen und nftables |
| `exploits.go` | Regeln für „Häufige Angriffe blockieren“ |
| `api.go` | HTTP-API, Anmeldung |
| `web/` | Oberfläche ohne externe Abhängigkeiten |
| `deploy/` | systemd-Dienste und `install.sh` |
| `tools/` | Erzeugung der Kartendaten |
| `core.go`, `container.go` | Core-Modus und Container-Betrieb unter PK95 Core |
| `migrate.go` | Umzug einer bestehenden Installation in den Container (`export`, `import`) |

## Hinweise für Tests

`/tmp` ist auf diesem Container ein `tmpfs` und zählt damit zum RAM. Große Testdaten gehören nach
`/var/tmp`, sonst löst das den OOM-Killer aus.

Die Länder-Erkennung nutzt [DB-IP Country Lite](https://db-ip.com) (CC BY 4.0) und wird monatlich
aktualisiert.
