# Entwicklung

[Zurück zur Übersicht](../README.md)

## Aufbau

```
Internet → Caddy (:80, :443) → Dienste im Netz
             │ access.log (JSON)
             ▼
         pk95proxy (:8080) ── SQLite ── Web-Oberfläche
             │ Admin-API (localhost:2019)
             └──────────────► Caddy
```

- **Der Proxy hängt nicht am Panel.** Caddy startet aus `/var/lib/pk95proxy/caddy/caddy.json`. Fällt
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
| `api.go` | HTTP-API |
| `ui.go` | Oberfläche ohne Core: Seiten, Anmeldung (Formular, Sitzung, CSRF) |
| `web/ui/` | Paket von PK95 Design (unverändert kopiert, nicht von Hand ändern) |
| `web/templates/` | Seitenrahmen, Anmeldung, Fehlerseiten, Bausteine und eine Vorlage pro Seite |
| `web/static/` | Eigenes CSS (`proxy.css`) und JS (`proxy.js`), ein Skript pro Seite unter `pages/` |
| `ui_web.go` | Vorlagen, Dateien mit Cache-Busting, Fehlerseiten der Oberfläche |
| `demo_mode.go`, `demo*.go` | Demo-Modus (`PK95_DEMO=1`, `pk95proxy demo`): Schalter, Sperre nach außen, gesperrte Aktionen; Beispieldaten der Muster GmbH (`demo_traffic.go`: Zugriffe und WAF-Treffer wie ProxyDemo.php in Core) |
| `deploy/` | systemd-Dienste, `install.sh` und die Umstellung `migrate-name.sh` |
| `tools/` | Erzeugung der Kartendaten, Screenshots für das README, Update-Test von 1.11 (`upgrade-test.sh`) |
| `core.go`, `container.go` | Core-Modus und Container-Betrieb unter PK95 Core |
| `migrate.go` | Umzug einer bestehenden Installation in den Container (`export`, `import`) |
| `legacy.go`, `deploy/migrate-name.sh` | Frühere Namen bis 1.11: Verzeichnisse, Variablen, Datenbank, nftables, Installation |

## Oberfläche

Die Oberfläche nutzt PK95 Design: `web/ui/` ist eine unveränderte Kopie von dessen Ordner `ui/`, nur mit Logo und
Zeichnung von Proxy. Aktualisieren: den Ordner neu kopieren und die Logos und Zeichnungen der anderen Apps entfernen.
Jede Seite ist eine Go-Vorlage unter `web/templates/pages/`, ihr Skript unter `web/static/pages/` lädt die Daten wie
bisher über `/api`. Gemeinsames steht in `web/static/proxy.js` (`window.px`). Eigenes CSS gibt es nur, wo PK95 Design
keinen Baustein hat, in `web/static/proxy.css`; jede Stelle ist mit `missing block` markiert.

`TestUIDesignOnly` schlägt an, wenn Klassen oder Dateien des alten Kits (Tailwind, Alpine, `pk95.css`) oder
Farben als Hex-Wert zurückkommen. Die Seiten entsprechen den Proxy-Seiten in Core.

Zum Ausprobieren ohne Caddy und ohne echte Daten, wie `PK95_DEMO=1` ([Demo](../README.md#demo)):

```bash
go run . demo -listen 127.0.0.1:8095
```

Anmeldung `demo` / `pk95-demo-2026`. Die Beispieldaten sind die der Muster GmbH aus der Demo von PK95 Core v1.39.0
(`app/Demo/Apps/ProxyDemo.php`): Hosts unter `muster.example`, das LAN 192.168.10.0/24 und Dokumentationsadressen.
Zugriffe und WAF-Treffer kommen aus einem Generator (`demo_traffic.go`), beim Start 2 Tage roh und 30 Tage verdichtet,
danach jede Minute neu.

Die Demo ist schreibgeschützt: `demoReadOnly` (`demo_mode.go`) weist jede Anfrage außer GET und HEAD ab, auch auf neuen
Routen. Ausnahmen stehen nur in `demoAllowedWrites`, jeweils mit Begründung. `TestDemoReadOnlyRoutes` geht die Routen aus
dem Router durch und vergleicht Datenbank und Dateien vorher und nachher. `TestDemoModeEndToEnd` prüft, dass keine
Verbindung nach außen geht und nichts im Datenvolume landet.

Die Screenshots im README entstehen daraus mit `node tools/screenshots.mjs` (Headless-Chrome, hell und dunkel).

## Hinweise für Tests

`/tmp` ist auf diesem Container ein `tmpfs` und zählt damit zum RAM. Große Testdaten gehören nach
`/var/tmp`, sonst löst das den OOM-Killer aus.

Die Länder-Erkennung nutzt [DB-IP Country Lite](https://db-ip.com) (CC BY 4.0) und wird monatlich
aktualisiert.
