# PK95 Proxy

Reverse Proxy für Heimnetz und kleine Server, als Ersatz für Nginx Proxy Manager: [Caddy](https://caddyserver.com)
mit automatischem TLS, dazu eine Oberfläche für Hosts, Zertifikate, Zugriffsschutz und eine Statistik der Zugriffe.
Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core). Mehr auf [pk95.de](https://pk95.de/produkte/proxy/). Online ausprobieren: [Demo](https://proxy.demo.pk95.de/) mit Beispieldaten, sie setzt sich jede volle Stunde zurück.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img alt="PK95 Proxy: Übersicht mit Anfragen, Besuchern, Datenmenge und Web-Firewall" src="docs/screenshots/overview-light.png">
</picture>

## Funktionen

- **Hosts mit automatischem TLS:** Reverse Proxy, Weiterleitung, 404-Host und öffentliche Statusseite, mehrere Domains
  pro Host, Zertifikate von Let's Encrypt oder eigene (auch Wildcard). HTTP/3, HSTS und auf Wunsch TLS nach BSI TR-02102-2.
- **Zugriffsschutz:** Zugriffslisten mit Login-Seite und erlaubten Netzen, Filter gegen häufige Angriffe, Wartungsseite
  und eigene Fehlerseiten.
- **Web Application Firewall:** Coraza mit dem OWASP Core Rule Set, pro Host erst lernen, dann blocken, mit Profilen
  für bekannte Anwendungen.
- **Abwehr vor TLS:** Länder sperren oder freigeben, Blocklisten (Spamhaus, FireHOL und weitere) und eine automatische
  IP-Sperre für Scanner und Anmeldeversuche, alles über `nftables`.
- **Statistik und Live-Zugriffe:** Anfragen, Besucher, Länder, Clients und Datenmenge über 1 Stunde bis 30 Tage, echte
  Seitenaufrufe pro Host und Tag, Bot-Erkennung.
- **Streams:** TCP- und UDP-Ports weiterleiten, ohne Domain und Zertifikat.
- **Erreichbarkeit:** Health Checks für jedes Ziel, Meldungen über Telegram und E-Mail (unter Core über dessen Kanäle).
- **Zertifikate für andere Anwendungen:** Let's Encrypt für beliebige Domains, Abholen per Download oder `scp`.
- **Robust:** Caddy läuft weiter, wenn die Oberfläche ausfällt. Änderungen gelten erst, wenn Caddy sie angenommen hat.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hosts-dark.png">
  <img alt="PK95 Proxy: Hosts mit Ziel, Zertifikat, Aufrufen und WAF-Modus" src="docs/screenshots/hosts-light.png">
</picture>

*Hosts: Ziel, Zertifikat, Aufrufe der letzten 7 Tage und WAF-Modus auf einen Blick.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/waf-dark.png">
  <img alt="PK95 Proxy: Web-Firewall mit Treffern, häufigsten Regeln und Hosts" src="docs/screenshots/waf-light.png">
</picture>

*Web-Firewall: Treffer und Blocks, die häufigsten Regeln und Hosts.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/security-dark.png">
  <img alt="PK95 Proxy: Sicherheit mit Ländersperre" src="docs/screenshots/security-light.png">
</picture>

*Sicherheit: Länder sperren oder freigeben, darunter Blocklisten und automatische IP-Sperre.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.png">
  <img alt="PK95 Proxy: Anmeldung mit Passwort, Angemeldet bleiben und Passkey" src="docs/screenshots/login-light.png">
</picture>

*Anmeldung (ohne Core): Passwort mit „Angemeldet bleiben“ oder Passkey.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/account-dark.png">
  <img alt="PK95 Proxy: Passkeys des Kontos mit Anbieter und letzter Nutzung" src="docs/screenshots/account-light.png">
</picture>

*Passkeys (Benutzermenü): anlegen und entfernen, mit Anbieter und letzter Nutzung.*

## Installation über PK95 Core (empfohlen)

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 Proxy“ auf **Installieren** klicken.
3. Danach einrichten:
   - Am Router Port 80/TCP und 443/TCP auf die Adresse des Core-LXC weiterleiten, für HTTP/3 auch 443/UDP.
   - Die Domains per DNS auf die öffentliche Adresse zeigen lassen.
   - In der Seitenleiste unter **PK95 Proxy → Hosts** mit **Host hinzufügen** die Dienste eintragen. Das Zertifikat
     holt Caddy, sobald der Host aktiv ist.
   - Optional: Netze und Benutzer unter **PK95 Proxy → Zugriffslisten**, Länder und Blocklisten unter
     **PK95 Proxy → Sicherheit**, die WAF pro Host unter **Hosts → Bearbeiten**.

Core lädt das Image `ghcr.io/philippkuhlmann/pk95-proxy`, startet den Container im Core-LXC und spricht mit ihm über
die API. Die Seiten des Proxys erscheinen in der Seitenleiste von Core, eine eigene Anmeldung gibt es dann nicht.
Updates laufen unter **Apps** oder automatisch nach der Update-Richtlinie, Benachrichtigungen über die Kanäle von Core.

Voraussetzungen: Der Container läuft im **Host-Netz** des LXC mit `NET_ADMIN`/`NET_RAW` (für die `nftables`-Regeln, auch
im unprivilegierten LXC mit `nesting=1`). Caddy belegt **Port 80 und 443** des LXC, die dürfen dort nicht anderweitig
belegt sein. Die API des Proxys lauscht auf Port 8090, weil Core 8080 nutzt. Wer schon eine Installation ohne Container
betreibt, zieht mit Hosts, Statistik und Zertifikaten um: [Umzug in den Container](docs/core.md#umzug-einer-bestehenden-installation-in-den-container).
Mehr zum Betrieb unter Core: [docs/core.md](docs/core.md).

## Eigenständig installieren (ohne Core)

Ohne Core bringt der Container seine eigene Oberfläche mit Anmeldung mit, sonst ist er derselbe wie unter Core.

**Voraussetzungen:**

- Linux mit Docker und Docker Compose, `linux/amd64`. Ein LXC geht auch, mit `nesting=1`.
- **Host-Netz** (`network_mode: host`) und `NET_ADMIN`/`NET_RAW`. Der Container legt im Host die `nftables`-Tabellen
  `pk95proxy_geo`, `pk95proxy_bans` und `pk95proxy_blocklists` an, andere Regeln bleiben unberührt.
- **Port 80/TCP und 443/TCP** frei, für HTTP/3 auch 443/UDP. Die Oberfläche nutzt Port 8090.
- Für Zertifikate von Let's Encrypt: Router leitet 80 und 443 auf den Server weiter, die Domains zeigen per DNS darauf.

`compose.yaml`:

```yaml
services:
  proxy:
    image: ghcr.io/philippkuhlmann/pk95-proxy:1.16.0
    container_name: pk95-proxy
    restart: unless-stopped
    # Caddy belegt 80/443 des Hosts, Ländersperre, IP-Sperre und Blocklisten wirken im Netz des Hosts.
    network_mode: host
    cap_add: [NET_ADMIN, NET_RAW]
    environment:
      # Tagesgrenzen der Statistik
      TZ: Europe/Berlin
      # Oberfläche (nur HTTP): besser nur im LAN, etwa 192.0.2.10:8090
      PK95PROXY_LISTEN: 0.0.0.0:8090
      # Optional für Passkeys: die HTTPS-Adresse der Oberfläche (siehe unten)
      # PK95_UI_URL: https://proxy.example.com
    volumes:
      - data:/var/lib/pk95proxy
      - caddy:/var/lib/caddy
      - agent:/var/lib/pk95proxy-agent
      - logs:/var/log/caddy

volumes:
  data: {name: pk95-proxy-data}
  caddy: {name: pk95-proxy-caddy}
  agent: {name: pk95-proxy-agent}
  logs: {name: pk95-proxy-logs}
```

**Erster Start:**

```bash
docker compose up -d
```

```bash
docker compose exec proxy cat /var/lib/pk95proxy/initial-admin-password
```

Dann `http://192.0.2.10:8090` öffnen (Adresse des Servers), Benutzer `admin`, das Startpasswort von oben. Unter
*Einstellungen* ein eigenes Passwort setzen, danach verschwindet die Datei. Die Oberfläche läuft nur über HTTP: Port 8090
nicht ins Internet freigeben, von außen per SSH-Tunnel (`ssh -L 8090:127.0.0.1:8090 root@server`). Die Länder-Datenbank
lädt der Container beim ersten Start und dann monatlich selbst.

Die Oberfläche sieht aus wie unter Core (hell und dunkel, ab 375 px Breite) und hat dieselben Seiten. Die Anmeldung
setzt ein Sitzungs-Cookie (`HttpOnly`, `SameSite=Strict`, hinter HTTPS zusätzlich `Secure`), jede Änderung prüft ein
CSRF-Token, und nach 8 Fehlversuchen ist die Anmeldung für die Adresse 15 Minuten gesperrt. Mit „Angemeldet bleiben“
gilt die Sitzung 30 Tage, sonst endet sie mit dem Browser (spätestens nach 7 Tagen).

**Passkeys:** Wie in Core meldest du dich auch mit Fingerabdruck, Gesicht oder Geräte-PIN an („Mit Passkey anmelden“
unter dem Formular). Angelegt und entfernt werden sie im
Benutzermenü unter *Passkeys*, dafür fragt die Oberfläche das Passwort ab, wenn die letzte Eingabe länger als 15 Minuten
her ist. Das Passwort bleibt als Ersatz gültig. Passkeys brauchen eine Adresse mit HTTPS:

1. In der Oberfläche einen Host anlegen: Reverse Proxy, Domain z. B. `proxy.example.com`, Ziel `http://127.0.0.1:8090`,
   am besten mit einer Zugriffsliste.
2. `PK95_UI_URL: https://proxy.example.com` in `compose.yaml` eintragen und `docker compose up -d`.

Ohne `PK95_UI_URL` oder beim Aufruf über `http://` gibt es keinen Passkey-Knopf, und *Passkeys* sagt warum. Die
Passkeys liegen in der Datenbank im Volume `pk95-proxy-data`. Unter Core gibt es diese Anmeldung nicht, dort meldet
man sich bei Core an. Nur ohne Core gibt es
zusätzlich Benachrichtigungen per Telegram und E-Mail, das eigene Passwort und die Updates unter *Wartung*.

**Daten:**

| Volume | Pfad im Container | Inhalt |
|---|---|---|
| `pk95-proxy-data` | `/var/lib/pk95proxy` | Datenbank, Caddy-Konfiguration, hochgeladene und exportierte Zertifikate |
| `pk95-proxy-caddy` | `/var/lib/caddy` | Zertifikate und ACME-Konto von Caddy |
| `pk95-proxy-agent` | `/var/lib/pk95proxy-agent` | Zustand und Aufträge des Agenten (Ländersperre, IP-Sperre, Blocklisten) |
| `pk95-proxy-logs` | `/var/log/caddy` | Access-Log, rotiert bei 100 MB, höchstens 7 Tage |

**Update:** Die Version in `compose.yaml` anheben, dann:

```bash
docker compose pull && docker compose up -d
```

Eine `compose.yaml` aus der Zeit vor 1.12.0 läuft unverändert weiter. Umstellen auf die Pfade und Variablen oben:
[Umstellung auf 1.12.0](docs/core.md#umstellung-auf-1120).

Caddy startet nach dem Neustart aus der gespeicherten Konfiguration, die Hosts sind sofort wieder da.

**Sicherung:** `pk95proxy export` schreibt im laufenden Betrieb ein Archiv mit Datenbank, Einstellungen und allen
Zertifikaten samt ACME-Konto. Es enthält private Schlüssel, also sicher ablegen:

```bash
docker compose exec -T proxy pk95proxy export -o - > pk95-proxy-backup.tar.gz
```

Zurückspielen bei gestopptem Container (`docker compose stop`), danach `docker compose start`:

```bash
docker run --rm -i --network none --entrypoint /usr/local/bin/pk95proxy -v pk95-proxy-data:/var/lib/pk95proxy -v pk95-proxy-caddy:/var/lib/caddy ghcr.io/philippkuhlmann/pk95-proxy:1.16.0 import -force - < pk95-proxy-backup.tar.gz
```

Was dabei mitkommt und was nicht, steht unter [Umzug in den Container](docs/core.md#umzug-einer-bestehenden-installation-in-den-container).

**Ohne Core funktioniert alles bis auf:**

- **Updates:** Im Container kommen Pakete, Caddy und Panel mit dem Image. Die Seite *Updates* zeigt Versionen und
  Schwachstellen, ihre Knöpfe für Paket-, Caddy- und Panel-Updates und die automatischen Updates gelten nur für die
  Installation mit `install.sh`. Aktualisiert wird mit `docker compose pull`.
- **Abholen per `scp` über Core** (certsync) gibt es nicht. Die Zertifikate für andere Anwendungen liegen im Volume
  `pk95-proxy-data` unter `acme-export/` und lassen sich in der Oberfläche herunterladen.

**Ohne Docker:** Das Panel lässt sich auch direkt auf Debian mit systemd und dem Caddy-Paket installieren, dann ohne
WAF und mit Updates über die Oberfläche: [docs/installation.md](docs/installation.md). Laufen dort schon eigene
Seiten, bricht `deploy/install.sh` ab: Vorgehen und Rückweg unter
[Installation neben bestehenden Seiten](docs/installation.md#installation-neben-bestehenden-seiten).

## Demo

Zum Anschauen ohne Installation: die Oberfläche mit den Beispieldaten der Muster GmbH, wie in der Demo von PK95 Core,
ohne Caddy und ohne Verbindung nach außen.

```bash
docker run --rm -p 8090:8090 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-proxy:1.16.0
```

Dann `http://localhost:8090` öffnen, Anmeldung `demo` / `pk95-demo-2026` (steht auch auf der Anmeldeseite).

- **Nur Beispieldaten:** Sie entstehen bei jedem Start neu in einem temporären Verzeichnis, nie im Datenvolume.
  Ein Neustart beginnt von vorn.
- **Nur lesen:** Ansehen, filtern, suchen und Formulare öffnen geht. Jedes Speichern, Ändern und Löschen wird mit
  „In der Demo nicht möglich.“ abgewiesen. Erlaubt sind nur Anmelden, Abmelden und der Probelauf der IP-Sperre, der
  nichts speichert.
- **Läuft weiter:** Jede Minute kommen neue Zugriffe dazu. Statistik, IP-Sperre und Web-Firewall werten sie aus wie
  im Betrieb.
- **Nichts verlässt die App:**
  - kein Caddy, kein Let's Encrypt, keine Ländersperre;
  - keine Downloads (GeoIP, Blocklisten, Regelwerk, Schwachstellen), keine Benachrichtigungen.
  - Hosts, Zertifikate und Prüfungen werden nur vorgetäuscht.
- **Auch beim Lesen gesperrt:** private Schlüssel herunterladen. Die Liste der Passkeys ist leer.
- **Die Sperre nach Fehlversuchen** beim Anmelden bleibt an.
- **Unter Core** hat `PK95_DEMO` keine Wirkung.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PK95PROXY_LISTEN` | `0.0.0.0:8090` | Adresse der Oberfläche bzw. der API für Core |
| `TZ` | UTC | Zeitzone für Tagesgrenzen der Statistik (Core setzt sie selbst) |
| `PK95_UI_URL` | leer | HTTPS-Adresse der Oberfläche, z. B. `https://proxy.example.com`. Nur damit gibt es Passkeys (Relying Party ist ihr Hostname). Ohne Container: `systemctl edit pk95proxy`, dort `Environment=PK95_UI_URL=…` |
| `PK95_TRUSTED_PROXIES` | `127.0.0.0/8, ::1` | Proxys vor der Oberfläche, deren `X-Forwarded-For` als Besucheradresse gilt (Sperre nach Fehlversuchen, Protokoll). IPs oder CIDRs mit Komma, z. B. `192.0.2.10`. Nötig, wenn der Proxy vor der Oberfläche auf einem anderen Rechner läuft; sonst sperren Fehlversuche ihn für alle. Gilt nicht für die Hosts: Deren vertrauenswürdige Proxys stehen unter *Einstellungen* |
| `PK95PROXY_DB_MAX_GB` | `4` | Obergrenze der Datenbank in GB. Darüber löscht das Panel die ältesten Zugriffe und WAF-Treffer, eine Stunde nach der anderen, bis es knapp darunter ist. Ein Zugriff braucht etwa 400 Byte, 4 GB reichen also für rund 10 Millionen. `0` schaltet die Grenze ab |
| `PK95_DEMO` | leer | `1`: [Demo](#demo) mit Beispieldaten statt des Betriebs, ohne Core |
| `PK95PROXY_CERTS_GID` | aus dem Image | Gruppen-ID von `pk95proxy-certs` für `acme-export/`, damit sie zu einem Bind-Mount auf dem Host passt (Core: 2001) |
| `PK95_CORE_MODE`, `PK95_CORE_URL`, `PK95_CORE_TOKEN` | leer | Setzt nur Core: API nur mit Core-Token, keine eigene Anmeldung |

Für `deploy/install.sh` (ohne Container): `PK95PROXY_TAKEOVER=1` übernimmt einen Caddy mit eigener Konfiguration,
`PK95PROXY_GO` legt die Go-Version für den Bau fest (Standard: neueste), `PK95PROXY_UPDATE_DEPS=1` aktualisiert vorher
die Go-Bibliotheken.

## Dokumentation

| Thema | Datei |
|---|---|
| Host-Arten, Standardseite, Fehlerseiten, Wartung, HTTP-Versionen, BSI TR-02102-2, Sicherheits-Header | [docs/hosts.md](docs/hosts.md) |
| Zugriffslisten und Login-Seite | [docs/access-lists.md](docs/access-lists.md) |
| Häufige Angriffe, Länder, Blocklisten, automatische IP-Sperre | [docs/security.md](docs/security.md) |
| Web Application Firewall mit API | [docs/waf.md](docs/waf.md) |
| Zertifikate, Let's Encrypt für andere Anwendungen, Abholen per `scp` | [docs/certificates.md](docs/certificates.md) |
| Streams (TCP/UDP) | [docs/streams.md](docs/streams.md) |
| Health Checks, Benachrichtigungen, Updates | [docs/monitoring.md](docs/monitoring.md) |
| Statistik, Zugriffe, Statistik-API, Messwerte | [docs/statistics.md](docs/statistics.md) |
| Betrieb unter PK95 Core, Umzug in den Container, Umstellung auf 1.12.0 | [docs/core.md](docs/core.md) |
| Installation ohne Container, neben bestehenden Seiten, Umstieg von NPM, Umstellung auf 1.12.0 | [docs/installation.md](docs/installation.md) |
| Aufbau und Hinweise für Tests | [docs/development.md](docs/development.md) |

## Datenschutz

Die Datenbank enthält IP-Adressen, Pfade und User-Agents für die eingestellte Aufbewahrungszeit
(Standard 30 Tage), höchstens aber so viele, wie in die Obergrenze der Datenbank passen (`PK95PROXY_DB_MAX_GB`,
Standard 4 GB). Query-Strings werden nicht gespeichert, weil darin oft Tokens stehen. Das rohe
`access.log` enthält sie allerdings: Es wird bei 100 MB rotiert und höchstens 7 Tage aufbewahrt.

## Entwicklung

Go 1.26, ohne CGO. Tests (ohne `go vet`, siehe [docs/development.md](docs/development.md)):

```bash
GOFLAGS=-p=1 GOGC=50 go test -vet=off ./...
```

Image bauen (mit Caddy, Coraza und dem Core Rule Set):

```bash
docker build --build-arg VERSION=dev -t pk95-proxy:dev .
```

Die CI führt bei jedem Pull Request und Push auf `main` die Tests, den WAF-Test gegen den echten Caddy und die
Statistik-Messung aus. Ein Image mit `latest` entsteht nur aus einem Release-Tag `vX.Y.Z`.

Die [Demo](#demo) ohne Docker (wie `PK95_DEMO=1`, Anmeldung `demo` / `pk95-demo-2026`), und daraus die Screenshots
oben:

```bash
go run . demo -listen 127.0.0.1:8095
```

```bash
node tools/screenshots.mjs http://localhost:8095 docs/screenshots
```

Aufbau und Dateien: [docs/development.md](docs/development.md).

## Lizenz

PK95 Proxy ist freie Software unter der [GNU Affero General Public License, Version 3](LICENSE)
(AGPL-3.0-only), Copyright © 2026 Philipp Kuhlmann. Du darfst es nutzen, ändern und weitergeben. Gibst du es weiter
oder bietest du eine geänderte Version über ein Netzwerk an, gehört der Quellcode unter derselben Lizenz dazu.
Mitgelieferte Bibliotheken, Schriften und Daten behalten ihre eigenen Lizenzen.

## Fremde Daten

Alle Dateien liegen im Panel selbst, die Oberfläche lädt nichts von außen.

| Daten | Quelle | Lizenz |
|---|---|---|
| Karte (`web/world.json`, erzeugt mit `tools/gen_world.py`) | [Natural Earth](https://www.naturalearthdata.com) über `world-atlas` 2.0.2 | gemeinfrei, ISC |
| UI-Kit (`web/ui/`) aus PK95 Core v1.42.1: Alpine.js, Tailwind CSS, Heroicons, SimpleWebAuthn (Browser), Schrift Space Grotesk | PK95 Core | MIT; Space Grotesk: SIL OFL 1.1 |
| Länder-Erkennung (`geoip.mmdb`) | [DB-IP Country Lite](https://db-ip.com) | CC BY 4.0 |
