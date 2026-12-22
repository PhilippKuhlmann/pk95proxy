# Installation ohne Container (install.sh)

[Zurück zur Übersicht](../README.md)

Der zweite Weg ohne PK95 Core: Das Panel läuft direkt auf einem Debian-Server (oder in einem LXC) mit
systemd, Caddy kommt aus dem offiziellen Caddy-Paket. Empfohlen ist sonst der Container, siehe
[README → Eigenständig installieren](../README.md#eigenständig-installieren-ohne-core).

**Unterschiede zum Container:** keine Web Application Firewall (das Caddy-Paket hat kein WAF-Modul), dafür
Updates von Paketen, Caddy und Panel über die Seite *Updates* (siehe [Updates](monitoring.md#updates)).
Die Oberfläche läuft auf Port 8080 statt 8090.

## Erste Installation

Voraussetzungen: Debian mit systemd, als root, Port 80 und 443 frei, dazu `git`, `curl` und Go. Die
Installation holt die neueste Go-Version selbst (`GOTOOLCHAIN`), ein Go aus dem Debian-Paket reicht als Start.

1. Caddy aus dem offiziellen Paket installieren, siehe [Caddy → Install](https://caddyserver.com/docs/install#debian-ubuntu-raspbian).
2. Das Repository nach `/root/reverseproxy` klonen. Aus diesem Ordner baut der Agent später auch die
   Panel-Updates:
   ```bash
   git clone https://github.com/PhilippKuhlmann/pk95proxy.git /root/reverseproxy
   ```
3. Installieren. Laufen auf dem Server schon eigene Seiten, bricht das Skript ohne Änderung ab, siehe
   [Installation neben bestehenden Seiten](#installation-neben-bestehenden-seiten):
   ```bash
   cd /root/reverseproxy && sh deploy/install.sh
   ```
4. Die Oberfläche öffnen: `http://192.0.2.10:8080` (Adresse des Servers), Benutzer `admin`.
   Das Startpasswort steht in `/var/lib/pk95proxy/initial-admin-password`. Die Datei verschwindet, sobald
   das Passwort unter *Einstellungen* geändert wurde.

Port 8080 nur im LAN freigeben, die Oberfläche läuft über HTTP. Von außen per SSH-Tunnel:
`ssh -L 8080:127.0.0.1:8080 root@server`.

## Betrieb

```bash
sh deploy/install.sh
```

```bash
GOFLAGS=-p=1 GOGC=50 go test -vet=off ./...
```

```bash
journalctl -u caddy -u pk95proxy -f
```

Die Installation baut und prüft das Programm im Speicherkäfig und aktualisiert die Dienste, Daten bleiben erhalten.
Caddy wird dabei nicht neu gestartet. `go vet` ist abgeschaltet, weil es die SQLite-Bibliothek mitprüft und dabei bei
1 GB RAM vom OOM-Killer beendet wird.

**Sicherung:** `/var/lib/pk95proxy` enthält alles außer den Zertifikaten. Die liegen in
`/var/lib/caddy/.local/share/caddy` und lassen sich neu ausstellen.

## Umstellung auf 1.12.0

Bis 1.11 hieß das Programm technisch `proxypanel`. `sh deploy/install.sh` stellt eine solche Installation beim
nächsten Update um (`deploy/migrate-name.sh`), nach dem erfolgreichen Bau:

- **Dienste:** `proxypanel*.service`, `.path` und `.timer` werden angehalten, abgeschaltet und durch `pk95proxy*`
  ersetzt. Caddy läuft durch, die Hosts bleiben erreichbar.
- **Benutzer und Gruppen:** `proxypanel` und `proxypanel-certs` heißen danach `pk95proxy` und `pk95proxy-certs`,
  mit denselben IDs. Alle Dateirechte passen weiter.
- **Verzeichnisse:** `/var/lib/proxypanel` und `/var/lib/proxypanel-agent` werden umbenannt und bleiben als
  Verweis auf die neuen bestehen. Skripte, die Zertifikate unter `/var/lib/proxypanel/acme-export` abholen,
  funktionieren so weiter, sollten aber auf `/var/lib/pk95proxy/acme-export` umgestellt werden.
- **Datenbank:** Das Panel benennt `proxypanel.db` beim Start in `pk95proxy.db` um.
- **Sperren:** Ländersperre, IP-Sperre und Blocklisten laden danach neu und ersetzen die alten nftables-Tabellen
  im selben Schritt, ohne Lücke.
- **Variablen:** `PROXYPANEL_TAKEOVER`, `PROXYPANEL_GO` und `PROXYPANEL_UPDATE_DEPS` gelten weiter.
- **Journal:** Einträge vor der Umstellung stehen unter `journalctl -u proxypanel`.

Liegen `/var/lib/proxypanel` und `/var/lib/pk95proxy` beide als echte Verzeichnisse vor, bricht die Umstellung ab,
ohne etwas zu verschieben. Ein zweiter Lauf von `install.sh` setzt eine abgebrochene Umstellung fort.

## Installation neben bestehenden Seiten

Das Panel überträgt beim Start seine Konfiguration an Caddy und ersetzt damit alles, was dort läuft.
`deploy/install.sh` prüft das vorab und bricht ohne Änderung ab, wenn auf dem Server bereits eigene Seiten
laufen. Bei einem Caddy mit eigener Konfiguration gibt `PK95PROXY_TAKEOVER=1` die Übernahme frei. Bei
nginx, Apache, Docker auf Port 80/443 oder abgeschalteter Caddy-Verwaltung hilft das nicht, diese Dienste
müssen vorher umziehen. Updates eines schon umgestellten Servers prüft das Skript nicht erneut.

Vor der Übernahme:

1. Das Caddyfile durchsehen. Das Panel leitet nur weiter, es liefert keine Dateien aus. Seiten mit
   `file_server` oder `php_fastcgi` brauchen vorher einen eigenen Dienst auf einem lokalen Port.
2. Port 8080 von außen sperren, die Oberfläche läuft nur über HTTP. Zugriff dann per SSH-Tunnel:
   `ssh -L 8080:127.0.0.1:8080 root@server`.

Übernahme:

```bash
PK95PROXY_TAKEOVER=1 sh deploy/install.sh
```

Die bisherigen Seiten fallen aus, sobald das Panel startet, und kommen zurück, wenn sie als Host eingetragen
sind. Die Zertifikate bleiben im Speicher von Caddy, ein neuer Host mit derselben Domain nutzt sie weiter.
Das Skript sichert die alte Konfiguration vorher unter `/var/backups/pk95proxy-takeover-*`.

Rückweg (das Panel zuerst stoppen, sonst überträgt es seine Konfiguration erneut):

```bash
systemctl disable --now pk95proxy.service pk95proxy-update.timer
```

```bash
rm /etc/systemd/system/caddy.service.d/override.conf && systemctl daemon-reload && systemctl restart caddy
```

Das stellt den Stand aus `/etc/caddy/Caddyfile` wieder her. War die Konfiguration nur über die API gesetzt,
liegt sie in der Sicherung als `caddy-live.json`.

## Umstieg von NPM

Erprobter Ablauf für den Wechsel von Nginx Proxy Manager. Die Adressen sind Beispiele: PK95 Proxy auf
`192.0.2.10`, NPM auf `192.0.2.20`, Router `192.0.2.1`. Der Rückweg bleibt offen, solange NPM läuft:
Router-Weiterleitungen und DNS-Umschreibungen (etwa in AdGuard) wieder auf `192.0.2.20` stellen.

1. Hosts **deaktiviert** anlegen. Deaktivierte Hosts fehlen in der Caddy-Konfiguration, es werden
   also keine Zertifikate angefragt. Das schützt vor dem Rate-Limit von Let's Encrypt.
2. In Home Assistant `192.0.2.10` zusätzlich unter `trusted_proxies` eintragen, sonst antwortet es
   mit `400`. Andere Dienste können die NPM-Adresse ebenfalls hinterlegt haben.
3. Am Router Port 80/TCP und 443/TCP auf `192.0.2.10` stellen, für HTTP/3 optional auch 443/UDP.
4. Erst einen Host aktivieren und das Zertifikat prüfen, dann die übrigen.
5. Im internen DNS (etwa AdGuard) die Umschreibungen auf `192.0.2.10` stellen. Vorher laufen interne
   Zugriffe weiter über NPM und fehlen in der Statistik.
6. NPM erst nach einigen Tagen ohne Probleme abschalten und danach seine Adresse aus den
   `trusted_proxies` von Home Assistant entfernen.

Hinter Cloudflare oder einem anderen vorgeschalteten Proxy dessen IP-Bereiche unter *Einstellungen →
Vertrauenswürdige Proxys* eintragen. Sonst erscheint in der Statistik die IP des Proxys. Sitzen mehrere Proxys
hintereinander, gehören alle in die Liste: Als Besucher gilt der hinterste Eintrag in X-Forwarded-For, der kein
eingetragener Proxy ist. Was davor steht, kann der Besucher selbst setzen und zählt nicht. Geräte, die
den Router statt des internen DNS nutzen, kommen über die öffentliche IP (Hairpin-NAT) und erscheinen
mit der Adresse des Routers, hier `192.0.2.1`.

## Funktionsumfang

**Enthalten:** Proxy-Hosts mit mehreren Domains, HTTP/HTTPS-Ziele (auch selbstsigniert), WebSockets,
HSTS, Zertifikatsstatus, Health Checks, Benachrichtigungen, Zugriffslisten, Standardseite, Länderkarte, Länder sperren oder freigeben, automatische IP-Sperre, Sicherheits-Header, Updates, Statistik über 1 Std. bis
30 Tage, Live-Zugriffslog mit Filtern, Länder-Erkennung, Bot-Erkennung.

**Nicht enthalten (anders als NPM):** Custom Locations,
eigene Nginx-Konfiguration, Wildcard-Zertifikate (DNS-Verfahren), mehrere Benutzer.
