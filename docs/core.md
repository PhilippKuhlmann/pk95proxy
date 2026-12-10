# Betrieb unter PK95 Core

[Zurück zur Übersicht](../README.md)

Statt mit `deploy/install.sh` läuft das Panel auch als Container `ghcr.io/philippkuhlmann/pk95-proxy`, den
[PK95 Core](https://github.com/PhilippKuhlmann/pk95core) im selben LXC startet (Katalog `proxy`):

- **Ein Container für alles.** `proxypanel container` ersetzt systemd: Er startet Caddy, Panel, Streams,
  Anmelde- und Exportdienst mit denselben Benutzern wie die Units, startet sie nach einem Absturz neu, führt
  die Aufträge an den Agenten aus (Path-Units) und lädt die Länder-Datenbank monatlich (Timer).
- **Host-Netz mit `NET_ADMIN`/`NET_RAW`.** Caddy belegt 80/443 des LXC, Ländersperre, IP-Sperre und Blocklisten
  sind nftables-Tabellen im Netz des LXC. Das funktioniert im unprivilegierten LXC mit `nesting=1`.
- **Panel auf Port 8090** (8080 belegt Core). Im Core-Modus gibt es keine eigene Oberfläche und kein Login:
  `/api/*` nimmt nur den Token von Core an, die Seiten rendert Core.
- **Core-Token nur für das Panel (seit 1.10.1).** `PK95_CORE_URL` und `PK95_CORE_TOKEN` erbt nur das Panel.
  Agent, Streams, Anmelde- und Exportdienst bekommen sie nicht, Caddy bekommt keine `PK95_`- und
  `PROXYPANEL_`-Variablen. Bis 1.10.0 startete Caddy mit `--environ` und schrieb so seine ganze Umgebung samt
  Token ins Container-Log. Wer 1.0.0 bis 1.10.0 betrieben hat, sollte das Token in Core neu erzeugen.
- **Benachrichtigungen und Updates** übernimmt Core. Ausfälle, neue Zertifikate, Schwachstellen und Läufe gehen
  als Ereignisse an Core (`host.down`, `host.up`, `certificate.issued`, `vulnerability.found`, `update.*`).
  Pakete, Caddy und Panel kommen mit dem Image, der Agent führt nur noch Ländersperre und GeoIP aus.
- **Volumes:** `/var/lib/proxypanel` (Datenbank, Konfiguration), `/var/lib/caddy` (Zertifikate),
  `/var/lib/proxypanel-agent` (Agent) und `/var/log/caddy` (Access-Log).
- **Versionen:** `latest` entsteht nur aus einem Release-Tag `vX.Y.Z` und trägt dann die Version `X.Y.Z`
  (auch als Tags `X.Y.Z` und `X.Y`). Jeder Push auf `main` baut nur `main` und `sha-…` mit der Version `main`.
  Diese Version steht im Label `org.opencontainers.image.version` und in `/core/manifest`, daraus zeigt
  Core „installiert x → neu y“. Ein lokaler Bau ohne `--build-arg VERSION=…` meldet `dev`.

## Umzug einer bestehenden Installation in den Container

`proxypanel export` packt auf dem alten System (Installation mit `deploy/install.sh`) alles in ein Archiv.
`proxypanel import` spielt es im Image auf die Volumes von Core ein. Hosts, Zugriffslisten, Statistik,
Einstellungen und alle Zertifikate samt ACME-Konto ziehen mit um. Es muss nichts neu ausgestellt werden.

- **Export im laufenden Betrieb:** Die Datenbank kommt per `VACUUM INTO` als in sich stimmiger
  Schnappschuss, Panel und Caddy laufen weiter. Was danach auf dem alten System geändert oder gezählt wird,
  fehlt im neuen.
- **Nicht im Archiv:**
  - `caddy.json`: Das Panel erzeugt sie beim Start aus der Datenbank neu, Panel-Port 8080, systemd-Pfade
    und Ähnliches fallen damit weg.
  - `acme-export/`: Der Exportdienst baut es aus Caddys Speicher neu auf.
  - `tmp/`, das Startpasswort, Caddys `locks/`, der Agent-Zustand und das Access-Log.
- **Import:**
  - **Prüfen:** Er öffnet die Datenbank wie das Panel beim Start, mit allen Migrationen und
    `integrity_check`, und ersetzt erst danach. Ohne `-force` bricht er ab, wenn schon eine Datenbank da
    ist. Mit `-force` ersetzt er das Datenverzeichnis und Caddys Speicher komplett.
  - **Besitzer:** setzt er nach Namen über `/etc/passwd` und `/etc/group` des Images, unabhängig von den
    IDs des alten Systems. Die Rechte entsprechen `deploy/install.sh`, inklusive `caddy/certs` (Gruppe
    `caddy`) und `acme-export` (Gruppe `proxypanel-certs`).
  - **Bereinigen:** Anmeldungen am alten Panel und die Position im alten Access-Log löscht er. Benutzer und
    Passwort bleiben, stören im Core-Modus aber nicht, weil es dort kein Login gibt.
- **Bericht vor und nach dem Umzug:**
  - **Abgeschaltet:** Hosts mit Ziel `127.0.0.1:8080` oder `localhost:8080` (das alte Panel). Im Host-Netz
    des Containers läge dort PK95 Core, ein öffentlicher Host würde dessen Anmeldung freigeben.
  - **Nur aufgelistet:** Andere Hosts und Streams mit Ziel auf dem alten Rechner (Loopback oder eine seiner
    Adressen).
  - **Hinweis zu Zertifikaten:** Zertifikate für andere Anwendungen werden genannt, weil Skripte nach
    `deploy/fetch-cert.example.sh` sie per SSH vom alten Rechner holen. Im Container liegen sie im Volume
    unter `acme-export/`.

Ablauf:

1. Den Proxy in Core installieren und wieder stoppen. Die Volumes existieren dann.
2. Auf dem alten System den aktuellen Stand bauen. Das ersetzt nichts, die laufende Installation bleibt
   unverändert:
   ```bash
   cd /root/reverseproxy && git pull && go build -o /root/proxypanel-migrate .
   ```
3. Archiv erstellen. Der Bericht erscheint sofort:
   ```bash
   /root/proxypanel-migrate export -o /root/pk95-proxy-export.tar.gz
   ```
   Das Archiv enthält private Schlüssel und ist nur für root lesbar.
4. Archiv nach `/root/` des Core-LXC kopieren, zum Beispiel mit `scp`, und dort einspielen:
   ```bash
   docker run --rm -i --network none --entrypoint /usr/local/bin/proxypanel \
     -v pk95-proxy-data:/var/lib/proxypanel -v pk95-proxy-caddy:/var/lib/caddy \
     ghcr.io/philippkuhlmann/pk95-proxy:latest import -force - < /root/pk95-proxy-export.tar.gz
   ```
   Mit `import -check` statt `import -force` wird nur geprüft und berichtet.
5. Den Proxy in Core starten. Hosts, Zertifikate und Statistik prüfen. Danach im Router 80/443 auf das neue
   System umstellen und auf dem alten die Dienste stoppen
   (`systemctl disable --now caddy proxypanel proxypanel-auth proxypanel-streams proxypanel-certexport`
   sowie die Timer `proxypanel-*.timer` und die Path-Units `proxypanel-*.path`). Das alte System bleibt als
   Rückweg liegen.
