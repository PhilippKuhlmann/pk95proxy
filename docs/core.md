# Betrieb unter PK95 Core

[Zurück zur Übersicht](../README.md)

Statt mit `deploy/install.sh` läuft das Panel auch als Container `ghcr.io/philippkuhlmann/pk95-proxy`, den
[PK95 Core](https://github.com/PhilippKuhlmann/pk95core) im selben LXC startet (Katalog `proxy`):

- **Ein Container für alles.** `pk95proxy container` ersetzt systemd: Er startet Caddy, Panel, Streams,
  Anmelde- und Exportdienst mit denselben Benutzern wie die Units, startet sie nach einem Absturz neu, führt
  die Aufträge an den Agenten aus (Path-Units) und lädt die Länder-Datenbank monatlich (Timer).
- **Host-Netz mit `NET_ADMIN`/`NET_RAW`.** Caddy belegt 80/443 des LXC, Ländersperre, IP-Sperre und Blocklisten
  sind nftables-Tabellen im Netz des LXC. Das funktioniert im unprivilegierten LXC mit `nesting=1`.
- **Panel auf Port 8090** (8080 belegt Core). Im Core-Modus gibt es keine eigene Oberfläche und kein Login:
  `/api/*` nimmt nur den Token von Core an, die Seiten rendert Core.
- **Core-Token nur für das Panel (seit 1.10.1).** `PK95_CORE_URL` und `PK95_CORE_TOKEN` erbt nur das Panel.
  Agent, Streams, Anmelde- und Exportdienst bekommen sie nicht, Caddy bekommt keine `PK95_`- und
  `PK95PROXY_`-Variablen. Bis 1.10.0 startete Caddy mit `--environ` und schrieb so seine ganze Umgebung samt
  Token ins Container-Log. Wer 1.0.0 bis 1.10.0 betrieben hat, sollte das Token in Core neu erzeugen.
- **Benachrichtigungen und Updates** übernimmt Core. Ausfälle, neue Zertifikate, Schwachstellen und Läufe gehen
  als Ereignisse an Core (`host.down`, `host.up`, `certificate.issued`, `vulnerability.found`, `update.*`).
  Pakete, Caddy und Panel kommen mit dem Image, der Agent führt nur noch Ländersperre und GeoIP aus.
- **Volumes:** `/var/lib/pk95proxy` (Datenbank, Konfiguration), `/var/lib/caddy` (Zertifikate),
  `/var/lib/pk95proxy-agent` (Agent) und `/var/log/caddy` (Access-Log).
- **Versionen:** `latest` entsteht nur aus einem Release-Tag `vX.Y.Z` und trägt dann die Version `X.Y.Z`
  (auch als Tags `X.Y.Z` und `X.Y`). Jeder Push auf `main` baut nur `main` und `sha-…` mit der Version `main`.
  Diese Version steht im Label `org.opencontainers.image.version` und in `/core/manifest`, daraus zeigt
  Core „installiert x → neu y“. Ein lokaler Bau ohne `--build-arg VERSION=…` meldet `dev`.

## Umstellung auf 1.12.0

Bis 1.11 hieß das Programm technisch `proxypanel`. Ein Image ab 1.12.0 läuft mit beiden Benennungen, ein Update
braucht keinen Eingriff:

| Bis 1.11 | Ab 1.12.0 |
|---|---|
| Volume-Ziel `/var/lib/proxypanel` | `/var/lib/pk95proxy` |
| Volume-Ziel `/var/lib/proxypanel-agent` | `/var/lib/pk95proxy-agent` |
| Bind-Mount-Ziel `/var/lib/proxypanel/acme-export` | `/var/lib/pk95proxy/acme-export` |
| `PROXYPANEL_LISTEN`, `PROXYPANEL_CERTS_GID` | `PK95PROXY_LISTEN`, `PK95PROXY_CERTS_GID` |
| Datenbank `proxypanel.db` | `pk95proxy.db` |
| nftables-Tabellen `proxypanel_geo`, `proxypanel_bans`, `proxypanel_blocklists` | `pk95proxy_geo`, `pk95proxy_bans`, `pk95proxy_blocklists` |
| Programm `/usr/local/bin/proxypanel` | `/usr/local/bin/pk95proxy` |

- **Verzeichnisse:** Liegt unter `/var/lib/pk95proxy` keine Datenbank und ist `/var/lib/proxypanel` eingebunden,
  arbeitet das Panel dort, auch bei einem leeren Volume. So stimmen die Pfade in `acme-export`, die Core über das
  Mount-Ziel in Host-Pfade umrechnet. `pk95proxy paths` zeigt, welche Verzeichnisse gelten.
- **Variablen:** Die neuen haben Vorrang, die früheren gelten, solange die neuen fehlen.
- **Datenbank:** Das Panel benennt `proxypanel.db` beim Start um, nach einem Checkpoint des WAL. Liegt schon eine
  `pk95proxy.db` daneben, bleibt die alte unberührt.
- **Sperren ohne Lücke:** Jedes neue Regelwerk löscht die Tabelle unter dem früheren Namen im selben `nft -f`,
  das nftables als Ganzes lädt. Der Zähler „verworfen“ beginnt dabei neu.
- **Anmeldungen bleiben:** Cookies unter den früheren Namen gelten weiter, für das Panel wie für Zugriffslisten.
- **Archive** von `proxypanel export` lassen sich mit `pk95proxy import` einspielen.
- **Katalog umstellen:** Volume-Ziele und Variablen in Core auf die neuen Namen ändern, dieselben Volumes behalten.
  Beim nächsten Start liegt die Datenbank unter dem neuen Ziel, die alten Pfade werden nicht mehr gebraucht.

`tools/upgrade-test.sh` prüft das in CI mit dem Image 1.11.1: Daten, Startpasswort, Anmeldung, Variablen.

## Umzug einer bestehenden Installation in den Container

`pk95proxy export` packt auf dem alten System (Installation mit `deploy/install.sh`) alles in ein Archiv.
`pk95proxy import` spielt es im Image auf die Volumes von Core ein. Hosts, Zugriffslisten, Statistik,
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
    `caddy`) und `acme-export` (Gruppe `pk95proxy-certs`).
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
   cd /root/reverseproxy && git pull && go build -o /root/pk95proxy-migrate .
   ```
3. Archiv erstellen. Der Bericht erscheint sofort:
   ```bash
   /root/pk95proxy-migrate export -o /root/pk95-proxy-export.tar.gz
   ```
   Das Archiv enthält private Schlüssel und ist nur für root lesbar.
4. Archiv nach `/root/` des Core-LXC kopieren, zum Beispiel mit `scp`, und dort einspielen:
   ```bash
   docker run --rm -i --network none --entrypoint /usr/local/bin/pk95proxy \
     -v pk95-proxy-data:/var/lib/pk95proxy -v pk95-proxy-caddy:/var/lib/caddy \
     ghcr.io/philippkuhlmann/pk95-proxy:latest import -force - < /root/pk95-proxy-export.tar.gz
   ```
   Mit `import -check` statt `import -force` wird nur geprüft und berichtet.
5. Den Proxy in Core starten. Hosts, Zertifikate und Statistik prüfen. Danach im Router 80/443 auf das neue
   System umstellen und auf dem alten die Dienste stoppen
   (`systemctl disable --now caddy pk95proxy pk95proxy-auth pk95proxy-streams pk95proxy-certexport`
   sowie die Timer `pk95proxy-*.timer` und die Path-Units `pk95proxy-*.path`). Das alte System bleibt als
   Rückweg liegen.
