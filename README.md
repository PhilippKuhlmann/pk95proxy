# PK95 Proxy

Technisch heißt das Projekt weiter `proxypanel`: Programm, Dienste, Benutzer, Pfade und das GitHub-Repo behalten diesen Namen.

Ersatz für Nginx Proxy Manager: [Caddy](https://caddyserver.com) als Reverse Proxy mit
automatischem TLS, dazu ein kleines Go-Programm für Host-Verwaltung, Live-Zugriffe und Statistik.

- Oberfläche: `http://192.168.10.95:8080`, Benutzer `admin`
- Startpasswort: `/var/lib/proxypanel/initial-admin-password` (die Datei verschwindet, sobald
  das Passwort unter *Einstellungen* geändert wurde)

## Umstieg von NPM

Durchgeführt am 6.11.2026. Der Rückweg bleibt offen, solange NPM läuft: Router-Weiterleitungen und
AdGuard-Umschreibungen wieder auf `192.168.10.254` stellen.

1. Hosts **deaktiviert** anlegen. Deaktivierte Hosts fehlen in der Caddy-Konfiguration, es werden
   also keine Zertifikate angefragt. Das schützt vor dem Rate-Limit von Let's Encrypt.
2. In Home Assistant `192.168.10.95` zusätzlich unter `trusted_proxies` eintragen, sonst antwortet es
   mit `400`. Andere Dienste können die NPM-Adresse ebenfalls hinterlegt haben.
3. Am Router Port 80/TCP und 443/TCP auf `192.168.10.95` stellen, für HTTP/3 optional auch 443/UDP.
4. Erst einen Host aktivieren und das Zertifikat prüfen, dann die übrigen.
5. In AdGuard die Umschreibungen auf `192.168.10.95` stellen. Vorher laufen interne Zugriffe weiter
   über NPM und fehlen in der Statistik.
6. NPM erst nach einigen Tagen ohne Probleme abschalten und danach seine Adresse aus den
   `trusted_proxies` von Home Assistant entfernen.

Hinter Cloudflare oder einem anderen vorgeschalteten Proxy dessen IP-Bereiche unter *Einstellungen →
Vertrauenswürdige Proxys* eintragen. Sonst erscheint in der Statistik die IP des Proxys. Geräte, die
den Router statt AdGuard als DNS nutzen, kommen über die öffentliche IP und erscheinen als
`192.168.10.1`.

## Installation neben bestehenden Seiten

Das Panel überträgt beim Start seine Konfiguration an Caddy und ersetzt damit alles, was dort läuft.
`deploy/install.sh` prüft das vorab und bricht ohne Änderung ab, wenn auf dem Server bereits eigene Seiten
laufen. Bei einem Caddy mit eigener Konfiguration gibt `PROXYPANEL_TAKEOVER=1` die Übernahme frei. Bei
nginx, Apache, Docker auf Port 80/443 oder abgeschalteter Caddy-Verwaltung hilft das nicht, diese Dienste
müssen vorher umziehen. Updates eines schon umgestellten Servers prüft das Skript nicht erneut.

Vor der Übernahme:

1. Das Caddyfile durchsehen. Das Panel leitet nur weiter, es liefert keine Dateien aus. Seiten mit
   `file_server` oder `php_fastcgi` brauchen vorher einen eigenen Dienst auf einem lokalen Port.
2. Port 8080 von außen sperren, die Oberfläche läuft nur über HTTP. Zugriff dann per SSH-Tunnel:
   `ssh -L 8080:127.0.0.1:8080 root@server`.

Übernahme:

```bash
PROXYPANEL_TAKEOVER=1 sh deploy/install.sh
```

Die bisherigen Seiten fallen aus, sobald das Panel startet, und kommen zurück, wenn sie als Host eingetragen
sind. Die Zertifikate bleiben im Speicher von Caddy, ein neuer Host mit derselben Domain nutzt sie weiter.
Das Skript sichert die alte Konfiguration vorher unter `/var/backups/proxypanel-takeover-*`.

Rückweg (das Panel zuerst stoppen, sonst überträgt es seine Konfiguration erneut):

```bash
systemctl disable --now proxypanel.service proxypanel-update.timer
```

```bash
rm /etc/systemd/system/caddy.service.d/override.conf && systemctl daemon-reload && systemctl restart caddy
```

Das stellt den Stand aus `/etc/caddy/Caddyfile` wieder her. War die Konfiguration nur über die API gesetzt,
liegt sie in der Sicherung als `caddy-live.json`.

## Funktionsumfang

**Enthalten:** Proxy-Hosts mit mehreren Domains, HTTP/HTTPS-Ziele (auch selbstsigniert), WebSockets,
HSTS, Zertifikatsstatus, Health Checks, Benachrichtigungen, Zugriffslisten, Standardseite, Länderkarte, Länder sperren oder freigeben, automatische IP-Sperre, Sicherheits-Header, Updates, Statistik über 1 Std. bis
30 Tage, Live-Zugriffslog mit Filtern, Länder-Erkennung, Bot-Erkennung.

**Nicht enthalten (anders als NPM):** Custom Locations,
eigene Nginx-Konfiguration, Wildcard-Zertifikate (DNS-Verfahren), mehrere Benutzer.

## Standardseite

**Standardseite** unter *Einstellungen → Standardseite*: die Antwort auf Port 80 und 443 für Namen und
IP-Adressen ohne Host. Zur Wahl stehen Fehlerseite 404, eigene HTML-Seite, Weiterleitung und Verbindung
schließen. Auf Port 443 zeigt der Browser zuerst eine Zertifikatswarnung, weil es für unbekannte Namen kein
gültiges Zertifikat geben kann. Das Ersatzzertifikat `proxypanel-default.internal` verrät dabei keine echte
Domain. Bei „Verbindung schließen“ scheitert der Handshake, solche Versuche fehlen dann in den Zugriffen.

## Health Checks

Das Panel prüft jedes aktive Ziel jede Minute direkt, nicht über Caddy. Diese Anfragen erscheinen also
nicht in der Statistik, wohl aber im Log des Dienstes (User-Agent `PK95-Proxy-Healthcheck/1`).

- **Erreichbar:** jede HTTP-Antwort unter 500, auch `302` oder `401`. Der Dienst antwortet dann, er
  verlangt nur etwas vom Client. Weiterleitungen werden nicht verfolgt.
- **Ausgefallen:** zwei Fehlschläge in Folge. Ein erster Fehlschlag wird nach 15 s wiederholt, bis dahin
  steht der Host auf „Unsicher“.
- **Verlauf:** Einzelprüfungen und Ereignisse bleiben 31 Tage gespeichert.

Geprüft wird die Strecke von diesem Container zum Ziel, also nicht, ob der Dienst aus dem Internet oder
hinter Caddy funktioniert.

## Benachrichtigungen

Einrichtung unter *Einstellungen → Benachrichtigungen*, für Telegram und E-Mail (SMTP).

- **Inhalt:** eine Nachricht bei jedem Ausfall und jeder Erholung, mit Grund, Dauer und allen aktuell
  ausgefallenen Hosts. Es gibt keine wiederholten Erinnerungen während eines Ausfalls.
- **Zeitverhalten:** Ein Ausfall wird nach etwa 40 bis 100 Sekunden gemeldet. Ereignisse innerhalb von
  rund 20 Sekunden landen in einer Sammelnachricht.
- **Warteschlange:** Scheitert der Versand, wird er mit wachsendem Abstand wiederholt (30 Sekunden bis
  15 Minuten), auch über Neustarts hinweg. Ereignisse von vor dem Einschalten eines Kanals werden nicht
  nachgeliefert.
- **Geheimnisse:** Bot-Token und SMTP-Passwort liegen in der Datenbank (`0600`, Benutzer `proxypanel`) und
  werden von der API nie zurückgegeben. Das Panel läuft über HTTP, beim Speichern gehen sie also
  unverschlüsselt durchs LAN.
- **Mailserver:** Das Zertifikat wird immer geprüft. Fehlt STARTTLS, bricht der Versand ab, statt
  unverschlüsselt weiterzumachen. Zugangsdaten gehen nie über eine unverschlüsselte Verbindung.

**Grenze:** Das Panel läuft selbst auf diesem Container. Ist er aus oder hat er kein Internet, kommt keine
Nachricht, im zweiten Fall erst danach. Dagegen hilft nur eine Überwachung von außen.

## Updates

Seite *Updates* im Panel: Versionen aller Komponenten, ausstehende Pakete, Verlauf und automatische Updates.

Das Panel läuft ohne Rechte. Updates führt der Root-Dienst `proxypanel-agent` aus, den das Panel nur über eine
Auftragsdatei aus einer festen Liste anstößt (`/var/lib/proxypanel-agent/request`). Inhalte aus diesem Verzeichnis gelten
als nicht vertrauenswürdig: Der Dienst liest sie ohne Symlinks und führt sie nie als Befehl aus. Ein kompromittiertes
Panel kann so Updates oder die Ländersperre auslösen, aber keine eigenen Befehle als Root starten.

| Komponente | Quelle | Absicherung |
|---|---|---|
| Debian-Pakete | apt | Sicherheitsupdates laut Herkunft `*-Security`, Konfigurationen bleiben erhalten |
| Caddy | offizielles Caddy-Paket | Prüft nach dem Update Dienst und Port 443, sonst Rückfall auf die alte Version |
| PK95 Proxy | Neubau aus `/root/reverseproxy` mit neuestem Go und aktuellen Bibliotheken | Tests müssen bestehen, Bau im Speicherkäfig (800 MB), Rückfall bei Startfehlern |
| Länder-Datenbank | DB-IP, monatlich | |

**Automatik:** jede Nacht zwischen 3:30 und 4:00 Uhr (`proxypanel-update.timer`). Vorgabe: Sicherheitsupdates, Caddy und
Panel-Neubau, einzeln abschaltbar. Automatische und fehlgeschlagene Läufe werden über die Benachrichtigungen gemeldet.
Nur der Fall „Caddy startet nicht“ fällt automatisch zurück, andere Pakete lassen sich nicht zuverlässig zurückrollen.

**Aktuelle Versionen (seit 1.7.1):** Das Panel stößt die Komponentenprüfung bei jedem Start an, auch nach einem neuen
Image unter Core, und erneuert sie, sobald sie älter als 24 Stunden ist oder nicht zur laufenden Version passt (stündlich
geprüft). Die Zeile „PK95 Proxy“ bzw. „Go (PK95 Proxy)“ zeigt immer die laufende Binary, nie einen gespeicherten Stand.
„Zuletzt geprüft“ und die übrigen Komponenten stammen aus der letzten Prüfung.
Der Kernel kommt vom Proxmox-Host und muss dort aktualisiert werden.

**Schwachstellen:** Das Panel gleicht täglich seine Go-Version und Bibliotheken mit [OSV](https://osv.dev) ab (übertragen
werden nur Modulnamen und Versionen). Gezählt wird nur, was ein wirklich eingebundenes Paket betrifft (`deps.txt`).

## Download und Upload

Die *Übersicht* zeigt die Datenmenge aus Sicht der Besucher: **Download** sind die von Caddy ausgelieferten Daten,
**Upload** die an Caddy gesendeten. Beide Diagramme haben eine eigene Skala, weil sich die Werte oft um ein Vielfaches
unterscheiden. Gezählt werden nur Inhalte ohne Header und TLS, auch Zugriffe aus dem LAN. Der Wert passt deshalb nicht zur
Anzeige des Routers.

## Host-Arten

Unter *Hosts* legst du pro Domain fest, was passiert:

- **Reverse Proxy:** leitet an einen Dienst weiter.
- **Weiterleitung:** schickt Besucher mit 301, 302, 307 oder 308 zu einer anderen Adresse, auf Wunsch mit Pfad und Abfrage.
- **404-Host:** belegt die Domain mit gültigem Zertifikat und antwortet immer mit 404.
- **Statusseite:** zeigt öffentlich, welche der ausgewählten Dienste laufen.

Eine Statusseite ist eine statische Datei, die das Panel jede Minute neu erzeugt und Caddy direkt ausliefert. Das Panel
bleibt so aus dem Internet unerreichbar. Die Seite enthält nur Domains, Zustände, Verfügbarkeit und Zeitpunkte, keine
Ziele, internen Adressen oder Fehlertexte. Fällt das Panel aus, bleibt der letzte Stand stehen, das zeigt der Zeitstempel.

## Fehlerseiten

Auf der Seite *Fehlerseiten* stellst du ein, was Besucher im Browser sehen, wenn Caddy selbst einen Fehler meldet.
Es gibt vier Gruppen: nicht erreichbar (502, 503, 504), kein Zugriff (401, 403), nicht gefunden (404) und sonstige Fehler. Pro
Gruppe gibt es Titel und Text oder eine eigene HTML-Seite, in der `{{code}}` für den Status steht.

- **Nur für Browser:** Eine Seite bekommt nur, wer HTML annimmt. Apps und APIs erhalten den Status ohne Inhalt.
- **Fehler der Anwendung bleiben:** Sendet ein Dienst selbst eine 500 oder 503, wird sie unverändert durchgereicht.
- **Gilt für alle Hosts:** Eigene Seiten pro Host gibt es nicht.
- **Standardseite:** Unbekannte Domains zeigen die 404-Seite nur, wenn als Standardseite „Fehlerseite 404“ gewählt ist.

## HTTP-Versionen und Verschlüsselung

**HTTP/1.1, HTTP/2 und HTTP/3** liefert Caddy ohne Zusatzmodul. HTTP/3 läuft über QUIC auf **UDP-Port 443**. Der Router muss diesen Port
also zusätzlich zu TCP 443 weiterleiten, sonst fallen Clients still auf HTTP/2 zurück. Die Übersicht zeigt, welche Versionen genutzt
werden. 0-RTT ist bei HTTP/3 abgeschaltet, weil solche Daten wiederholt eingespielt werden können.

Pro Host unter *Hosts → Bearbeiten → Verschlüsselung*:

- **HTTPS erzwingen (Vorgabe):** Port 80 leitet auf HTTPS weiter. Abgeschaltet ist der Dienst auch unverschlüsselt erreichbar, das geht nicht
  zusammen mit HSTS oder einer Zugriffsliste mit Benutzern.
- **HSTS:** Browser merken sich ein Jahr lang, nur noch HTTPS zu verwenden.
- **TLS-Mindestversion:** 1.2 oder 1.3. HTTP/3 nutzt immer TLS 1.3.
- **An BSI TR-02102-2 (2026-01) ausrichten:** siehe unten.

Hat ein Host eigene TLS-Regeln, muss der Name im TLS-Handshake zum Host passen, sonst gibt es 421. So lassen sich die Regeln nicht über die
Verbindung eines anderen Hosts umgehen. Anfragen ohne passenden Namen (SNI) an solche Hosts sind damit nicht möglich.

### BSI TR-02102-2

Die Option setzt die Empfehlungen der Fassung 2026-01 um, soweit Caddy sie zulässt. Die Grundlage ist `crypto/tls` aus Go.

| Bereich | Umsetzung | Richtlinie |
|---|---|---|
| Versionen | TLS 1.2 und 1.3, auf Wunsch nur 1.3 | TLS 1.3 bevorzugt, TLS 1.2 bis 2031, ältere nicht |
| Cipher-Suiten TLS 1.2 | ECDHE mit AES-GCM | Tabelle 3. CBC nur mit Encrypt-then-MAC, das Go nicht kann, darum nicht aktiviert |
| Schlüsseleinigung | secp256r1, secp384r1, secp521r1 | Tabellen 6 und 10. Brainpool wird bevorzugt, secp ist zulässig, wenn es nicht verfügbar ist |
| 0-RTT | Abgeschaltet | Abschnitt 3.4.1 |
| Kompression, Heartbeat | Gibt es in Go nicht | Abschnitte 3.3.4.3 und 3.3.4.6 |

**Das erfüllt die Option nicht vollständig:**

- **ChaCha20 in TLS 1.3:** Go lässt sich die Cipher-Suiten von TLS 1.3 nicht vorschreiben, `TLS_CHACHA20_POLY1305_SHA256` bleibt verfügbar. Sie steht
  nicht in Tabelle 13. Clients mit AES-Hardware bekommen AES, die Suite bleibt aber wählbar. Für eine förmliche Konformität reicht das nicht.
- **Zertifikat:** Die Richtlinie verlangt bei RSA mindestens 3000 Bit und rät von PKCS #1 v1.5 ab. Let's Encrypt liefert hier ECDSA mit P-256, das passt. Ein eigenes RSA-Zertifikat musst du selbst prüfen.
- **Strecke zum Ziel:** Die Option gilt zwischen Besucher und Proxy, nicht zwischen Proxy und Dienst. Auch Abschnitt 4 (Schlüsselspeicherung, Zufallszahlen) deckt sie nicht ab.

**Nachteil:** Mit der Option entfällt X25519MLKEM768, die quantensichere Schlüsseleinigung, die aktuelle Browser sonst nutzen. Das BSI empfiehlt
X25519 und dieses Verfahren nicht und will erst SecP256r1MLKEM768 aufnehmen, sobald der RFC vorliegt. Klassische Verfahren allein empfiehlt es nur bis Ende 2031.
Ohne Vorgabe, die Option einzuhalten, ist die Standardeinstellung gegen spätere Entschlüsselung daher besser geschützt.

## Zugriffslisten

Die Seite *Zugriffslisten* legt wiederverwendbare Regeln an, die du unter *Hosts → Bearbeiten → Zugriff* einem Reverse Proxy oder einer
Statusseite zuweist. Eine Liste enthält Benutzer mit Passwort (bcrypt), erlaubte und gesperrte IP-Adressen.

| Art | Erlaubte Adresse | Andere Adresse |
|---|---|---|
| **Beides nötig** | Login-Seite | Kein Zugriff, auch kein Login |
| **Eine Bedingung genügt** | Direkt durch | Login-Seite |

Gesperrte Adressen kommen nie durch. Stehen keine erlaubten Adressen in einer „Beides nötig“-Liste, reicht die Anmeldung von überall. Die
Wartungsseite gilt vor der Anmeldung, bei reinen IP-Listen danach.

**Die Liste „Intern“** ist von Anfang an da und lässt sich nicht löschen. Sie legt fest, was überall als intern gilt: für Hosts mit dieser Liste, für Streams mit „Nur intern“, für die Wartungs-Ausnahme und die automatische IP-Sperre, die diese Netze nie sperrt. Sie enthält nur Netze, keine Benutzer. Ein Host ohne Liste ist öffentlich. Andere Adressen erhalten eine
403. Die Zertifikatsprüfung von Let's Encrypt ist davon nicht betroffen, interne Hosts bekommen also trotzdem ein gültiges Zertifikat. Der Name steht dann aber in den öffentlichen Zertifikatslogs und im öffentlichen DNS.

Geräte, die den Router statt AdGuard als DNS nutzen, kommen per Hairpin-NAT als `192.168.10.1` an und zählen damit als intern.

**Listen ohne Benutzer** prüft Caddy selbst, ohne Anmeldedienst und ohne Login-Seite. Sie laufen also auch, wenn der Dienst ausfällt, und vertragen sich mit HTTP ohne HTTPS-Zwang.

- **Login-Seite statt Dialog:** Ein eigener Dienst `proxypanel-auth` zeigt sie. Er lauscht nur auf `127.0.0.1:8081` und hat keine
  Verwaltungsfunktionen, das Panel bleibt aus dem Internet unerreichbar. Abmelden geht unter `/.proxypanel-auth/logout` auf dem jeweiligen Host.
- **Sitzungen:** Signiertes Cookie (HMAC-SHA-256) mit `HttpOnly`, `Secure` und `SameSite=Lax`, gültig für genau diesen Host und einstellbar von einer Stunde bis 30 Tage.
  Ein neues Passwort oder das Löschen des Benutzers beendet die Sitzung, Abmelden löscht nur das Cookie im Browser. Das Cookie wird nicht an den Dienst weitergegeben.
- **Schutz:** Nach 8 Fehlversuchen ist die Adresse 15 Minuten gesperrt, Fehlversuche zählen auch für die automatische IP-Sperre.
  Fällt der Dienst aus, antworten geschützte Hosts mit 502, sie stehen also nie offen.
- **Grenzen:** Apps und Schnittstellen können sich nicht auf einer Webseite anmelden, sie brauchen „Eine Bedingung genügt“ mit erlaubter Adresse. Eine Liste
  verlangt HTTPS und lässt sich nicht mit dem einfachen Passwortschutz kombinieren. Der Dienst selbst erfährt nicht, wer angemeldet ist, und jeder Host verlangt eine eigene Anmeldung.

## Häufige Angriffe blockieren

Im Host unter *Zugriff* schaltest du pro Reverse Proxy die Regeln von „Block Common Exploits“ aus Nginx Proxy Manager an. Ab Werk ist das aus. Treffer bekommen 403 über die normale Fehlerseite, noch vor Zugriffsliste und Wartung.

- **Abfrage:** SQL-Injection, Datei-Injection, Angriffsmuster wie `proc/self/environ` und die Spam-Wörter aus NPM. Anders als in NPM gelten die SQL- und Skript-Regeln unabhängig von Groß- und Kleinschreibung, sonst käme `UNION SELECT` durch.
- **User-Agent:** die Liste aus NPM, etwa `libwww-perl` und `Indy Library`.
- **Pfad, zusätzlich zu NPM:** `/.git`, `/.env` samt Varianten wie `/.env.local` und `/wp-config.php` samt Sicherungen wie `/wp-config.php.bak`. `/repo.git` eines Git-Servers bleibt erlaubt, `.gitignore` und `.github` ebenso.
- **Fehlalarme:** Die NPM-Regeln treffen auch unkodierte Adressen wie `?redirect=http://…` und Suchanfragen mit einem der Spam-Wörter. Antwortet eine Anwendung plötzlich mit 403, schalte den Filter für diesen Host ab.
- **Grenzen:** Das ist kein WAF, sondern ein Filter gegen plumpe Massenscans. Kodierte Angriffe kommen durch, er ersetzt also keine Updates der Anwendungen.

## Wartung

Ein Reverse Proxy lässt sich mit dem Baustellen-Hütchen in der Host-Liste oder unter *Hosts → Bearbeiten → Wartung* auf Wartung
setzen. Besucher sehen dann sofort die Wartungsseite, das Ziel wird nicht mehr angesprochen.

- **Seite:** Titel, Text und eigenes HTML stehen auf der Seite *Fehlerseiten*, pro Host lässt sich der Text ersetzen. Die Seite lädt
  sich alle 30 Sekunden selbst neu, Browser kommen also von allein zurück. Apps und APIs bekommen nur den Status.
- **Status 503 mit `Retry-After`:** Suchmaschinen und Clients wissen so, dass es nur vorübergehend ist.
- **Intern erreichbar:** Optional bleibt der Dienst aus den internen Netzen normal erreichbar, zum Testen während der Wartung. Ist das
  aktiv, siehst du die Wartungsseite aus deinem LAN nicht.
- **Überwachung:** Während der Wartung gibt es keine Health Checks, keine Ausfallmeldungen und keine Verfügbarkeitswerte. Die Statusseite zeigt
  „Wartung“. Nach dem Ende startet sofort eine neue Prüfung.
- **IP-Regeln bleiben:** Ein Host mit der Liste „Intern“ zeigt Fremden weiter die 403, nicht die Wartungsseite.

## Zertifikate

Die Seite *Zertifikate* zeigt pro Domain, was Besucher tatsächlich bekommen, und ermittelt das per TLS-Handshake. Eigene
Zertifikate (PEM, auch Wildcard) gelten automatisch für alle passenden Domains. Für solche Domains holt Caddy keines.

### Let's Encrypt für andere Anwendungen

Unter *Zertifikate → Let's Encrypt für andere Anwendungen* legst du Zertifikate für beliebige Domains an, auch ohne passenden Host, und lädst
`fullchain.pem` und `privkey.pem` herunter. Caddy holt und erneuert sie wie alle anderen. Zertifikate der Hosts lassen sich so ebenfalls herunterladen.

- **Voraussetzung:** Die Domain zeigt per DNS auf diesen Server, Port 80 ist aus dem Internet erreichbar. Geprüft wird über HTTP, darum eine Domain pro Eintrag und keine Wildcards. Das Panel prüft vorab nur, ob es einen DNS-Eintrag gibt. Bei einem Wildcard-Eintrag besteht jeder Name diese Prüfung, und Let's Encrypt stellt sofort aus.
- **Erneuerung:** Caddy erneuert von selbst, deine Anwendung bekommt das aber nicht mit. Du bekommst eine Benachrichtigung, sobald ein neues Zertifikat bereitliegt, und musst es dort austauschen.
- **Export:** Die Dateien kopiert der Dienst `proxypanel-certexport`. Er läuft als `caddy`, ohne Netz, und das Panel selbst kommt nicht an Caddys Speicher.
- **Schlüssel:** Der Download ist nur angemeldet möglich und wird im Journal des Panels protokolliert. Das Panel läuft über HTTP, der Schlüssel geht beim Download also unverschlüsselt durchs Netz. Der Ordner `/var/lib/proxypanel/acme-export` enthält private Schlüssel im Klartext.
- **Öffentlich sichtbar:** Jede Domain steht danach dauerhaft in den öffentlichen Zertifikatslogs.
- **Abholen per Skript:** Die Dateien liegen unter `/var/lib/proxypanel/acme-export/<domain>/fullchain.pem` und `privkey.pem`, der Pfad bleibt bei Erneuerungen gleich. Lesen dürfen root und die Gruppe `proxypanel-certs`. Diese Gruppe sieht die Schlüssel aller hier angelegten Zertifikate, aber nicht die Datenbank, Caddys Speicher oder hochgeladene Schlüssel. `status.json` im selben Ordner nennt Fingerprint und Ablaufdatum. Ein geprüftes Beispiel steht in `deploy/fetch-cert.example.sh`.

  ```bash
  useradd --create-home --shell /bin/sh --groups proxypanel-certs certsync
  ```

  In `~certsync/.ssh/authorized_keys` den Schlüssel mit `restrict` eintragen: `restrict ssh-ed25519 AAAA… name@rechner`. Das sperrt Weiterleitungen und Terminal, einzelne Befehle bleiben möglich.

**Eigene Zertifikate hochladen:**

- **Prüfung beim Hochladen:** Schlüssel passt zum Zertifikat, nicht abgelaufen, Domains vorhanden, RSA mindestens 2048 Bit,
  kein passwortgeschützter Schlüssel. Selbstsignierte Zertifikate sind erlaubt und werden gekennzeichnet.
- **Speicherort:** `/var/lib/proxypanel/caddy/certs`, lesbar für Panel und Caddy. Die API gibt den Schlüssel nie zurück.
  Backups dieses Ordners enthalten also private Schlüssel im Klartext.
- **Ablauf:** Warnung per Benachrichtigung 30, 14, 7 Tage und 1 Tag vorher, bei automatischen Zertifikaten 7 Tage und 1 Tag vorher.
  Ein abgelaufenes eigenes Zertifikat wird aus Caddy entfernt, für öffentliche Domains übernimmt dann wieder Let's Encrypt.

## Streams

Die Seite *Streams* leitet TCP- und UDP-Ports weiter, ohne Domain und ohne Zertifikat. Caddy kann das ohne Fremd-Plugin
nicht, darum übernimmt das der eigene Dienst `proxypanel-streams`. Er läuft als `proxypanel` und darf nur zusätzlich Ports
unter 1024 öffnen. Er läuft weiter, wenn das Panel neu startet, wird bei einem Panel-Update aber kurz neu gestartet.

- **Zugriff:** Vorgabe ist „Nur intern“. IP-Sperren und Länderregeln gelten auch hier, bestehende Verbindungen einer
  neu gesperrten Adresse werden getrennt. Länderregeln wirken für Streams auf jedem Port, nicht nur auf 443.
- **Grenzen:** höchstens 1024 Verbindungen pro Stream und 64 pro Adresse, 1024 UDP-Sitzungen. UDP-Sitzungen enden nach 60 Sekunden Stille,
  einzelne UDP-Antworten über 16 KB werden abgeschnitten. Das Ziel sieht die Adresse dieses Servers, nicht die des Besuchers.
- **Gesperrt als Ziel oder Port:** dieser Server selbst als Ziel sowie die Ports 22, 25, 80, 443, 2019 und 8080.
- **Router:** Für den Zugriff aus dem Internet muss der Router den Port an diesen Server weiterleiten.

## Länder sperren oder freigeben

Seite *Sicherheit*. Zwei Modi stehen zur Wahl, jeder behält seine eigene Länderliste:

- **Gewählte Länder sperren:** Alle anderen dürfen zugreifen.
- **Nur gewählte Länder freigeben:** Alle anderen werden abgewiesen, auch Adressen ohne bekanntes Land. Eine leere
  Freigabe ist nicht möglich, und findet die Datenbank für die Länder keine Netze, bleibt die bisherige Regel aktiv.

Verbindungen werden per `nftables` auf Port 443 verworfen (TCP und UDP), bevor sie Caddy erreichen. Das gilt für alle
Hosts. Die Länderzuordnung stammt aus der DB-IP-Datenbank und ist nicht perfekt.

- **Port 80 bleibt offen:** Let's Encrypt prüft von Servern in mehreren Ländern aus, dort gibt es nur die Weiterleitung
  auf HTTPS. Mit aktiver Sperre ist die Prüfung über Port 443 (`tls-alpn`) abgeschaltet.
- **Keine Selbstaussperrung im LAN:** Private Adressbereiche können nie gesperrt werden.
- **Grenzen:** Eine Sperre hält keine gezielten Angreifer auf (VPN, Cloud-Server im erlaubten Land). Gesperrte Verbindungen
  erscheinen nicht in den Zugriffen, die Seite zeigt nur einen Zähler (Stand der letzten Prüfung).
- **Neustart:** `proxypanel-firewall.service` lädt die Sperre beim Booten vor Caddy, auch nach jeder neuen Länder-Datenbank.

## Blocklisten

Unter *Sicherheit → Blocklisten* schaltest du fertige Listen einzeln an. Ab Werk ist alles aus, und solange nichts an ist, lädt das Panel nichts herunter.

| Schalter | Quelle |
|---|---|
| Gesamtliste (empfohlen) | Spamhaus DROP, FireHOL, blocklist.de, DShield und Botnetze zusammen, ohne Tor, Cloud und KI-Bots |
| Spamhaus DROP | `spamhaus.org/drop`, IPv4 und IPv6 |
| FireHOL | `firehol_level1` |
| blocklist.de | `lists.blocklist.de/lists/all.txt` |
| DShield | `dshield.netset` über FireHOL |
| Botnetze | Feodo Tracker von abuse.ch |
| Tor | Ausgangsknoten von `check.torproject.org` |
| Cloud-Netze | AWS, Google Cloud, Oracle Cloud, DigitalOcean |
| KI-Bots | Veröffentlichte Adressen von OpenAI und Perplexity |

- **Vor TLS:** Die Listen liegen in der nftables-Tabelle `proxypanel_blocklists`. Pakete an Port 443 (TCP und UDP) werden verworfen, bevor Caddy sie sieht.
- **Port 80 bleibt offen,** weil Let's Encrypt unter anderem aus der Cloud prüft. Dort gibt es nur die Weiterleitung auf HTTPS. Hosts mit erlaubtem HTTP und Streams sind von den Listen nicht geschützt. Mit aktiver Liste prüft Caddy nur noch über Port 80.
- **Nie gesperrt:** private Netze, die Liste „Intern“, vertrauenswürdige Proxys und die Einträge unter *Automatische IP-Sperre → Nie sperren*. Das gilt auch, wenn eine Liste sie enthält: FireHOL führt zum Beispiel `10.0.0.0/8`.
- **Aktualisierung:** alle 6 Stunden. Scheitert ein Abruf oder enthält die Antwort keine Adressen, bleibt die letzte Fassung aktiv, und das Panel versucht es alle 30 Minuten erneut. Netze größer als /8 (IPv4) oder /16 (IPv6) werden verworfen.
- **Neue Listen ohne Update:** Jede Liste per HTTPS lässt sich als eigene Liste eintragen, in Text, CSV oder JSON. Einen zentralen Katalog, der von selbst wächst, gibt es nicht: Ein fremder Dienst könnte darüber bestimmen, wen dieser Server aussperrt. Die fest eingebauten Quellen ändern sich nur mit einer neuen Panel-Version.
- **KI-Bots:** Die Liste erkennt nur Anbieter, die ihre Adressen veröffentlichen.
- **Cloud-Netze:** Azure, Hetzner und andere fehlen. Der Schalter sperrt auch nützliche Dienste aus diesen Netzen, etwa externes Monitoring.

## Automatische IP-Sperre

Seite *Sicherheit*. Das Panel wertet jede Zeile des Access-Logs aus und sperrt auffällige Adressen auf Port 80 und 443
(eigene `nftables`-Tabelle `proxypanel_bans`, Dienst `proxypanel-bans`). Auslöser innerhalb von 10 Minuten:

| Regel | Vorgabe | Anmerkung |
|---|---|---|
| Scan-Pfade | 3 verschiedene | `/.env`, `/.git/config`, `phpinfo`. WordPress-, CGI- und andere Anwendungspfade zählen nur, wenn der Server sie nicht ausliefert (siehe unten) |
| Anmeldefehler | 30 | 401, 403, außerdem 400 und 422 bei POST auf Anmeldepfade. Mindestens zwei Drittel aller Anfragen |
| Nicht gefundene Seiten | 30 verschiedene | Mindestens zwei Drittel aller Anfragen |
| Unbekannte Hostnamen | 5 verschiedene | Durchprobieren von Subdomains |
| Wiederholung | 30 | Dieselbe Seite oder dasselbe Anmeldeformular. Mindestens zwei Drittel aller Seitenaufrufe (neu in 1.6.0) |
| WAF-Blocks | 10 | Von der Web-Firewall geblockte Anfragen, nur im Modus „blockieren“ (neu in 1.8.0, `waf_blocks`) |

- **Anwendungspfade (neu in 1.6.0 auch bei 3xx):** WordPress (`/wp-admin`, `/wp-login.php`, `/xmlrpc.php`, `/wp-json/…`
  samt Benutzersuche, `/wp-sitemap…`, `/author-sitemap.xml`), phpMyAdmin, Adminer, `/cgi-bin/`, `info.php` und Co.,
  Spring-Actuator, Solr, Tomcat-Manager und Exchange zählen bei 4xx immer. Bei 3xx zählen sie, solange der Host diese
  Anwendung nie mit 2xx ausgeliefert hat. Viele Anwendungen leiten jede unbekannte Adresse zur Anmeldung weiter, ein
  Scanner sieht dort nur 302. Ein echtes WordPress gibt sich mit 2xx zu erkennen, auch über Zugriffe aus internen
  Netzen; dort zählen wie bisher nur 4xx. Das Panel merkt sich das je Host und Anwendung und liest beim Start die
  Zugriffe der letzten 7 Tage dafür nach. Mit 2xx zählen diese Pfade nie.
- **Wiederholung (neu in 1.6.0):** Gezählt werden nur Seitenaufrufe (`is_page`) und POSTs auf Anmeldeformulare
  (`login`, `signin`, `sign-in` im Pfad), diese auch mit Status 200. Assets, Livewire, JSON-Abfragen und
  Token-Erneuerungen zählen nicht. Derselbe Pfad muss zwei Drittel der gezählten Zugriffe ausmachen, wer viel
  arbeitet, verteilt sich auf viele Seiten. Grund `repeat`, etwa „32× /accounts/login/ in 45 s“. Ein Monitor im
  Minutentakt bleibt weit darunter. Öffentliche Seiten, die sich schneller als alle 20 Sekunden selbst neu laden
  (Dashboards), gehören unter „Nie sperren“.
- **Einstellung:** `repeat_hits` in `GET`/`PUT /api/security/guard`, Vorgabe 30, 0 schaltet die Regel ab, sonst 10
  bis 1000. Ältere Einstellungen bekommen die Vorgabe. Fehlt ein Feld beim `PUT`, bleibt der gespeicherte Wert.
- **Dauer:** 24 Stunden, beim zweiten Mal 7 Tage, danach 30 Tage. Alles ist einstellbar, 0 schaltet eine Regel ab.
- **Nie gesperrt:** private Netze, die Netze der Zugriffsliste „Intern“, vertrauenswürdige Proxys und die Liste
  „Nie sperren“. IPv6 wird als `/64` gesperrt, weil einem Anschluss dort ein ganzes Netz gehört.
- **Probelauf:** „Letzte 24 Stunden prüfen“ zeigt, wen die aktuellen Regeln getroffen hätten, und kann sie sperren.
- **Grenzen:** Anwendungen, die falsche Passwörter mit Status 200 beantworten (etwa Home Assistant), lassen sich an
  Anmeldefehlern nicht erkennen. Hinter einer gemeinsam genutzten Adresse (Mobilfunk mit CGNAT) trifft eine Sperre auch andere.
- **Neustart:** Sperren liegen in der Datenbank und werden beim Booten vor Caddy geladen.

## Web Application Firewall (neu in 1.8.0)

Pro Reverse Proxy eine echte WAF: [Coraza](https://coraza.io) als Caddy-Modul mit dem OWASP Core Rule Set 4. „Häufige
Angriffe blockieren“ (Block Common Exploits) bleibt unverändert daneben bestehen.

- **Nur im Container-Image** für PK95 Core. Die Installation ohne Container nutzt Caddy aus dem Debian-Paket ohne
  WAF-Modul; dort meldet `GET /api/waf/status` `available:false`.
- **Versionen fest:** Caddy, Coraza und CRS stehen in `deploy/caddy/go.mod` (Prüfsummen in `go.sum`). Die
  CRS-Plugins für Ausschlüsse liegen mit Tag und SHA-256 in `deploy/waf/plugins.tsv`. Die Wartung zeigt
  „Coraza (WAF)“ und „OWASP CRS“ unter den Komponenten.
- **Neue Reverse Proxys** starten im Lernmodus („nur erkennen“), Hosts von vor dem Update stehen auf „aus“.

### Vorgehen: erst lernen, dann blocken

1. **Lernmodus (`detect`):** Die WAF prüft jede Anfrage und protokolliert Treffer, lässt aber alles durch. Ein paar
   Tage normal nutzen, auch selten genutzte Funktionen (Uploads, Editor, Verwaltung).
2. **Protokoll ansehen:** Treffer, die zu normaler Nutzung gehören (eigene IP, bekannte Pfade), sind Fehlalarme.
   Für bekannte Anwendungen zuerst das passende **Profil** wählen (Nextcloud, WordPress, DokuWiki, Drupal, phpBB,
   XenForo, phpMyAdmin). Was dann noch bleibt: **Ausnahme anlegen** aus dem Treffer, mit Regel-ID und Pfadpräfix.
   Eine Ausnahme ohne Pfad gilt für den ganzen Host; lieber so eng wie möglich.
3. **Blocken (`block`):** Wenn über einige Tage keine Fehlalarme mehr kommen. Geblockte Anfragen bekommen 403 und
   zählen für die automatische IP-Sperre (Regel „WAF-Blocks“).

Hat ein Host im Lernmodus sehr viele Treffer (100 in 10 Minuten), kommt `proxy.waf.spike` als Hinweis.

### Einstellungen pro Host

| Feld | Werte | Bedeutung |
|---|---|---|
| `mode` | `off`, `detect`, `block` | Aus, nur erkennen, blockieren |
| `paranoia` | 1–4 (seit 1.9.0) | CRS-Paranoia-Stufe zum Blocken. Höher findet mehr, meldet aber auch mehr Fehlalarme; Erkennungsstufe siehe WAF2 |
| `anomaly_threshold` | 2–100, Standard 5 | Ab diesem Anomalie-Wert wird geblockt (CRS-Standard 5) |
| `body_limit_kb` | 0–8192, Standard 1024 | So viel vom Request-Body wird geprüft; 0 = gar nicht |
| `profiles` | IDs aus `/api/waf/status` | CRS-Plugins für Ausschlüsse bekannter Anwendungen |
| `exceptions` | bis 100 | `{id, rule_id, path_prefix, note, created_at}`: Regel für diesen Pfad (oder den ganzen Host) abschalten |

- **Bodies:** Über der Grenze wird nur der Anfang geprüft und der Rest ungeprüft durchgereicht, große Uploads
  funktionieren also. Antworten prüft die WAF nie, Streaming (Jellyfin) bleibt ungepuffert. Ein Body mit
  `Content-Type: application/octet-stream` verstößt gegen die CRS-Regel 920420; WebDAV-Uploads von Nextcloud deckt
  das Profil ab, sonst hilft eine Ausnahme für 920420 auf dem Upload-Pfad.
- **Reihenfolge:** Die WAF prüft nach Zugriffsliste und Wartung, direkt vor dem Ziel.
- **Ausnahmen für Auswertungsregeln** (949xxx, 959xxx, 980xxx, etwa 949110 „Inbound Anomaly Score Exceeded“) lehnt das
  Panel ab: Sie würden das Blockieren auf dem Pfad ganz abschalten. Ausgenommen wird die auslösende Regel.
- **Datenschutz:** Das Protokoll speichert den Pfad ohne Query und von jeder Regel die Stelle (`ARGS:user`,
  `REQUEST_HEADERS:User-Agent`). Den gefundenen Wert (`data`, höchstens 64 Zeichen) gibt es nur für Treffer im Pfad
  (`REQUEST_FILENAME`, `REQUEST_BASENAME`), in Argumentnamen (`ARGS_NAMES`, `ARGS_GET_NAMES`) und im User-Agent. Werte aus
  der Query, dem Referer, dem Body, Cookies und `Authorization` werden nie gespeichert, Request-Bodies auch nicht.
  Aufbewahrung wie die Zugriffe.
- **Robustheit:** Das Panel erzeugt die Coraza-Direktiven nur aus geprüften Feldern, freien Regeltext gibt es
  nicht. Caddy übernimmt eine Konfiguration nur ganz oder gar nicht. Lehnt Caddy sie dennoch wegen der WAF eines
  Hosts ab, lädt das Panel ohne die WAF der zuletzt geänderten Hosts und nimmt sie einzeln wieder hinzu: Nur der
  fehlerhafte Host läuft dann **ohne WAF** weiter (fail-open), mit `error` am Host und dem Ereignis
  `proxy.waf.rules_failed`.
- **Aufwand:** Hosts mit gleichen Einstellungen teilen sich eine Coraza-Instanz. Eine Instanz mit dem ganzen CRS
  braucht gemessen rund 2 MB Go-Heap; der Prozess wuchs je Instanz um 1 bis 16 MB (Messungen schwanken mit der
  Speicherbereinigung). Die Latenz steigt lokal um rund 0,4 ms je Anfrage (p50). Der CI-Job `waf` misst beides
  bei jedem Lauf und schreibt es ins Log.

### API (Core)

Alle Zeiten in ms, `to` exklusiv. Die WAF-Routen ignorieren unbekannte Felder; ältere Versionen antworten auf alle mit
404. **Fehlerformat** der WAF-Routen: 422 `{"error":"…","fields":{"exceptions.0.path_prefix":"muss mit / beginnen"}}`
(Punktpfad und Meldung). Die übrigen Routen bleiben bei 400 `{"error":…}`.

**Einstellungen pro Host:** `GET /api/hosts/{id}/waf` liefert immer ein vollständiges Objekt, ohne gespeicherte
Einstellung die Standardwerte (`mode:"off"`):

```json
{"mode":"detect","paranoia":1,"profiles":["nextcloud"],"body_limit_kb":1024,"anomaly_threshold":5,
 "exceptions":[{"id":7,"rule_id":942100,"path_prefix":"/index.php/apps/text","note":"Editor","created_at":1764150000000}],
 "error":""}
```

- **`PUT /api/hosts/{id}/waf`** ist ein Teil-Update: Fehlende Felder bleiben. `exceptions` im PUT ersetzt die Liste
  (gleiche `id` oder gleiche Regel und gleicher Pfad behalten `id` und `created_at`); fehlt es, bleibt die Liste. Antwort
  200 mit dem vollständigen Objekt. `error` ist nur lesend. Nur für Reverse Proxys, sonst 422; ohne WAF-Modul ergibt
  `mode` ≠ `off` 422.
- **`GET /api/hosts`** liefert pro Host nur lesend `waf_mode`. `PUT /api/hosts/{id}` und `POST /api/hosts` kennen kein
  WAF-Feld; neue Reverse Proxys bekommen intern `detect`.
- **Ausnahmen:** `POST /api/hosts/{id}/waf/exceptions` `{"rule_id":942100,"path_prefix":"/api/x","note":""}` → 201 mit
  der neuen Ausnahme; gleiche Regel und gleicher Pfad → 409 `{"error":…,"id":<bestehende id>}`.
  `DELETE /api/hosts/{id}/waf/exceptions/{exid}` → 204. `rule_id` 1–999999 ohne Auswertungsregeln, `path_prefix` leer
  oder mit `/`, höchstens 200 Zeichen, druckbares ASCII ohne Leerzeichen, `"`, `'`, `\` und `%{`; `note` höchstens 200
  Zeichen; höchstens 100 pro Host.
- **`GET /api/waf/profiles`** → `[{"id":"nextcloud","label":"Nextcloud","description":"…","version":"v1.8.1"}]`, nur
  Profile, die im Image liegen.
- **`GET /api/waf/events?host=<id>&domain=&rule=&action=detect|block&ip=&country=&q=&from=&to=&limit=100&before=<id>`**:
  neueste zuerst, `limit` höchstens 500, `after` wie bei `/api/requests`, `q` sucht in Pfad, Domain und Regelnachricht.

  ```json
  [{"id":123,"ts":1764150000000,"host_id":3,"domain":"app.example.de","ip":"203.0.113.9","country":"NL",
    "method":"GET","path":"/index.php","anomaly_score":15,"action":"block",
    "rules":[{"id":942100,"msg":"SQL Injection Attack Detected via libinjection","severity":"CRITICAL","target":"ARGS_GET:id"}]}]
  ```

  `action` ist `block`, wenn der Host im Modus block war und der Schwellwert erreicht wurde, sonst `detect`. `data`
  steht nur bei Treffern im Pfad, in Argumentnamen und im User-Agent (siehe Datenschutz).
- **`GET /api/waf/stats?from=&to=&host=<id>`** (ohne Zeitraum die letzten 24 Stunden):
  `{from, to, computed_at, hits, blocks, top_rules:[{rule_id,msg,count}], top_hosts:[{host_id,domain,count}], bucket_ms,
  series:[{ts,hits,blocks}]}`. `hits` zählt alle Treffer, `blocks` die geblockten, die Ranglisten höchstens 10 Einträge.
  `series` ist stündlich bis 48 Stunden Spanne, darüber je lokalem Tag. „Heute“ rechnet Core selbst und schickt
  `from`/`to`.
- **`GET /api/waf/status`** → `{"module":true,"crs_version":"4.25.0","coraza_version":"v2.6.2","rules_loaded":true,
  "error":"","hosts":[{"host_id":3,"domain":"…","mode":"block","error":""}]}`. `module:false` heißt: Caddy ohne
  Coraza-Modul (Installation ohne Container), dann mit `error:"Caddy ohne WAF-Modul"`. `rules_loaded` ist `true`, wenn
  das Regelwerk im Image vollständig ist und jeder Host mit WAF geladen wurde; sonst nennt `error` den ersten Grund,
  `hosts[].error` den Grund pro Host.
- **IP-Sperre:** `waf_blocks` in `GET`/`PUT /api/security/guard` (0 = aus, sonst 1–1000, im gemeinsamen Zeitfenster),
  Sperrgrund `waf`. Gezählt werden nur geblockte Anfragen.
- **Ereignisse** (zusammengefasst, nie pro Treffer):
  - `proxy.waf.spike` (warning): eine IP mit mindestens 20 Blocks oder ein Host mit mindestens 100 Treffern in
    10 Minuten (im Modus detect alle Treffer, im Modus block die Blocks). Höchstens einmal je IP bzw. Host und Stunde,
    insgesamt höchstens 10 pro Minute. data: `kind` (`ip`/`host`), `ip` bzw. `host_id`, `domain`, `count`,
    `minutes`, `action`, `top_rules`.
  - `proxy.waf.mode_changed` (info): data `host_id`, `domain`, `from`, `to`.
  - `proxy.waf.rules_failed` (critical): Regelwerk unvollständig oder die WAF eines Hosts ließ sich nicht laden (der
    Host läuft ohne WAF). data `host_id`, `domain`, `error`.
  - `proxy.waf.rules_updated` (info): CRS- oder Coraza-Version hat sich seit dem letzten Start geändert. data
    `crs_version`, `coraza_version`, `previous`.
- **Menü:** `/core/manifest` nennt `{"key":"waf","label":"Web-Firewall","icon":"fire"}` nach „Sicherheit“.

### WAF-Erweiterungen (1.9.0, Vertrag WAF2)

Alles ist zusätzlich zu 1.8.0. `PUT /api/hosts/{id}/waf` bleibt ein Teil-Update; fehlende neue Felder bleiben, wie sie
sind. Ein Proxy ab 1.9.0 liefert in `GET /api/waf/status` das Feld `exception_targets`, daran erkennt Core WAF2.

**Paranoia: Block- und Erkennungsstufe.**
- `paranoia` (Blockstufe, `tx.blocking_paranoia_level`) geht jetzt von 1 bis 4.
- Neu ist `detection_paranoia` (`tx.detection_paranoia_level`): von `paranoia` bis 4. `null` im PUT heißt gleich der
  Blockstufe. Ein Wert unter der Blockstufe ergibt 422 auf `detection_paranoia`. Fehlt das Feld und läge es nach dem PUT
  unter der Blockstufe, wird es angehoben. `GET` liefert immer eine Zahl.
- Regeln oberhalb der Blockstufe zählen nur in den Erkennungswert und blocken nie. Ein Treffer nur aus solchen Regeln
  hat deshalb `action:"detect"`.
- Im Protokoll stehen zusätzlich `rules[].paranoia` (aus dem CRS-Tag `paranoia-level/N`), `detection_score`,
  `min_paranoia` (die niedrigste Stufe unter den Regeln, also „würde ab Stufe N blocken“) und `block_paranoia` (die
  Blockstufe des Hosts zum Zeitpunkt des Treffers). Bei Treffern von vor 1.9.0 stehen hier 0.
- `GET /api/waf/stats` liefert zusätzlich `hits_by_paranoia: {"0":…,"1":…,"2":…,"3":…,"4":…}` nach `min_paranoia`.

**Ausnahmen pro Parameter.**
- `exceptions[]` bekommen das optionale Feld `target` im Format `COLLECTION:name`, genau wie `rules[].target` im
  Protokoll. Gespeichert und ausgegeben wird es unverändert, auch bei Header-Namen.
- Daraus wird `ctl:ruleRemoveTargetById=<rule_id>;<target>`, mit `path_prefix` nur für diesen Pfad.
- Erlaubte Collections stehen in `status.exception_targets`: `ARGS`, `ARGS_GET`, `ARGS_POST`, `ARGS_NAMES`,
  `ARGS_GET_NAMES`, `ARGS_POST_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES`, `REQUEST_HEADERS`,
  `REQUEST_HEADERS_NAMES`, `FILES` und `FILES_NAMES`.
- Der Name ist Pflicht und besteht nur aus `[A-Za-z0-9_.-[]]`, `target` hat höchstens 100 Zeichen. JSON-Namen wie
  `ARGS:json.user.name` gehen. Andere Stellen (etwa `REQUEST_URI_RAW`) lassen sich nur über Regel und Pfad ausnehmen.
- Ein Duplikat ist eine gleiche Regel mit gleichem `path_prefix` und gleichem `target` → 409 `{error, id}`.

**Regelgruppen.**
- `GET /api/waf/groups` → `[{id, label, kind: "technology"|"attack", description}]`, abgebildet auf die Tags von CRS
  4.25.
- Technologien: `php`, `java`, `nodejs`, `shell`, `ruby`, `windows`, `unix`, `internet-explorer`.
- Angriffe: `sqli`, `xss`, `rce`, `lfi`, `rfi`, `fixation`, `protocol`, `php-injection`, `java-injection`,
  `generic-injection`, `ssrf`, `ssti`, `multipart`, `scanner`, `deprecated-header`.
- Pro Host `disabled_groups: [id]` (unbekannt → 422 `disabled_groups.N`) → `ctl:ruleRemoveByTag` vor dem CRS.
  Auswertung, Initialisierung und reine Antwortregeln stehen nicht in der Liste und lassen sich nicht abschalten.

**Umgehung für eigene Netze.**
- Pro Host `bypass_cidrs`, global `GET`/`PUT /api/waf/settings` → `{"use_internal_networks": false, "bypass_cidrs": []}`.
  `PUT` ersetzt das Objekt.
- Mit `use_internal_networks` gelten die Netze der Zugriffsliste „Intern“ live mit. Es gelten globale und Host-Liste
  zusammen.
- Umgesetzt als Route mit dem Matcher `client_ip` vor dem WAF-Handler, die Anfrage geht ohne WAF zum Ziel.
  Vertrauenswürdige Proxys gelten wie bei Zugriffslisten und IP-Sperre. „Nie sperren“ der IP-Sperre ist davon getrennt.
- Prüfung: Einzel-IPs werden zu /32 bzw. /128. Abgelehnt werden `0.0.0.0/0`, `::/0`, IPv4 kürzer als /8 und IPv6 kürzer
  als /16, höchstens 50 Einträge. Fehler kommen als 422 `bypass_cidrs.N`.
- Umgangene Anfragen erscheinen nicht im WAF-Protokoll. `GET /api/waf/status` zählt sie in `bypassed_today` und
  `hosts[].bypassed_today`, aus dem Access-Log des heutigen Tages und eine Minute gecacht.
- Vorsicht: „Intern“ kann über Hairpin-NAT auch Zugriffe enthalten, die über den Router kommen.

**Grenzwerte und Erlaubtes pro Host** unter `limits`. `null` heißt CRS-Standard, fehlt `limits` im PUT, bleibt alles; in
`limits` bleibt ein fehlendes Feld:

| Feld | Werte | CRS-Variable |
|---|---|---|
| `allowed_methods` | Teilmenge von GET, HEAD, POST, OPTIONS, PUT, PATCH, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK, REPORT, SEARCH, MKCALENDAR, ACL; nicht leer | `tx.allowed_methods` |
| `allowed_content_types` | 1–30 Medientypen ohne Parameter, klein geschrieben | `tx.allowed_request_content_type` |
| `restricted_extensions` | bis 200 Endungen `.ext`, klein geschrieben; `[]` heißt keine gesperrt | `tx.restricted_extensions` |
| `max_args` / `arg_name_length` | 1–10 000 | `tx.max_num_args` / `tx.arg_name_length` |
| `arg_length` | 1–1 000 000 | `tx.arg_length` |
| `total_arg_length` | 1–100 000 000 | `tx.total_arg_length` |
| `max_file_size_kb` / `combined_file_sizes_kb` | 1–1 048 576 | `tx.max_file_size` / `tx.combined_file_sizes` |

- `GET` liefert zusätzlich `defaults` mit den Werten von CRS 4.25: Methoden `GET HEAD POST OPTIONS`, sechs
  Content-Types und die Endungsliste aus Regel 901. Die Zahlen setzt CRS nicht, sie stehen dort als `null`.
- `suggested` enthält die Vorschläge aus `crs-setup.conf`, nur Zahlen: 255, 100, 400, 64000, 1024 KB, 1024 KB.
- Fehler kommen als 422 `limits.<feld>` bzw. `limits.<feld>.N`.
- `max_file_size` prüft CRS nur bei `multipart/form-data` über Content-Length, auch oberhalb von `body_limit_kb`.

**Tests:** Der CI-Job `waf` prüft gegen den echten Caddy:
- Ein Treffer der Stufe 3 (Regel 942431) ergibt bei Blockstufe 1 und Erkennungsstufe 3 200, `detect`,
  `min_paranoia` 3 und `block_paranoia` 1.
- Ein `target` aus dem Protokoll wirkt unverändert als Ausnahme, nur für diesen Parameter.
- Eine abgeschaltete Gruppe `sqli` lässt SQLi durch, XSS bleibt bei 403.
- Eine Bypass-IP bekommt 200 und erscheint nicht im Protokoll.
- `.bak` ergibt 403. `DELETE` ergibt 403, `PROPFIND` 200, wenn es erlaubt ist.

### Zentrale Einstellungen (1.9.0, WAF2.1)

Die WAF wird zentral gepflegt; Hosts übernehmen die zentrale Konfiguration, statt jeden einzeln einzustellen.

- **`GET`/`PUT /api/waf/settings`** → `{use_internal_networks, bypass_cidrs, central, new_host_mode, exceptions}`, dazu im
  `GET` `defaults` und `suggested` wie bei `/waf`. `PUT` ist ein Teil-Update: Fehlt ein Feld oben, bleibt es.
  - `central`: `{paranoia, detection_paranoia, anomaly_threshold, body_limit_kb, disabled_groups, limits}` mit denselben
    Regeln, derselben null-Semantik und denselben 422-Pfaden wie beim Host, mit Präfix `central.` (etwa
    `central.limits.max_args`). Standard ist der CRS-Standard.
  - `new_host_mode`: `off` | `detect` | `block`, Standard `detect`. Neue Reverse Proxys bekommen diesen Modus und
    `inherit: true`.
  - `exceptions`: zentrale Ausnahmen für alle Hosts mit WAF, zusätzlich zu den eigenen. Schema, Prüfung, Sperre der
    Auswertungsregeln und Duplikat-409 wie beim Host. `PUT` ohne `exceptions` lässt die Liste stehen. Einzeln:
    `POST /api/waf/settings/exceptions` → 201, `DELETE /api/waf/settings/exceptions/{exid}` → 204. In den Direktiven
    stehen sie vor den Host-Ausnahmen (eigene Regel-IDs ab 97001).
- **Pro Host `inherit`:** Bei `true` gelten für `paranoia`, `detection_paranoia`, `anomaly_threshold`, `body_limit_kb`,
  `disabled_groups` und `limits` die zentralen Werte. Die eigenen bleiben gespeichert und gelten wieder bei `false`.
  `mode`, `profiles`, eigene `exceptions` und eigene `bypass_cidrs` bleiben immer pro Host.
  `GET /api/hosts/{id}/waf` liefert zusätzlich `effective` mit den tatsächlich geltenden Werten, `GET /api/hosts` nur
  lesend `waf_inherit`.
- **Migration:** Bestandshosts mit Standardwerten bekommen `inherit: true`, Hosts mit eigenen Werten `inherit: false`.
- **Ereignis** `proxy.waf.central_changed` (info), einmal pro Speichern mit tatsächlicher Änderung: `changed_fields`
  (Punktpfade wie `central.paranoia`, `exceptions`) und `hosts_affected` (Hosts mit WAF, deren wirksame Einstellung sich
  ändert).
- **Instanzen:** Erbende Hosts mit gleichen Profilen und gleichen eigenen Ausnahmen haben denselben Direktiventext und
  teilen sich eine Coraza-Instanz.

## Sicherheits-Header und Server-Kennung

**Pro Host** unter *Hosts → Bearbeiten → Erweitert*. Header, die die Anwendung selbst sendet, bleiben unverändert.

- **Standard (Vorgabe):** `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.
- **Streng:** zusätzlich `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy` ohne Kamera, Mikrofon, Standort,
  Zahlung und USB sowie eine `Content-Security-Policy` nur mit `frame-ancestors`, `object-src` und `base-uri`.
  Das kann Einbettungen wie Node-RED im Home-Assistant-Dashboard und die Sprachsteuerung verhindern.

**Für alle Hosts** unter *Sicherheit → Server-Kennung*: entfernt `Server`, `Via`, `X-Powered-By`, `X-AspNet-Version`
und `X-AspNetMvc-Version` aus den Antworten.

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

## Betrieb unter PK95 Core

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

### Zugriffe nach Client filtern (neu in 1.3.0)

Maßgeblich ist der Client-Name, wie er in der Spalte „Client“ steht (zum Beispiel `Uptime-Monitor`, `Chrome`,
`curl`). Verglichen wird exakt, auch Groß- und Kleinschreibung und Leerzeichen zählen.

- **`GET /api/requests/clients?range=24h&host=<Domain>&hide_bots=1`** nennt die Client-Namen im Zeitraum:
  `[{"client":"Uptime-Monitor","count":2880,"is_bot":false}, …]`.
  - Absteigend nach `count`, bei Gleichstand nach Name, höchstens 100 Einträge.
  - `is_bot` ist wahr, wenn alle Zugriffe dieses Clients im Zeitraum als Bot erkannt sind.
  - `range` wie bei `/api/stats` (`1h`, `24h`, `7d`, `30d`, Standard `24h`). `host` und `hide_bots` wirken wie
    bei `/api/requests`. `client` und `exclude_client` gelten hier nicht, damit ausgeblendete Clients
    auswählbar bleiben.
  - Das Ergebnis liegt wie die Statistik eine Weile im Cache.
  - Der Endpunkt zeigt Core zugleich, dass der Filter unterstützt wird: Ältere Versionen antworten mit 404.
- **`GET /api/requests`** nimmt zusätzlich:
  - `client=<Name>`: nur dieser Client.
  - `exclude_client=<Name>`: diese Clients ausblenden. Für mehrere wiederholen
    (`exclude_client=a&exclude_client=b`), höchstens 100. Kommas werden nicht getrennt, weil Namen Kommas
    enthalten können.
  - Beides lässt sich mit allen anderen Filtern und mit `limit`, `before` und `after` kombinieren. Gefiltert
    wird in der Datenbank, das Weiterblättern stimmt also auch mit Filter.
- **`GET /api/stats`** nimmt dieselben beiden Parameter. Sie wirken auf Summen, Zeitverlauf und Ranglisten.
- **Index:** `idx_requests_client` macht `client=…` in der Zugriffsliste schnell. Beim Ausblenden liest die
  Liste rückwärts, bis `limit` Zeilen beisammen sind. Die Statistik liest ohnehin den ganzen Zeitraum über den
  Zeitindex.

### Echte Aufrufe pro Host und Tag (neu in 1.4.0)

Ein Seitenaufruf ist ein `GET` mit Status 2xx oder 304, dessen Antwort `Content-Type: text/html` trägt. Den
Content-Type liest das Panel aus `resp_headers` im Access-Log von Caddy, das Log braucht dafür keine Änderung.
Livewire- und XHR-Antworten (JSON) und Assets zählen damit nicht. Eine 304-Antwort trägt meist keinen
Content-Type; dann entscheidet der Pfad wie bei der Schätzung unten. Jeder Zugriff hat dafür die Spalte
`is_page`, auch in `/api/requests`. In Core zeigt die Seite „Aufrufe“ die Zahlen; `/core/manifest` kündigt sie
im Menü direkt nach „Hosts“ an (`views`).

**`GET /api/hosts/daily?days=7|30&host=<optional>&hide_bots=1&exclude_client=<wiederholbar>`**

```json
{"days":["2026-11-08",…],"from":…,"to":…,"since_page_tracking":"2026-11-14","computed_at":…,
 "hosts":[{"host":"doku.example.de","host_type":"configured","total":{"pages":812,"visitors":41,"requests":15230},
   "series":[{"date":"2026-11-14","pages":100,"visitors":7,"requests":2100,"estimated":false},…]}]}
```

- **Tage:** Sie beginnen an lokaler Mitternacht (`TZ` des Containers), heute eingeschlossen, der älteste zuerst.
  Es fehlt kein Tag, leere Tage stehen mit 0 da. Bei der Zeitumstellung hat ein Tag 23 oder 25 Stunden.
  `days` ist 7 (Standard) oder 30.
- **Hosts** sind absteigend nach `total.pages` sortiert. Es erscheint jeder Host, der im Zeitraum Zugriffe hat.
- **Zahlen:** `pages` zählt die Seitenaufrufe, `requests` alle Zugriffe. `visitors` zählt die verschiedenen
  IP-Adressen mit Seitenaufrufen, an geschätzten Tagen die aller Zugriffe. `total.visitors` zählt jede Adresse
  im Zeitraum einmal.
- **Schätzung:** Zugriffe aus der Zeit vor dem Update haben kein `is_page`. Für sie gilt als Seite: `GET`, 2xx
  oder 304, keine Dateiendung im letzten Pfadabschnitt und nicht unter `/api`, `/livewire…`, `/build/`,
  `/assets/`, `/static/`, `/_next/` oder `/favicon…`. Jeder Tag, der vor der Erfassung beginnt, trägt
  `estimated: true`. `since_page_tracking` nennt den ersten erfassten Tag; leer heißt, es wird von Anfang an
  erfasst (neue Datenbank).
- **Filter:** `host`, `hide_bots`, `client` und `exclude_client` wirken wie bei `/api/requests`. Gefiltert wird
  in der Datenbank, das Ergebnis liegt wie die Statistik eine Weile im Cache.
- **Index:** Ohne Host liest die Abfrage den Zeitraum über `idx_requests_ts`, mit Host über
  `idx_requests_host_ts`. Gemessen auf 1 Mio. Zugriffen über 30 Tage mit sqlite3: alle Hosts rund 1,5 s, ein
  Host 0,08 s. Ein Index über `ts, host, is_page, ip, is_bot, client` spart nur rund 10 % und braucht rund
  30 % mehr Platz, deshalb gibt es ihn nicht.

### Besucher eines Tages (neu in 1.5.0)

Ein Klick auf eine Zelle (Host × Tag) in „Aufrufe“ zeigt, wer die Besucher waren und welche URLs jeder aufgerufen
hat, damit sich beurteilen lässt, ob es echte Besucher waren.

**`GET /api/hosts/visitors?host=<Domain>&date=JJJJ-MM-TT&hide_bots=1&exclude_client=<wiederholbar>&pages_only=1`**

```json
{"host":"app.example.de","host_type":"configured","date":"2026-11-14","from":…,"to":…,"estimated":false,
 "pages_only":true,"computed_at":…,"total_visitors":37,"visitors_truncated":false,
 "visitors":[{"ip":"198.51.100.7","country":"DE","clients":["Chrome"],"is_bot":false,
   "pages":12,"requests":340,"first":…,"last":…,
   "paths":[{"ts":…,"method":"GET","path":"/login","status":200,"client":"Chrome","referer":""},…],
   "paths_truncated":false}]}
```

- **Tag:** `date` ist ein lokaler Tag wie in `/api/hosts/daily` (`TZ` des Containers). `from` und `to` sind seine
  Grenzen in Millisekunden, bei der Zeitumstellung 23 oder 25 Stunden auseinander. Pflicht, sonst 400.
- **Host:** Pflicht, exakt wie in der Spalte `host` von `/api/hosts/daily`. `host=` leer heißt „ohne
  Host-Header“, nicht „alle Hosts“.
- **Auswahl:** `pages_only=1` (Standard) listet nur Adressen mit Seitenaufrufen, und `paths` enthält nur
  Seitenaufrufe. An geschätzten Tagen (`estimated: true`) gilt dieselbe Schätzung wie bei `/api/hosts/daily`;
  `/api/hosts/daily` zählt dort `visitors` über alle Zugriffe, die Liste kann also kürzer sein. `pages_only=0`
  listet jede Adresse mit allen Zugriffen.
- **Je Besucher:** `pages` zählt die Seitenaufrufe, `requests` alle Zugriffe der Adresse auf diesem Host an dem
  Tag, auch Assets und API. `clients` nennt alle Clients der Adresse, den häufigsten zuerst. `is_bot` ist wahr,
  wenn alle Zugriffe als Bot erkannt sind. `first` und `last` sind der erste und letzte Eintrag der Auswahl.
- **Grenzen:** Besucher absteigend nach `pages`, dann `requests`, höchstens 200; `total_visitors` nennt alle,
  `visitors_truncated` ist dann wahr. `paths` steht chronologisch, höchstens 100 je Besucher, die ersten 100 des
  Tages; sonst ist `paths_truncated` wahr. Der Pfad steht ohne Query-String, wie im Log.
- **Filter:** `hide_bots`, `client` und `exclude_client` wirken wie bei `/api/hosts/daily`, auch auf
  `requests` und `clients`. Gefiltert wird in der Datenbank über `idx_requests_host_ts`, das Ergebnis liegt
  kurz im Cache (mindestens 15 s).
- **Versionen:** Ältere Versionen antworten mit 404. Daran erkennt Core, ob die Zelle klickbar ist.

**Zugriffe eines Zeitraums.** `GET /api/requests` nimmt seit 1.5.0 auch `from` und `to` in Millisekunden, `from`
inklusiv, `to` exklusiv, wie `from` und `to` in `/api/hosts/daily` und `/api/hosts/visitors`. Ein Tag ist also
`from=<lokale Mitternacht>&to=<nächste Mitternacht>`, genau die Werte aus der Antwort von `/api/hosts/visitors`.
Core öffnet damit „Host + IP + Tag“ in den Zugriffen und filtert die Zugriffe-Seite nach Tag.

- Beides ist einzeln möglich, der Zeitraum ist dann auf der anderen Seite offen. Keine ganze Zahl, eine Zahl ≤ 0
  oder `to` ≤ `from` ergeben 400.
- Kombinierbar mit allen Filtern und mit `limit`, `before` und `after`. Gefiltert wird in der Datenbank über
  `idx_requests_ts`, mit `host` über `idx_requests_host_ts`; das Weiterblättern bleibt im Zeitraum.
- Eine eigene Erkennung gibt es nicht: Ältere Versionen ignorieren `from` und `to`. Core erkennt 1.5.0 an
  `/api/hosts/visitors`.

**Zugriffe nach Protokoll, Pfad und Referer (neu in 1.10.2).** `GET /api/requests` nimmt drei weitere,
optionale Filter. Jeder vergleicht exakt mit dem Schlüssel aus der passenden Rangliste in `/api/stats`, ein
Klick auf einen Eintrag dort öffnet also genau dessen Zugriffe:

| Parameter | Schlüssel aus `/api/stats` | Form |
|---|---|---|
| `proto` | `protos` | wie gespeichert, z. B. `HTTP/3.0` (Groß- und Kleinschreibung zählt) |
| `path` | `paths` | Pfad ohne Query, z. B. `/shop/kasse`; `q` bleibt die Teilstring-Suche |
| `referer` | `referers` | voller Referer-Header wie gespeichert, also die ganze URL mit Pfad und Query, nicht nur der Host |

- **Leer oder fehlend** heißt kein Filter. Ein unbekannter Wert ergibt eine leere Liste (200), keinen Fehler.
- **Kombinierbar** mit allen anderen Filtern, mit `from`/`to` und mit `limit`, `before` und `after`.
- **Schnell auch bei vielen Zugriffen:** Je Spalte gibt es einen Index (`idx_requests_proto`, `idx_requests_path`,
  `idx_requests_referer`), der die Treffer schon in Listenreihenfolge liefert.
  - Mit `path` oder `referer` nimmt die Abfrage deren Index auch dann, wenn `host` und ein Zeitraum dabei sind.
  - Gemessen mit 2 Mio. Zugriffen: unter 1 ms, auch ohne Treffer. Ohne Index waren es 0,2–0,8 s, mit Host und
    Zeitraum 3 s.
- **Platz und Umstellung:** Die Indexe brauchen rund 20 % des Platzes der Rohdaten (94 MB bei 2 Mio. Zugriffen).
  Sie entstehen beim ersten Start von 1.10.2, das dauert bei 2 Mio. Zugriffen rund 4 s.
- **Keine eigene Zählroute:** `/api/requests` liefert die Liste, die Anzahl steht in `/api/stats`.

**Zugriffe ohne Host (`host_type`).** Für Namen ohne eingerichteten Host antwortet Caddy mit der Standardseite und
protokolliert den Host-Header, wie er kam. Wer die öffentliche IP direkt aufruft (Scanner, `http://<IP>` im
Browser), erscheint deshalb mit der IP als Host, in „Aufrufe“ wie in den Zugriffen. Seit 1.5.0 tragen die Hosts in
`/api/hosts/daily` und die Antwort von `/api/hosts/visitors` das Feld `host_type`:

| `host_type`  | Bedeutung                                                      |
|--------------|----------------------------------------------------------------|
| `configured` | Domain eines eingerichteten Hosts (auch über einen Wildcard)   |
| `ip`         | direkt auf eine IP-Adresse, ohne Domain                        |
| `none`       | ohne Host-Header (`host` ist leer)                             |
| `unknown`    | ein Name, für den es keinen Host gibt                          |

Core zeigt `ip` und `none` als „ohne Host / direkte IP“. Die Zugriffe bleiben in der Statistik, `host` bleibt
unverändert, so lässt sich jeder Eintrag weiter filtern.

### Zertifikate per SCP abholen (Core, neu in 1.7.0)

Die Zertifikate unter *Let's Encrypt für andere Anwendungen* lassen sich auch unter Core per SCP abholen, direkt vom
LXC, auf dem Core läuft. Core bindet den Export-Ordner des Containers dafür zusätzlich auf dem Host ein:

| Ort | Pfad |
|---|---|
| Host (LXC) | `/srv/pk95/certs/<domain>/fullchain.pem`, `privkey.pem`, `/srv/pk95/certs/status.json` |
| Container | `/var/lib/proxypanel/acme-export/…` (Bind-Mount von `/srv/pk95/certs` über das Daten-Volume) |

- **Gruppe:** `PROXYPANEL_CERTS_GID` legt die Nummer der Gruppe `proxypanel-certs` im Container fest. Sie muss
  zur Gruppe auf dem Host passen, die mitlesen darf (`pk95-certs`). Ohne Angabe bleibt die Nummer aus dem Image
  (998), auf dem Host gehört sie oft `systemd-network`. Ist der Wert keine Zahl ab 1 oder im Container schon
  vergeben, startet der Container nicht und nennt den Grund im Log.
- **Rechte:** Ordner `2750` (setgid, neue Dateien erben die Gruppe), Dateien `0640`. Besitzer ist `caddy` aus dem
  Container, auf dem Host erscheint er als Nummer. Der Start stellt Besitz, Gruppe und Rechte wieder her (auch nach
  einer neuen Gruppen-ID), der Exportdienst hält sie bei jeder Erneuerung ein, auch für `status.json`.
- **Start und leerer Ordner:** Beim Start schreibt der Exportdienst alle Zertifikate einmal neu. Ein frisch
  angelegter, leerer `/srv/pk95/certs` ist so nach wenigen Sekunden gefüllt.
- **Atomar:** Jede Datei entsteht als temporäre Datei im selben Ordner und wird dann umbenannt. Ein Abruf sieht nie
  eine halbe Datei. Er kann aber genau zwischen Schlüssel und Zertifikat fallen. Das Beispielskript prüft darum,
  ob beide zusammenpassen.

Einrichten auf dem Host (Beispiel mit der Gruppen-ID 2001, Core setzt `PROXYPANEL_CERTS_GID=2001`):

```bash
groupadd --gid 2001 pk95-certs
useradd --create-home --shell /bin/sh --groups pk95-certs certsync
```

In `~certsync/.ssh/authorized_keys` den Schlüssel mit `restrict` eintragen: `restrict ssh-ed25519 AAAA… name@rechner`.
`/srv/pk95` muss für `certsync` durchsuchbar sein (`x`), lesen kann er nur `certs`. Abholen auf dem Rechner, der das
Zertifikat braucht:

```bash
scp certsync@192.0.2.50:/srv/pk95/certs/mail.example.de/fullchain.pem certsync@192.0.2.50:/srv/pk95/certs/mail.example.de/privkey.pem /etc/ssl/mail.example.de/
```

Für den regelmäßigen Abruf mit Prüfung und Austausch nur bei neuem Zertifikat:

```bash
PANEL=certsync@192.0.2.50 EXPORT=/srv/pk95/certs DOMAIN=mail.example.de sh fetch-cert.example.sh
```

### Umzug einer bestehenden Installation in den Container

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

## Betrieb

```bash
sh deploy/install.sh
```

```bash
GOFLAGS=-p=1 GOGC=50 go test -vet=off ./...
```

```bash
journalctl -u caddy -u proxypanel -f
```

Die Installation baut und prüft das Programm im Speicherkäfig und aktualisiert die Dienste, Daten bleiben erhalten.
Caddy wird dabei nicht neu gestartet. `go vet` ist abgeschaltet, weil es die SQLite-Bibliothek mitprüft und dabei bei
1 GB RAM vom OOM-Killer beendet wird.

**Sicherung:** `/var/lib/proxypanel` enthält alles außer den Zertifikaten. Die liegen in
`/var/lib/caddy/.local/share/caddy` und lassen sich neu ausstellen.

## Datenschutz

Die Datenbank enthält IP-Adressen, Pfade und User-Agents für die eingestellte Aufbewahrungszeit
(Standard 30 Tage). Query-Strings werden nicht gespeichert, weil darin oft Tokens stehen. Das rohe
`access.log` enthält sie allerdings: Es wird bei 100 MB rotiert und höchstens 7 Tage aufbewahrt.

## Messwerte

Gemessen auf diesem Container (Stand 6.11.2026).

| Messung | Ergebnis |
|---|---|
| Leerlauf | CPU unter 0,1 % eines Kerns, RAM zusammen rund 20 MB |
| Statistik bei 3 Mio. Zugriffen (100.000 pro Tag) | 1 Std. 0,06 s, 24 Std. 0,8 s, 7 Tage 6,5 s, 30 Tage 32 s |
| Speicher-Peak dabei | rund 80 MB |
| Platzbedarf | rund 250 Byte pro Zugriff |
| Dauerlast 8.500 Anfragen/s über 2 Log-Rotationen | keine Zeile verloren |
| Health Checks für 18 Hosts | 0,2 % eines Kerns, rund 36 MB nach 30 Tagen, Seite lädt in 0,7 s |

Teure Statistiken schützt ein Cache: Es läuft nur eine Berechnung gleichzeitig, und das Ergebnis gilt
mindestens zehnmal so lange, wie die Berechnung gedauert hat. So bleibt die Last durch ein offenes
Dashboard bei rund 10 % eines Kerns. Die Anzeige „Stand“ nennt den Zeitpunkt der Berechnung.

### Verdichtete Statistik (neu in 1.10.0)

`/api/stats` und `/api/hosts/daily` lesen lange Zeiträume nicht mehr aus allen Zugriffen, sondern aus
verdichteten Tabellen (`stats_rollup.go`):

- **`stats_q`:** je Viertelstunde (UTC), Host und Bot-Flag die Summen. Daraus kommen Zeitverlauf, Summen,
  Durchschnitt und Top-Hosts, exakt in jeder Zeitzone.
- **`stats_h`:** je Stunde, Host und Bot-Flag die Ranglisten (Adresse, Land, Client, Protokoll, Status, Pfad,
  Referer), die Adressen mit Seitenaufrufen und ein Latenz-Histogramm.
- **`stats_d`:** dieselben Zeilen, über ganze UTC-Tage summiert.

Ein Zeitraum setzt sich zusammen aus:
- Rohdaten bis zur ersten verdichteten Stunde und ab der letzten,
- den Randstunden aus `stats_h`,
- den ganzen Tagen aus `stats_d`.

Verdichtet wird im Hintergrund:
- beim Start alles, was fehlt, die neuesten Stunden zuerst,
- danach jede Minute die abgeschlossenen Stunden, 10 Minuten hinter jetzt.

Die Abfragen für 24 Stunden, 7 und 30 Tage werden jede Minute vorgerechnet. Die Wartung löscht verdichtete
Stunden zusammen mit den Rohdaten.

**Abweichungen zur Rohdaten-Rechnung:**
- **p95** kommt aus dem Histogramm: höchstens 2 % über dem genauen Wert; unter 0,1 ms steht 0,1 ms.
- **Pfade und Referer** sind je Stunde, Host und Bot-Flag auf die 500 häufigsten gekappt. Ein Eintrag aus dem
  langen Rest kann in der Top-10 fehlen oder zu niedrig stehen.
- **Exakt bleiben:** Besucher, alle Summen, Zeitverlauf, Länder, Clients, Status und Protokolle.

**Weiter aus den Rohdaten:**
- `client` und `exclude_client`,
- der Zeitraum `1h`,
- `/api/hosts/daily` in Zeitzonen mit halben Stunden oder solange die Erfassung der Seitenaufrufe erst im
  Zeitraum beginnt.

**Messung** mit 2 Mio. synthetischen Zugriffen über 31 Tage, kalt ohne Cache, ohne Filter / mit `host` /
`hide_bots`. Der CI-Job `stats-bench` wiederholt sie:

| Abfrage | roh | verdichtet |
|---|---|---|
| `/api/stats` 24h | 1,7 s | 44–99 ms |
| `/api/stats` 7d | 12,5 s | 131–266 ms |
| `/api/stats` 30d | 53 s | 384–879 ms |
| `/api/hosts/daily` 7 Tage | 2,4 s | 70–179 ms |
| `/api/hosts/daily` 30 Tage | 11,4 s | 336–970 ms |

**Platzbedarf und Rechenzeit:**
- Die Verdichtung braucht rund 60 % des Platzes der Rohdaten: 8,7 MB je Tag, 260 MB bei 30 Tagen, neben
  439 MB Rohdaten.
- Sie wächst nicht weiter, weil sie mit der Aufbewahrungsdauer gelöscht wird.
- Eine Stunde verdichten dauert rund 0,25 s. Das erste Nachverdichten von 30 Tagen dauert rund 2 Minuten
  und läuft in kleinen Schritten neben dem Einlesen.

**Wartung:** Die stündliche Wartung macht nach dem Löschen `PRAGMA wal_checkpoint(TRUNCATE)`. Ein VACUUM
läuft nicht: Frei gewordene Seiten bleiben in der Datei und werden für neue Zeilen wieder genutzt. Die
Datei wächst daher einmal um die Verdichtung und bleibt dann ungefähr gleich groß.

**Bekannte Grenze:** Ist das Panel während einer Log-Rotation gestoppt, fehlen die bis dahin nicht
gelesenen Zeilen der alten Datei in der Statistik. Der Proxy selbst ist davon nicht betroffen.

## Hinweise für Tests

`/tmp` ist auf diesem Container ein `tmpfs` und zählt damit zum RAM. Große Testdaten gehören nach
`/var/tmp`, sonst löst das den OOM-Killer aus.

Die Länder-Erkennung nutzt [DB-IP Country Lite](https://db-ip.com) (CC BY 4.0) und wird monatlich
aktualisiert.

## Fremde Daten

Alle Dateien liegen im Panel selbst, die Oberfläche lädt nichts von außen.

| Daten | Quelle | Lizenz |
|---|---|---|
| Karte (`web/world.json`, erzeugt mit `tools/gen_world.py`) | [Natural Earth](https://www.naturalearthdata.com) über `world-atlas` 2.0.2 | gemeinfrei, ISC |
| Flaggen (`web/flags/`) | [`flag-icons`](https://github.com/lipis/flag-icons) 7.2.3 | MIT, siehe `web/flags/LICENSE` |
| Länder-Erkennung (`geoip.mmdb`) | [DB-IP Country Lite](https://db-ip.com) | CC BY 4.0 |
