# Sicherheit: Angriffsfilter, Länder, Blocklisten und IP-Sperre

[Zurück zur Übersicht](../README.md)

## Häufige Angriffe blockieren

Im Host unter *Zugriff* schaltest du pro Reverse Proxy die Regeln von „Block Common Exploits“ aus Nginx Proxy Manager an. Ab Werk ist das aus. Treffer bekommen 403 über die normale Fehlerseite, noch vor Zugriffsliste und Wartung.

- **Abfrage:** SQL-Injection, Datei-Injection, Angriffsmuster wie `proc/self/environ` und die Spam-Wörter aus NPM. Anders als in NPM gelten die SQL- und Skript-Regeln unabhängig von Groß- und Kleinschreibung, sonst käme `UNION SELECT` durch.
- **User-Agent:** die Liste aus NPM, etwa `libwww-perl` und `Indy Library`.
- **Pfad, zusätzlich zu NPM:** `/.git`, `/.env` samt Varianten wie `/.env.local` und `/wp-config.php` samt Sicherungen wie `/wp-config.php.bak`. `/repo.git` eines Git-Servers bleibt erlaubt, `.gitignore` und `.github` ebenso.
- **Fehlalarme:** Die NPM-Regeln treffen auch unkodierte Adressen wie `?redirect=http://…` und Suchanfragen mit einem der Spam-Wörter. Antwortet eine Anwendung plötzlich mit 403, schalte den Filter für diesen Host ab.
- **Grenzen:** Das ist kein WAF, sondern ein Filter gegen plumpe Massenscans. Kodierte Angriffe kommen durch, er ersetzt also keine Updates der Anwendungen.

## Länder sperren oder freigeben

Seite *Sicherheit*. Zwei Modi stehen zur Wahl, jeder behält seine eigene Länderliste:

- **Gewählte Länder sperren:** Alle anderen dürfen zugreifen.
- **Nur gewählte Länder freigeben:** Alle anderen werden abgewiesen, auch Adressen ohne bekanntes Land. Eine leere
  Freigabe ist nicht möglich, und findet die Datenbank für die Länder keine Netze, bleibt die bisherige Regel aktiv.

Verbindungen werden per `nftables` auf Port 443 verworfen (TCP und UDP), bevor sie Caddy erreichen. Das gilt für alle
Hosts. Die Länderzuordnung stammt aus der DB-IP-Datenbank und ist nicht perfekt.

- **Port 80 bleibt offen:** Let's Encrypt prüft von Servern in mehreren Ländern aus, dort gibt es nur die Weiterleitung
  auf HTTPS. Mit aktiver Sperre ist die Prüfung über Port 443 (`tls-alpn`) abgeschaltet. Hosts, die auch über HTTP
  antworten („HTTPS erzwingen“ aus oder interne Namen), weist Caddy auf Port 80 nach denselben Ländern ab. Die Prüfung
  von Let's Encrypt kommt trotzdem durch, Caddy beantwortet sie vor allen Regeln.
- **Keine Selbstaussperrung im LAN:** Private Adressbereiche können nie gesperrt werden.
- **Grenzen:** Eine Sperre hält keine gezielten Angreifer auf (VPN, Cloud-Server im erlaubten Land). Gesperrte Verbindungen
  erscheinen nicht in den Zugriffen, die Seite zeigt nur einen Zähler (Stand der letzten Prüfung).
- **Neustart:** `pk95proxy-firewall.service` lädt die Sperre beim Booten vor Caddy, auch nach jeder neuen Länder-Datenbank.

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

- **Vor TLS:** Die Listen liegen in der nftables-Tabelle `pk95proxy_blocklists`. Pakete an Port 443 (TCP und UDP) werden verworfen, bevor Caddy sie sieht.
- **Port 80 bleibt offen,** weil Let's Encrypt unter anderem aus der Cloud prüft. Dort gibt es nur die Weiterleitung auf HTTPS. Hosts mit erlaubtem HTTP und Streams sind von den Listen nicht geschützt. Mit aktiver Liste prüft Caddy nur noch über Port 80.
- **Nie gesperrt:** private Netze, die Liste „Intern“, vertrauenswürdige Proxys und die Einträge unter *Automatische IP-Sperre → Nie sperren*. Das gilt auch, wenn eine Liste sie enthält: FireHOL führt zum Beispiel `10.0.0.0/8`.
- **Aktualisierung:** alle 6 Stunden. Scheitert ein Abruf oder enthält die Antwort keine Adressen, bleibt die letzte Fassung aktiv, und das Panel versucht es alle 30 Minuten erneut. Netze größer als /8 (IPv4) oder /16 (IPv6) werden verworfen.
- **Neue Listen ohne Update:** Jede Liste per HTTPS lässt sich als eigene Liste eintragen, in Text, CSV oder JSON. Einen zentralen Katalog, der von selbst wächst, gibt es nicht: Ein fremder Dienst könnte darüber bestimmen, wen dieser Server aussperrt. Die fest eingebauten Quellen ändern sich nur mit einer neuen Panel-Version.
- **KI-Bots:** Die Liste erkennt nur Anbieter, die ihre Adressen veröffentlichen.
- **Cloud-Netze:** Azure, Hetzner und andere fehlen. Der Schalter sperrt auch nützliche Dienste aus diesen Netzen, etwa externes Monitoring.

## Automatische IP-Sperre

Seite *Sicherheit*. Das Panel wertet jede Zeile des Access-Logs aus und sperrt auffällige Adressen auf Port 80 und 443
(eigene `nftables`-Tabelle `pk95proxy_bans`, Dienst `pk95proxy-bans`). Auslöser innerhalb von 10 Minuten:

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
