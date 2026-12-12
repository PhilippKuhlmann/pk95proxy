# Statistik und Zugriffe

[Zurück zur Übersicht](../README.md)

## Download und Upload

Die *Übersicht* zeigt die Datenmenge aus Sicht der Besucher: **Download** sind die von Caddy ausgelieferten Daten,
**Upload** die an Caddy gesendeten. Beide Diagramme haben eine eigene Skala, weil sich die Werte oft um ein Vielfaches
unterscheiden. Gezählt werden nur Inhalte ohne Header und TLS, auch Zugriffe aus dem LAN. Der Wert passt deshalb nicht zur
Anzeige des Routers.

## Zugriffe nach Client filtern (neu in 1.3.0)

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

## Echte Aufrufe pro Host und Tag (neu in 1.4.0)

Ein Seitenaufruf ist ein `GET` mit Status 2xx oder 304, dessen Antwort `Content-Type: text/html` trägt. Den
Content-Type liest das Panel aus `resp_headers` im Access-Log von Caddy, das Log braucht dafür keine Änderung.
Livewire- und XHR-Antworten (JSON) und Assets zählen damit nicht. Eine 304-Antwort trägt meist keinen
Content-Type; dann entscheidet der Pfad wie bei der Schätzung unten. Jeder Zugriff hat dafür die Spalte
`is_page`, auch in `/api/requests`. In Core zeigt die Seite „Aufrufe“ die Zahlen; `/core/manifest` kündigt sie
im Menü direkt nach „Hosts“ an (`views`).

**`GET /api/hosts/daily?days=7|30&host=<optional>&hide_bots=1&exclude_client=<wiederholbar>`**

```json
{"days":["2026-11-08",…],"from":…,"to":…,"since_page_tracking":"2026-11-14","computed_at":…,
 "hosts":[{"host":"doku.example.com","host_type":"configured","total":{"pages":812,"visitors":41,"requests":15230},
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

## Besucher eines Tages (neu in 1.5.0)

Ein Klick auf eine Zelle (Host × Tag) in „Aufrufe“ zeigt, wer die Besucher waren und welche URLs jeder aufgerufen
hat, damit sich beurteilen lässt, ob es echte Besucher waren.

**`GET /api/hosts/visitors?host=<Domain>&date=JJJJ-MM-TT&hide_bots=1&exclude_client=<wiederholbar>&pages_only=1`**

```json
{"host":"app.example.com","host_type":"configured","date":"2026-11-14","from":…,"to":…,"estimated":false,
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

**Zugriffe ohne Host (`host_type`).** Für Namen ohne eingerichteten Host antwortet Caddy über `http://` mit der
Standardseite und protokolliert den Host-Header, wie er kam. Wer die öffentliche IP direkt aufruft (Scanner,
`http://<IP>` im Browser), erscheint deshalb mit der IP als Host, in „Aufrufe“ wie in den Zugriffen. Über `https://`
scheitern solche Aufrufe seit 1.13.0 schon beim Verbindungsaufbau und erscheinen nicht. Seit 1.5.0 tragen die Hosts in
`/api/hosts/daily` und die Antwort von `/api/hosts/visitors` das Feld `host_type`:

| `host_type`  | Bedeutung                                                      |
|--------------|----------------------------------------------------------------|
| `configured` | Domain eines eingerichteten Hosts (auch über einen Wildcard)   |
| `ip`         | direkt auf eine IP-Adresse, ohne Domain                        |
| `none`       | ohne Host-Header (`host` ist leer)                             |
| `unknown`    | ein Name, für den es keinen Host gibt                          |

Core zeigt `ip` und `none` als „ohne Host / direkte IP“. Die Zugriffe bleiben in der Statistik, `host` bleibt
unverändert, so lässt sich jeder Eintrag weiter filtern.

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

**Was der CI-Job prüft:** Die Zeiten schwanken je nach Runner stark. Derselbe Commit brauchte für
`/api/stats` 30d verdichtet einmal 0,76 s und einmal 1,35 s, die Rohabfrage im selben Lauf 56 s und 86 s.
- **Scheitern:** wenn verdichtet ohne Filter bei 7d oder 30d weniger als 15-mal schneller ist als roh auf
  demselben Runner. Gemessen waren 42–59 (7d) und 59–84 (30d); fällt die Verdichtung aus, liegt der Faktor
  nahe 1.
- **Nur Warnung:** die Ziele 24h unter 0,5 s und 7d/30d unter 1 s. Sie erscheinen als Annotation im Lauf.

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
