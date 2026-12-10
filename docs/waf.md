# Web Application Firewall (neu in 1.8.0)

[Zurück zur Übersicht](../README.md)

Pro Reverse Proxy eine echte WAF: [Coraza](https://coraza.io) als Caddy-Modul mit dem OWASP Core Rule Set 4. „Häufige
Angriffe blockieren“ (Block Common Exploits) bleibt unverändert daneben bestehen.

- **Nur im Container-Image** für PK95 Core. Die Installation ohne Container nutzt Caddy aus dem Debian-Paket ohne
  WAF-Modul; dort meldet `GET /api/waf/status` `available:false`.
- **Versionen fest:** Caddy, Coraza und CRS stehen in `deploy/caddy/go.mod` (Prüfsummen in `go.sum`). Die
  CRS-Plugins für Ausschlüsse liegen mit Tag und SHA-256 in `deploy/waf/plugins.tsv`. Die Wartung zeigt
  „Coraza (WAF)“ und „OWASP CRS“ unter den Komponenten.
- **Neue Reverse Proxys** starten im Lernmodus („nur erkennen“), Hosts von vor dem Update stehen auf „aus“.

## Vorgehen: erst lernen, dann blocken

1. **Lernmodus (`detect`):** Die WAF prüft jede Anfrage und protokolliert Treffer, lässt aber alles durch. Ein paar
   Tage normal nutzen, auch selten genutzte Funktionen (Uploads, Editor, Verwaltung).
2. **Protokoll ansehen:** Treffer, die zu normaler Nutzung gehören (eigene IP, bekannte Pfade), sind Fehlalarme.
   Für bekannte Anwendungen zuerst das passende **Profil** wählen (Nextcloud, WordPress, DokuWiki, Drupal, phpBB,
   XenForo, phpMyAdmin). Was dann noch bleibt: **Ausnahme anlegen** aus dem Treffer, mit Regel-ID und Pfadpräfix.
   Eine Ausnahme ohne Pfad gilt für den ganzen Host; lieber so eng wie möglich.
3. **Blocken (`block`):** Wenn über einige Tage keine Fehlalarme mehr kommen. Geblockte Anfragen bekommen 403 und
   zählen für die automatische IP-Sperre (Regel „WAF-Blocks“).

Hat ein Host im Lernmodus sehr viele Treffer (100 in 10 Minuten), kommt `proxy.waf.spike` als Hinweis.

## Einstellungen pro Host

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

## API (Core)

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
  [{"id":123,"ts":1764150000000,"host_id":3,"domain":"app.example.com","ip":"203.0.113.9","country":"NL",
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

## WAF-Erweiterungen (1.9.0, Vertrag WAF2)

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

## Zentrale Einstellungen (1.9.0, WAF2.1)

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
