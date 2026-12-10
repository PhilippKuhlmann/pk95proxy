# Health Checks, Benachrichtigungen und Updates

[Zurück zur Übersicht](../README.md)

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
