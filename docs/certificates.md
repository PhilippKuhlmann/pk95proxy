# Zertifikate

[Zurück zur Übersicht](../README.md)

Die Seite *Zertifikate* zeigt pro Domain, was Besucher tatsächlich bekommen, und ermittelt das per TLS-Handshake. Eigene
Zertifikate (PEM, auch Wildcard) gelten automatisch für alle passenden Domains. Für solche Domains holt Caddy keines.
Interne Domains (`.local`, `.internal`, `.localhost`, `.home.arpa`) laufen ohne eigenes Zertifikat nur über HTTP und
stehen hier als „Nur HTTP (interne Domain)“, siehe [Interne Domains](hosts.md#interne-domains).

## Let's Encrypt für andere Anwendungen

Unter *Zertifikate → Let's Encrypt für andere Anwendungen* legst du Zertifikate für beliebige Domains an, auch ohne passenden Host, und lädst
`fullchain.pem` und `privkey.pem` herunter. Caddy holt und erneuert sie wie alle anderen. Zertifikate der Hosts lassen sich so ebenfalls herunterladen.

- **Voraussetzung:** Die Domain zeigt per DNS auf diesen Server, Port 80 ist aus dem Internet erreichbar. Geprüft wird über HTTP, darum eine Domain pro Eintrag und keine Wildcards. Das Panel prüft vorab nur, ob es einen DNS-Eintrag gibt. Bei einem Wildcard-Eintrag besteht jeder Name diese Prüfung, und Let's Encrypt stellt sofort aus.
- **Erneuerung:** Caddy erneuert von selbst, deine Anwendung bekommt das aber nicht mit. Du bekommst eine Benachrichtigung, sobald ein neues Zertifikat bereitliegt, und musst es dort austauschen.
- **Export:** Die Dateien kopiert der Dienst `pk95proxy-certexport`. Er läuft als `caddy`, ohne Netz, und das Panel selbst kommt nicht an Caddys Speicher.
- **Schlüssel:** Der Download ist nur angemeldet möglich und wird im Journal des Panels protokolliert. Das Panel läuft über HTTP, der Schlüssel geht beim Download also unverschlüsselt durchs Netz. Der Ordner `/var/lib/pk95proxy/acme-export` enthält private Schlüssel im Klartext.
- **Öffentlich sichtbar:** Jede Domain steht danach dauerhaft in den öffentlichen Zertifikatslogs.
- **Abholen per Skript:** Die Dateien liegen unter `/var/lib/pk95proxy/acme-export/<domain>/fullchain.pem` und `privkey.pem`, der Pfad bleibt bei Erneuerungen gleich. Lesen dürfen root und die Gruppe `pk95proxy-certs`. Diese Gruppe sieht die Schlüssel aller hier angelegten Zertifikate, aber nicht die Datenbank, Caddys Speicher oder hochgeladene Schlüssel. `status.json` im selben Ordner nennt Fingerprint und Ablaufdatum. Ein geprüftes Beispiel steht in `deploy/fetch-cert.example.sh`.

  ```bash
  useradd --create-home --shell /bin/sh --groups pk95proxy-certs certsync
  ```

  In `~certsync/.ssh/authorized_keys` den Schlüssel mit `restrict` eintragen: `restrict ssh-ed25519 AAAA… name@rechner`. Das sperrt Weiterleitungen und Terminal, einzelne Befehle bleiben möglich.

**Eigene Zertifikate hochladen:**

- **Prüfung beim Hochladen:** Schlüssel passt zum Zertifikat, nicht abgelaufen, Domains vorhanden, RSA mindestens 2048 Bit,
  kein passwortgeschützter Schlüssel. Selbstsignierte Zertifikate sind erlaubt und werden gekennzeichnet.
- **Speicherort:** `/var/lib/pk95proxy/caddy/certs`, lesbar für Panel und Caddy. Die API gibt den Schlüssel nie zurück.
  Backups dieses Ordners enthalten also private Schlüssel im Klartext.
- **Ablauf:** Warnung per Benachrichtigung 30, 14, 7 Tage und 1 Tag vorher, bei automatischen Zertifikaten 7 Tage und 1 Tag vorher.
  Ein abgelaufenes eigenes Zertifikat wird aus Caddy entfernt, für öffentliche Domains übernimmt dann wieder Let's Encrypt.

## Zertifikate per SCP abholen (Core, neu in 1.7.0)

Die Zertifikate unter *Let's Encrypt für andere Anwendungen* lassen sich auch unter Core per SCP abholen, direkt vom
LXC, auf dem Core läuft. Core bindet den Export-Ordner des Containers dafür zusätzlich auf dem Host ein:

| Ort | Pfad |
|---|---|
| Host (LXC) | `/srv/pk95/certs/<domain>/fullchain.pem`, `privkey.pem`, `/srv/pk95/certs/status.json` |
| Container | `/var/lib/pk95proxy/acme-export/…` (Bind-Mount von `/srv/pk95/certs` über das Daten-Volume) |

- **Gruppe:** `PK95PROXY_CERTS_GID` legt die Nummer der Gruppe `pk95proxy-certs` im Container fest. Sie muss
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

Einrichten auf dem Host (Beispiel mit der Gruppen-ID 2001, Core setzt `PK95PROXY_CERTS_GID=2001`):

```bash
groupadd --gid 2001 pk95-certs
useradd --create-home --shell /bin/sh --groups pk95-certs certsync
```

In `~certsync/.ssh/authorized_keys` den Schlüssel mit `restrict` eintragen: `restrict ssh-ed25519 AAAA… name@rechner`.
`/srv/pk95` muss für `certsync` durchsuchbar sein (`x`), lesen kann er nur `certs`. Abholen auf dem Rechner, der das
Zertifikat braucht:

```bash
scp certsync@192.0.2.50:/srv/pk95/certs/mail.example.com/fullchain.pem certsync@192.0.2.50:/srv/pk95/certs/mail.example.com/privkey.pem /etc/ssl/mail.example.com/
```

Für den regelmäßigen Abruf mit Prüfung und Austausch nur bei neuem Zertifikat:

```bash
PANEL=certsync@192.0.2.50 EXPORT=/srv/pk95/certs DOMAIN=mail.example.com sh fetch-cert.example.sh
```
