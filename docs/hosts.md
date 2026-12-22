# Hosts, Fehlerseiten und Verschlüsselung

[Zurück zur Übersicht](../README.md)

## Host-Arten

Unter *Hosts* legst du pro Domain fest, was passiert:

- **Reverse Proxy:** leitet an einen Dienst weiter.
- **Weiterleitung:** schickt Besucher mit 301, 302, 307 oder 308 zu einer anderen Adresse, auf Wunsch mit Pfad und Abfrage.
- **404-Host:** belegt die Domain mit gültigem Zertifikat und antwortet immer mit 404.
- **Statusseite:** zeigt öffentlich, welche der ausgewählten Dienste laufen.

Eine Statusseite ist eine statische Datei, die das Panel jede Minute neu erzeugt und Caddy direkt ausliefert. Das Panel
bleibt so aus dem Internet unerreichbar. Die Seite enthält nur Domains, Zustände, Verfügbarkeit und Zeitpunkte, keine
Ziele, internen Adressen oder Fehlertexte. Fällt das Panel aus, bleibt der letzte Stand stehen, das zeigt der Zeitstempel.

## Standardseite

**Standardseite** unter *Einstellungen → Standardseite*: die Antwort über `http://` (Port 80) für Namen und
IP-Adressen ohne Host. Zur Wahl stehen Fehlerseite 404, eigene HTML-Seite, Weiterleitung und Verbindung
schließen. Über `https://` (Port 443) kommt für solche Namen keine Verbindung zustande: Es gibt kein Zertifikat
für sie, der Verbindungsaufbau scheitert, und die Versuche fehlen in den Zugriffen. Bis 1.12 stellte eine lokale CA
dafür ein Ersatzzertifikat aus (Browser-Warnung, dann die Standardseite); seit 1.13.0 gibt es sie nicht mehr.

## Interne Domains

Für Namen auf `.local`, `.internal`, `.localhost` und `.home.arpa` stellt Let's Encrypt kein Zertifikat aus. Seit
1.13.0 gibt es auch keine lokale CA mehr, die das übernimmt. Ein Host mit solchen Domains ist darüber nur mit
`http://` erreichbar, ohne Weiterleitung auf HTTPS. Das Formular weist beim Eintragen darauf hin, Host-Liste und
*Zertifikate* zeigen „Nur HTTP (interne Domain)“. Mit HTTPS geht es, wenn unter *Zertifikate* ein eigenes Zertifikat
für den Namen liegt, etwa von einer eigenen CA im Heimnetz. Öffentliche Domains im selben Host sind davon nicht
betroffen. Eine Zugriffsliste mit Benutzern lässt sich hier nicht wählen, das Passwort ginge unverschlüsselt durchs
Netz. Bestehende Hosts mit einer solchen Liste zeigen über `http://` statt des Anmeldeformulars einen Hinweis; Adressen,
die die Liste erlaubt, kommen weiter durch.

## Fehlerseiten

Auf der Seite *Fehlerseiten* stellst du ein, was Besucher im Browser sehen, wenn Caddy selbst einen Fehler meldet.
Es gibt vier Gruppen: nicht erreichbar (502, 503, 504), kein Zugriff (401, 403), nicht gefunden (404) und sonstige Fehler. Pro
Gruppe gibt es Titel und Text oder eine eigene HTML-Seite, in der `{{code}}` für den Status steht.

- **Nur für Browser:** Eine Seite bekommt nur, wer HTML annimmt. Apps und APIs erhalten den Status ohne Inhalt.
- **Fehler der Anwendung bleiben:** Sendet ein Dienst selbst eine 500 oder 503, wird sie unverändert durchgereicht.
- **Gilt für alle Hosts:** Eigene Seiten pro Host gibt es nicht.
- **Standardseite:** Unbekannte Domains zeigen die 404-Seite nur, wenn als Standardseite „Fehlerseite 404“ gewählt ist.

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

## Sicherheits-Header und Server-Kennung

**Pro Host** unter *Hosts → Bearbeiten → Erweitert*. Header, die die Anwendung selbst sendet, bleiben unverändert.

- **Standard (Vorgabe):** `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.
- **Streng:** zusätzlich `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy` ohne Kamera, Mikrofon, Standort,
  Zahlung und USB sowie eine `Content-Security-Policy` nur mit `frame-ancestors`, `object-src` und `base-uri`.
  Das kann Einbettungen wie Node-RED im Home-Assistant-Dashboard und die Sprachsteuerung verhindern.

**Für alle Hosts** unter *Sicherheit → Server-Kennung*: entfernt `Server`, `Via`, `X-Powered-By`, `X-AspNet-Version`
und `X-AspNetMvc-Version` aus den Antworten.
