# Zugriffslisten

[Zurück zur Übersicht](../README.md)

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

Geräte, die den Router statt des internen DNS (etwa AdGuard) nutzen, kommen per Hairpin-NAT mit der Adresse des Routers an (etwa `192.0.2.1`) und zählen damit als intern.

**Listen ohne Benutzer** prüft Caddy selbst, ohne Anmeldedienst und ohne Login-Seite. Sie laufen also auch, wenn der Dienst ausfällt, und vertragen sich mit HTTP ohne HTTPS-Zwang.

- **Login-Seite statt Dialog:** Ein eigener Dienst `proxypanel-auth` zeigt sie. Er lauscht nur auf `127.0.0.1:8081` und hat keine
  Verwaltungsfunktionen, das Panel bleibt aus dem Internet unerreichbar. Abmelden geht unter `/.proxypanel-auth/logout` auf dem jeweiligen Host.
- **Sitzungen:** Signiertes Cookie (HMAC-SHA-256) mit `HttpOnly`, `Secure` und `SameSite=Lax`, gültig für genau diesen Host und einstellbar von einer Stunde bis 30 Tage.
  Ein neues Passwort oder das Löschen des Benutzers beendet die Sitzung, Abmelden löscht nur das Cookie im Browser. Das Cookie wird nicht an den Dienst weitergegeben.
- **Schutz:** Nach 8 Fehlversuchen ist die Adresse 15 Minuten gesperrt, Fehlversuche zählen auch für die automatische IP-Sperre.
  Fällt der Dienst aus, antworten geschützte Hosts mit 502, sie stehen also nie offen.
- **Grenzen:** Apps und Schnittstellen können sich nicht auf einer Webseite anmelden, sie brauchen „Eine Bedingung genügt“ mit erlaubter Adresse. Eine Liste
  verlangt HTTPS und lässt sich nicht mit dem einfachen Passwortschutz kombinieren. Der Dienst selbst erfährt nicht, wer angemeldet ist, und jeder Host verlangt eine eigene Anmeldung.
