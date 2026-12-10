# Streams

[Zurück zur Übersicht](../README.md)

Die Seite *Streams* leitet TCP- und UDP-Ports weiter, ohne Domain und ohne Zertifikat. Caddy kann das ohne Fremd-Plugin
nicht, darum übernimmt das der eigene Dienst `proxypanel-streams`. Er läuft als `proxypanel` und darf nur zusätzlich Ports
unter 1024 öffnen. Er läuft weiter, wenn das Panel neu startet, wird bei einem Panel-Update aber kurz neu gestartet.

- **Zugriff:** Vorgabe ist „Nur intern“. IP-Sperren und Länderregeln gelten auch hier, bestehende Verbindungen einer
  neu gesperrten Adresse werden getrennt. Länderregeln wirken für Streams auf jedem Port, nicht nur auf 443.
- **Grenzen:** höchstens 1024 Verbindungen pro Stream und 64 pro Adresse, 1024 UDP-Sitzungen. UDP-Sitzungen enden nach 60 Sekunden Stille,
  einzelne UDP-Antworten über 16 KB werden abgeschnitten. Das Ziel sieht die Adresse dieses Servers, nicht die des Besuchers.
- **Gesperrt als Ziel oder Port:** dieser Server selbst als Ziel sowie die Ports 22, 25, 80, 443, 2019 und 8080.
- **Router:** Für den Zugriff aus dem Internet muss der Router den Port an diesen Server weiterleiten.
