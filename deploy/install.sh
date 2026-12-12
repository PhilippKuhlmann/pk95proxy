#!/bin/sh
# Installiert oder aktualisiert PK95 Proxy. Erwartet ein installiertes Caddy.
# Aufruf aus dem Projektordner: sh deploy/install.sh
set -eu
cd "$(dirname "$0")/.."

# Bricht ab, bevor etwas verändert wird, wenn das Panel fremde Seiten ersetzen würde.
sh deploy/preflight.sh

# Bis 1.11 hießen die Variablen PROXYPANEL_*, so ruft auch der Agent einer älteren Version auf.
PK95PROXY_GO=${PK95PROXY_GO:-${PROXYPANEL_GO:-}}
PK95PROXY_UPDATE_DEPS=${PK95PROXY_UPDATE_DEPS:-${PROXYPANEL_UPDATE_DEPS:-}}

# Neueste Go-Version, sie enthält die aktuellen Sicherheitskorrekturen der Standardbibliothek.
PK95PROXY_GO=${PK95PROXY_GO:-$(curl -fsS -m 15 'https://go.dev/VERSION?m=text' | head -1 || true)}
case "$PK95PROXY_GO" in
go[0-9]*) ;;
*) PK95PROXY_GO=auto ;;
esac

# Im Speicherkäfig: Der erste Bau braucht viel RAM, ein Abbruch darf den Proxy nicht treffen.
rm -f pk95proxy.new
systemd-run --wait --collect --quiet --pipe --working-directory="$(pwd)" \
	-p MemoryMax=800M -p MemorySwapMax=0 -p CPUQuota=150% -p Nice=15 \
	-E HOME=/root -E PATH="$PATH" -E GOFLAGS=-p=1 -E GOGC=50 -E GOTOOLCHAIN="$PK95PROXY_GO" \
	-E PK95PROXY_UPDATE_DEPS="${PK95PROXY_UPDATE_DEPS:-}" \
	sh deploy/build.sh
mv pk95proxy.new pk95proxy

# Installation bis 1.11 (proxypanel): Dienste, Benutzer und Verzeichnisse umstellen. Erst nach
# dem Bau, ein Fehler dort lässt die alte Installation unberührt.
sh deploy/migrate-name.sh

id pk95proxy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/pk95proxy --shell /usr/sbin/nologin --groups caddy pk95proxy

# Caddy muss nur die eigene Konfiguration lesen können, nicht die Datenbank.
install -d -o pk95proxy -g caddy -m 0711 /var/lib/pk95proxy
# setgid: Vom Panel geschriebene Dateien gehören so automatisch der Gruppe caddy.
install -d -o pk95proxy -g caddy -m 2750 /var/lib/pk95proxy/caddy
install -d -o pk95proxy -g caddy -m 2750 /var/lib/pk95proxy/caddy/certs /var/lib/pk95proxy/caddy/status
# Schreibt der Export-Dienst als caddy. Lesen dürfen das Panel und Skripte über eine eigene Gruppe:
# Die Gruppe caddy käme auch an die hochgeladenen Schlüssel in caddy/certs.
getent group pk95proxy-certs >/dev/null || groupadd --system pk95proxy-certs
install -d -o caddy -g pk95proxy-certs -m 2750 /var/lib/pk95proxy/acme-export
chgrp -R pk95proxy-certs /var/lib/pk95proxy/acme-export
chgrp -f caddy /var/lib/pk95proxy/caddy/caddy.json || true
install -d -o pk95proxy -g pk95proxy -m 0700 /var/lib/pk95proxy/tmp
install -d -o pk95proxy -g pk95proxy -m 0700 /var/lib/pk95proxy/streams /var/lib/pk95proxy/auth
# Der Agent schreibt als Root, das Panel darf hier nur lesen. Das Unterverzeichnis
# für Aufträge gehört dem Panel, das Elternverzeichnis lässt sich so nicht austauschen.
install -d -o root -g pk95proxy -m 0750 /var/lib/pk95proxy-agent
install -d -o pk95proxy -g pk95proxy -m 0750 /var/lib/pk95proxy-agent/request
install -d -o caddy -g caddy -m 0750 /var/log/caddy
if [ ! -f /var/lib/pk95proxy/caddy/caddy.json ]; then
	printf '{}\n' | install -o pk95proxy -g caddy -m 0640 /dev/stdin /var/lib/pk95proxy/caddy/caddy.json
fi

install -m 0755 pk95proxy /usr/local/bin/pk95proxy
rm -f pk95proxy
install -m 0755 deploy/update-geoip.sh /usr/local/sbin/pk95proxy-update-geoip
install -m 0644 deploy/pk95proxy.service deploy/pk95proxy-geoip.service deploy/pk95proxy-geoip.timer \
	deploy/pk95proxy-agent.service deploy/pk95proxy-agent.path \
	deploy/pk95proxy-update.service deploy/pk95proxy-update.timer deploy/pk95proxy-firewall.service \
	deploy/pk95proxy-bans.path deploy/pk95proxy-bans.service deploy/pk95proxy-streams.service deploy/pk95proxy-auth.service deploy/pk95proxy-certexport.service deploy/pk95proxy-blocklists.path deploy/pk95proxy-blocklists.service /etc/systemd/system/
install -d /etc/systemd/system/caddy.service.d
install -m 0644 deploy/caddy-override.conf /etc/systemd/system/caddy.service.d/override.conf

# Dieser Dienst wartet bis zum Timeout auf Netzwerke, die networkd verwaltet. Unter
# ifupdown sind das keine, Caddy würde bei jedem Boot rund 2 Minuten warten.
if ! networkctl list --no-legend 2>/dev/null | grep -qvE 'unmanaged'; then
	systemctl disable --now systemd-networkd-wait-online.service 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable caddy.service pk95proxy.service pk95proxy-geoip.timer pk95proxy-agent.path pk95proxy-update.timer pk95proxy-firewall.service pk95proxy-bans.path pk95proxy-blocklists.path pk95proxy-streams.service pk95proxy-auth.service pk95proxy-certexport.service
# Caddy nicht neu starten: Das Panel überträgt die Konfiguration im laufenden Betrieb,
# bestehende Verbindungen der Hosts bleiben so erhalten.
systemctl start caddy.service
systemctl restart pk95proxy.service
# Trennt kurz laufende Stream-Verbindungen, nur so kommen Sicherheitskorrekturen auch dort an.
systemctl restart pk95proxy-streams.service
# Sitzungen sind signiert und überstehen den Neustart, Besucher bleiben angemeldet.
systemctl restart pk95proxy-auth.service
systemctl restart pk95proxy-certexport.service
systemctl start pk95proxy-geoip.timer pk95proxy-agent.path pk95proxy-update.timer pk95proxy-bans.path pk95proxy-blocklists.path
# Sperren neu laden, das ersetzt auch die nftables-Tabellen unter dem früheren Namen. Ohne Warten:
# Läuft install.sh aus dem Agenten heraus, hält der die Sperre, die dieser Lauf braucht.
systemctl start --no-block pk95proxy-firewall.service

[ -f /var/lib/pk95proxy/geoip.mmdb ] || /usr/local/sbin/pk95proxy-update-geoip || true

echo "Fertig. Oberfläche: http://$(hostname -I | awk '{print $1}'):8080"
if [ -f /var/lib/pk95proxy/initial-admin-password ]; then
	echo "Benutzer: admin, Startpasswort steht in /var/lib/pk95proxy/initial-admin-password"
fi
