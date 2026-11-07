#!/bin/sh
# Installiert oder aktualisiert Proxypanel. Erwartet ein installiertes Caddy.
# Aufruf aus dem Projektordner: sh deploy/install.sh
set -eu
cd "$(dirname "$0")/.."

# Bricht ab, bevor etwas verändert wird, wenn das Panel fremde Seiten ersetzen würde.
sh deploy/preflight.sh

# Neueste Go-Version, sie enthält die aktuellen Sicherheitskorrekturen der Standardbibliothek.
PROXYPANEL_GO=${PROXYPANEL_GO:-$(curl -fsS -m 15 'https://go.dev/VERSION?m=text' | head -1 || true)}
case "$PROXYPANEL_GO" in
go[0-9]*) ;;
*) PROXYPANEL_GO=auto ;;
esac

# Im Speicherkäfig: Der erste Bau braucht viel RAM, ein Abbruch darf den Proxy nicht treffen.
rm -f proxypanel.new
systemd-run --wait --collect --quiet --pipe --working-directory="$(pwd)" \
	-p MemoryMax=800M -p MemorySwapMax=0 -p CPUQuota=150% -p Nice=15 \
	-E HOME=/root -E PATH="$PATH" -E GOFLAGS=-p=1 -E GOGC=50 -E GOTOOLCHAIN="$PROXYPANEL_GO" \
	-E PROXYPANEL_UPDATE_DEPS="${PROXYPANEL_UPDATE_DEPS:-}" \
	sh deploy/build.sh
mv proxypanel.new proxypanel

id proxypanel >/dev/null 2>&1 || useradd --system --home-dir /var/lib/proxypanel --shell /usr/sbin/nologin --groups caddy proxypanel

# Caddy muss nur die eigene Konfiguration lesen können, nicht die Datenbank.
install -d -o proxypanel -g caddy -m 0711 /var/lib/proxypanel
# setgid: Vom Panel geschriebene Dateien gehören so automatisch der Gruppe caddy.
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy/certs /var/lib/proxypanel/caddy/status
# Schreibt der Export-Dienst als caddy. Lesen dürfen das Panel und Skripte über eine eigene Gruppe:
# Die Gruppe caddy käme auch an die hochgeladenen Schlüssel in caddy/certs.
getent group proxypanel-certs >/dev/null || groupadd --system proxypanel-certs
install -d -o caddy -g proxypanel-certs -m 2750 /var/lib/proxypanel/acme-export
chgrp -R proxypanel-certs /var/lib/proxypanel/acme-export
chgrp -f caddy /var/lib/proxypanel/caddy/caddy.json || true
install -d -o proxypanel -g proxypanel -m 0700 /var/lib/proxypanel/tmp
install -d -o proxypanel -g proxypanel -m 0700 /var/lib/proxypanel/streams /var/lib/proxypanel/auth
# Der Agent schreibt als Root, das Panel darf hier nur lesen. Das Unterverzeichnis
# für Aufträge gehört dem Panel, das Elternverzeichnis lässt sich so nicht austauschen.
install -d -o root -g proxypanel -m 0750 /var/lib/proxypanel-agent
install -d -o proxypanel -g proxypanel -m 0750 /var/lib/proxypanel-agent/request
install -d -o caddy -g caddy -m 0750 /var/log/caddy
if [ ! -f /var/lib/proxypanel/caddy/caddy.json ]; then
	printf '{}\n' | install -o proxypanel -g caddy -m 0640 /dev/stdin /var/lib/proxypanel/caddy/caddy.json
fi

install -m 0755 proxypanel /usr/local/bin/proxypanel
rm -f proxypanel
install -m 0755 deploy/update-geoip.sh /usr/local/sbin/proxypanel-update-geoip
install -m 0644 deploy/proxypanel.service deploy/proxypanel-geoip.service deploy/proxypanel-geoip.timer \
	deploy/proxypanel-agent.service deploy/proxypanel-agent.path \
	deploy/proxypanel-update.service deploy/proxypanel-update.timer deploy/proxypanel-firewall.service \
	deploy/proxypanel-bans.path deploy/proxypanel-bans.service deploy/proxypanel-streams.service deploy/proxypanel-auth.service deploy/proxypanel-certexport.service deploy/proxypanel-blocklists.path deploy/proxypanel-blocklists.service /etc/systemd/system/
install -d /etc/systemd/system/caddy.service.d
install -m 0644 deploy/caddy-override.conf /etc/systemd/system/caddy.service.d/override.conf

# Dieser Dienst wartet bis zum Timeout auf Netzwerke, die networkd verwaltet. Unter
# ifupdown sind das keine, Caddy würde bei jedem Boot rund 2 Minuten warten.
if ! networkctl list --no-legend 2>/dev/null | grep -qvE 'unmanaged'; then
	systemctl disable --now systemd-networkd-wait-online.service 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable caddy.service proxypanel.service proxypanel-geoip.timer proxypanel-agent.path proxypanel-update.timer proxypanel-firewall.service proxypanel-bans.path proxypanel-blocklists.path proxypanel-streams.service proxypanel-auth.service proxypanel-certexport.service
# Caddy nicht neu starten: Das Panel überträgt die Konfiguration im laufenden Betrieb,
# bestehende Verbindungen der Hosts bleiben so erhalten.
systemctl start caddy.service
systemctl restart proxypanel.service
# Trennt kurz laufende Stream-Verbindungen, nur so kommen Sicherheitskorrekturen auch dort an.
systemctl restart proxypanel-streams.service
# Sitzungen sind signiert und überstehen den Neustart, Besucher bleiben angemeldet.
systemctl restart proxypanel-auth.service
systemctl restart proxypanel-certexport.service
systemctl start proxypanel-geoip.timer proxypanel-agent.path proxypanel-update.timer proxypanel-bans.path proxypanel-blocklists.path

[ -f /var/lib/proxypanel/geoip.mmdb ] || /usr/local/sbin/proxypanel-update-geoip || true

echo "Fertig. Oberfläche: http://$(hostname -I | awk '{print $1}'):8080"
if [ -f /var/lib/proxypanel/initial-admin-password ]; then
	echo "Benutzer: admin, Startpasswort steht in /var/lib/proxypanel/initial-admin-password"
fi
