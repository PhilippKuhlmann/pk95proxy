#!/bin/sh
# Container-Start (PK95 Core): Verzeichnisse und Rechte wie deploy/install.sh, danach übernimmt
# "proxypanel container" die Rolle von systemd. Läuft bei jedem Start, also idempotent.
set -eu

# certs-gid:begin
# Gruppen-ID für die Zertifikate anderer Anwendungen (acme-export). Core bindet den Ordner auch auf
# dem Host ein (/srv/pk95/certs), dort muss die Gruppe dieselbe Nummer haben. Ohne Angabe bleibt die
# Nummer aus dem Image.
if [ -n "${PROXYPANEL_CERTS_GID:-}" ]; then
	case "$PROXYPANEL_CERTS_GID" in
	*[!0-9]* | 0*)
		echo "PROXYPANEL_CERTS_GID muss eine Zahl ab 1 sein: $PROXYPANEL_CERTS_GID" >&2
		exit 1
		;;
	esac
	current=$(getent group proxypanel-certs | cut -d: -f3)
	if [ "$current" != "$PROXYPANEL_CERTS_GID" ]; then
		taken=$(getent group "$PROXYPANEL_CERTS_GID" | cut -d: -f1 || true)
		if [ -n "$taken" ]; then
			echo "PROXYPANEL_CERTS_GID $PROXYPANEL_CERTS_GID gehört im Container schon der Gruppe $taken" >&2
			exit 1
		fi
		groupmod -g "$PROXYPANEL_CERTS_GID" proxypanel-certs
	fi
fi
# certs-gid:end

install -d -o proxypanel -g caddy -m 0711 /var/lib/proxypanel
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy/certs /var/lib/proxypanel/caddy/status
# Auch als eigener Mountpunkt (Bind-Mount von /srv/pk95/certs), der beim ersten Start leer ist und root
# gehört. setgid: Neue Ordner und Dateien erben die Gruppe, auch nach einer neuen Gruppen-ID. Die
# Dateien füllt der Exportdienst beim Start neu.
install -d -o caddy -g proxypanel-certs -m 2750 /var/lib/proxypanel/acme-export
chown -R caddy:proxypanel-certs /var/lib/proxypanel/acme-export
find /var/lib/proxypanel/acme-export -mindepth 1 -type d -exec chmod 2750 {} +
find /var/lib/proxypanel/acme-export -type f -exec chmod 0640 {} +
install -d -o proxypanel -g proxypanel -m 0700 /var/lib/proxypanel/tmp
install -d -o proxypanel -g proxypanel -m 0700 /var/lib/proxypanel/streams /var/lib/proxypanel/auth
install -d -o root -g proxypanel -m 0750 /var/lib/proxypanel-agent
install -d -o proxypanel -g proxypanel -m 0750 /var/lib/proxypanel-agent/request
install -d -o caddy -g caddy -m 0750 /var/log/caddy
install -d -o caddy -g caddy -m 0700 /var/lib/caddy
if [ ! -f /var/lib/proxypanel/caddy/caddy.json ]; then
	printf '{}\n' | install -o proxypanel -g caddy -m 0640 /dev/stdin /var/lib/proxypanel/caddy/caddy.json
fi
chgrp caddy /var/lib/proxypanel/caddy/caddy.json

# Nach einem Umzug (Dateien von einem anderen System) gehören Datenbank und Zertifikate
# womöglich fremden Benutzer-IDs. Nur das korrigieren, was nicht schon passt.
find /var/lib/proxypanel -maxdepth 1 \( -name 'proxypanel.db*' -o -name 'geoip.mmdb' -o -name 'initial-admin-password' \) \
	! -user proxypanel -exec chown proxypanel:proxypanel {} +
find /var/lib/proxypanel/streams /var/lib/proxypanel/auth /var/lib/proxypanel/tmp ! -user proxypanel -exec chown proxypanel:proxypanel {} +
find /var/lib/caddy ! -user caddy -exec chown caddy:caddy {} +

exec /usr/local/bin/proxypanel container
