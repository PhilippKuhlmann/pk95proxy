#!/bin/sh
# Container-Start (PK95 Core): Verzeichnisse und Rechte wie deploy/install.sh, danach übernimmt
# "pk95proxy container" die Rolle von systemd. Läuft bei jedem Start, also idempotent.
set -eu

# Datenverzeichnisse: /var/lib/pk95proxy und /var/lib/pk95proxy-agent, mit dem Katalog von Core
# bis Proxy 1.11 noch /var/lib/proxypanel und /var/lib/proxypanel-agent. Das Programm entscheidet
# (legacy.go), damit Entrypoint und Dienste dieselben Verzeichnisse nehmen.
eval "$(/usr/local/bin/pk95proxy paths)"

# Demo-Modus (PK95_DEMO ohne Core): nichts im Datenvolume anlegen oder ändern. Die Demo legt ihre
# Daten bei jedem Start neu in einem temporären Verzeichnis an.
if [ "${DEMO:-}" = 1 ]; then
	exec /usr/local/bin/pk95proxy container
fi

# certs-gid:begin
# Gruppen-ID für die Zertifikate anderer Anwendungen (acme-export). Core bindet den Ordner auch auf
# dem Host ein (/srv/pk95/certs), dort muss die Gruppe dieselbe Nummer haben. Ohne Angabe bleibt die
# Nummer aus dem Image.
# Früher PROXYPANEL_CERTS_GID, das gilt weiter, solange die neue Variable fehlt.
PK95PROXY_CERTS_GID=${PK95PROXY_CERTS_GID:-${PROXYPANEL_CERTS_GID:-}}
if [ -n "$PK95PROXY_CERTS_GID" ]; then
	case "$PK95PROXY_CERTS_GID" in
	*[!0-9]* | 0*)
		echo "PK95PROXY_CERTS_GID muss eine Zahl ab 1 sein: $PK95PROXY_CERTS_GID" >&2
		exit 1
		;;
	esac
	current=$(getent group pk95proxy-certs | cut -d: -f3)
	if [ "$current" != "$PK95PROXY_CERTS_GID" ]; then
		taken=$(getent group "$PK95PROXY_CERTS_GID" | cut -d: -f1 || true)
		if [ -n "$taken" ]; then
			echo "PK95PROXY_CERTS_GID $PK95PROXY_CERTS_GID gehört im Container schon der Gruppe $taken" >&2
			exit 1
		fi
		groupmod -g "$PK95PROXY_CERTS_GID" pk95proxy-certs
	fi
fi
# certs-gid:end

install -d -o pk95proxy -g caddy -m 0711 "$DATA"
install -d -o pk95proxy -g caddy -m 2750 "$DATA/caddy"
install -d -o pk95proxy -g caddy -m 2750 "$DATA/caddy/certs" "$DATA/caddy/status"
# Auch als eigener Mountpunkt (Bind-Mount von /srv/pk95/certs), der beim ersten Start leer ist und root
# gehört. setgid: Neue Ordner und Dateien erben die Gruppe, auch nach einer neuen Gruppen-ID. Die
# Dateien füllt der Exportdienst beim Start neu.
install -d -o caddy -g pk95proxy-certs -m 2750 "$DATA/acme-export"
chown -R caddy:pk95proxy-certs "$DATA/acme-export"
find "$DATA/acme-export" -mindepth 1 -type d -exec chmod 2750 {} +
find "$DATA/acme-export" -type f -exec chmod 0640 {} +
install -d -o pk95proxy -g pk95proxy -m 0700 "$DATA/tmp"
install -d -o pk95proxy -g pk95proxy -m 0700 "$DATA/streams" "$DATA/auth"
install -d -o root -g pk95proxy -m 0750 "$AGENT"
install -d -o pk95proxy -g pk95proxy -m 0750 "$AGENT/request"
install -d -o caddy -g caddy -m 0750 /var/log/caddy
install -d -o caddy -g caddy -m 0700 /var/lib/caddy
if [ ! -f "$DATA/caddy/caddy.json" ]; then
	printf '{}\n' | install -o pk95proxy -g caddy -m 0640 /dev/stdin "$DATA/caddy/caddy.json"
fi
chgrp caddy "$DATA/caddy/caddy.json"

# Nach einem Umzug (Dateien von einem anderen System) gehören Datenbank und Zertifikate
# womöglich fremden Benutzer-IDs. Nur das korrigieren, was nicht schon passt.
find "$DATA" -maxdepth 1 \( -name 'pk95proxy.db*' -o -name 'proxypanel.db*' -o -name 'geoip.mmdb' -o -name 'initial-admin-password' \) \
	! -user pk95proxy -exec chown pk95proxy:pk95proxy {} +
find "$DATA/streams" "$DATA/auth" "$DATA/tmp" ! -user pk95proxy -exec chown pk95proxy:pk95proxy {} +
find /var/lib/caddy ! -user caddy -exec chown caddy:caddy {} +

exec /usr/local/bin/pk95proxy container
