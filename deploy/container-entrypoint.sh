#!/bin/sh
# Container-Start (PK95 Core): Verzeichnisse und Rechte wie deploy/install.sh, danach übernimmt
# "proxypanel container" die Rolle von systemd. Läuft bei jedem Start, also idempotent.
set -eu

install -d -o proxypanel -g caddy -m 0711 /var/lib/proxypanel
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy
install -d -o proxypanel -g caddy -m 2750 /var/lib/proxypanel/caddy/certs /var/lib/proxypanel/caddy/status
install -d -o caddy -g proxypanel-certs -m 2750 /var/lib/proxypanel/acme-export
chgrp -R proxypanel-certs /var/lib/proxypanel/acme-export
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
