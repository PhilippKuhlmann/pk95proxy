#!/bin/sh
# Beispiel: Holt ein Zertifikat per SSH von PK95 Proxy und tauscht es nur aus, wenn es neu ist.
# Läuft auf dem Rechner, der das Zertifikat braucht, zum Beispiel täglich per Cron oder systemd-Timer.
set -eu
umask 077

PANEL=${PANEL:-certsync@192.168.10.95}
DOMAIN=${DOMAIN:-mail.example.de}
ZIEL=${ZIEL:-/etc/ssl/$DOMAIN}
# Unter PK95 Core auf dem Host: EXPORT=/srv/pk95/certs
EXPORT=${EXPORT:-/var/lib/proxypanel/acme-export}
QUELLE=$EXPORT/$DOMAIN

NEU=$(mktemp -d)
trap 'rm -rf "$NEU"' EXIT
scp -q "$PANEL:$QUELLE/fullchain.pem" "$PANEL:$QUELLE/privkey.pem" "$NEU/"

# Bei einer Erneuerung könnte der Abruf genau zwischen die beiden Dateien fallen.
PUB_CERT=$(openssl x509 -in "$NEU/fullchain.pem" -noout -pubkey | sha256sum)
PUB_KEY=$(openssl pkey -in "$NEU/privkey.pem" -pubout | sha256sum)
if [ "$PUB_CERT" != "$PUB_KEY" ]; then
	echo "Schlüssel passt nicht zum Zertifikat, der nächste Lauf versucht es erneut" >&2
	exit 1
fi

cmp -s "$NEU/fullchain.pem" "$ZIEL/fullchain.pem" && exit 0

mkdir -p "$ZIEL"
install -m 0600 "$NEU/privkey.pem" "$ZIEL/privkey.pem"
install -m 0644 "$NEU/fullchain.pem" "$ZIEL/fullchain.pem"
echo "$DOMAIN: neues Zertifikat installiert"

# Hier die Anwendung neu laden, zum Beispiel:
# systemctl reload postfix
