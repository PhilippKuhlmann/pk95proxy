#!/bin/sh
# Lädt die Länder-Datenbank "DB-IP Country Lite" (CC BY 4.0, https://db-ip.com).
set -eu
target=/var/lib/proxypanel/geoip.mmdb
tmp=$(mktemp "$target.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# Die Datei des neuen Monats erscheint erst im Lauf des Monatsanfangs.
for month in "$(date +%Y-%m)" "$(date -d '1 month ago' +%Y-%m)"; do
	if curl -fsSL --max-time 300 "https://download.db-ip.com/free/dbip-country-lite-$month.mmdb.gz" | gunzip >"$tmp" && [ -s "$tmp" ]; then
		chown proxypanel:proxypanel "$tmp"
		chmod 600 "$tmp"
		mv "$tmp" "$target"
		trap - EXIT
		systemctl try-restart proxypanel.service
		# Die Ländersperre mit den neuen Netzen laden.
		systemctl start proxypanel-firewall.service || true
		echo "GeoIP-Datenbank $month installiert"
		exit 0
	fi
done
echo "GeoIP-Datenbank konnte nicht geladen werden" >&2
exit 1
