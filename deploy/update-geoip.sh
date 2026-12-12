#!/bin/sh
# Lädt die Länder-Datenbank "DB-IP Country Lite" (CC BY 4.0, https://db-ip.com).
set -eu
# PK95PROXY_DATA setzt der Agent im Container, dort kann es noch /var/lib/proxypanel sein.
target=${PK95PROXY_DATA:-/var/lib/pk95proxy}/geoip.mmdb
tmp=$(mktemp "$target.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# Die Datei des neuen Monats erscheint erst im Lauf des Monatsanfangs.
for month in "$(date +%Y-%m)" "$(date -d '1 month ago' +%Y-%m)"; do
	if curl -fsSL --max-time 300 "https://download.db-ip.com/free/dbip-country-lite-$month.mmdb.gz" | gunzip >"$tmp" && [ -s "$tmp" ]; then
		chown pk95proxy:pk95proxy "$tmp"
		chmod 600 "$tmp"
		mv "$tmp" "$target"
		trap - EXIT
		# Im Container (ohne systemd) erkennt "pk95proxy container" die neue Datei selbst
		# und lädt Panel und Ländersperre neu.
		if [ -d /run/systemd/system ]; then
			systemctl try-restart pk95proxy.service
			# Die Ländersperre mit den neuen Netzen laden.
			systemctl start pk95proxy-firewall.service || true
		fi
		echo "GeoIP-Datenbank $month installiert"
		exit 0
	fi
done
echo "GeoIP-Datenbank konnte nicht geladen werden" >&2
exit 1
