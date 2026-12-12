#!/bin/sh
# Stellt eine Installation bis Version 1.11 (technischer Name "proxypanel") auf pk95proxy um:
# Dienste, Benutzer, Gruppen, Verzeichnisse und Programme. install.sh ruft das nach dem Bau auf,
# vor dem Anlegen von Benutzern und Verzeichnissen. Ohne alte Installation tut es nichts, ein
# zweiter Lauf auch nicht.
#
# - Daten werden nur umbenannt (dasselbe Dateisystem), Benutzer- und Gruppen-IDs bleiben, alle
#   Dateirechte passen also weiter. Die Datenbank benennt das Panel beim Start selbst um.
# - /var/lib/proxypanel und /var/lib/proxypanel-agent bleiben als Verweise: für Skripte, die
#   Zertifikate unter /var/lib/proxypanel/acme-export abholen, und für den laufenden Caddy, bis das
#   Panel ihm die Konfiguration mit den neuen Pfaden schickt.
# - Caddy läuft durch, die Länder-, IP- und Blocklisten-Sperren bleiben in nftables aktiv. Das
#   neue Regelwerk löscht die alten Tabellen erst im selben Schritt, in dem es die neuen lädt.
set -eu

root=${PK95PROXY_ROOT:-${PROXYPANEL_ROOT:-}}
old=proxypanel
units=$root/etc/systemd/system

legacy=""
[ ! -f "$units/$old.service" ] || legacy=1
if [ -d "$root/var/lib/$old" ] && [ ! -L "$root/var/lib/$old" ]; then legacy=1; fi
! id "$old" >/dev/null 2>&1 || legacy=1
[ -n "$legacy" ] || exit 0

echo "Stelle die Installation von proxypanel auf pk95proxy um"
trap 'echo "Umstellung abgebrochen. Caddy und die Sperren laufen weiter, das Panel nicht: deploy/install.sh noch einmal starten." >&2' EXIT

# Dauerhaft laufende Dienste und Auslöser anhalten, damit kein Prozess mehr als proxypanel läuft.
# Agent und nächtliches Update nicht anhalten, nur abschalten: Aus ihnen heraus kann dieses
# Skript selbst laufen (Neubau aus dem Panel), ein Stopp beendete es mittendrin.
for u in $old-agent.path $old-bans.path $old-blocklists.path $old-geoip.timer $old-update.timer \
	$old.service $old-streams.service $old-auth.service $old-certexport.service; do
	systemctl stop "$u" 2>/dev/null || true
done

if id "$old" >/dev/null 2>&1 && ! id pk95proxy >/dev/null 2>&1; then
	usermod -l pk95proxy -d /var/lib/pk95proxy "$old"
fi
if getent group "$old" >/dev/null 2>&1 && ! getent group pk95proxy >/dev/null 2>&1; then
	groupmod -n pk95proxy "$old"
fi
if getent group "$old-certs" >/dev/null 2>&1 && ! getent group pk95proxy-certs >/dev/null 2>&1; then
	groupmod -n pk95proxy-certs "$old-certs"
fi

# move <alt> <neu>: Verzeichnis umbenennen, am alten Ort ein Verweis auf das neue.
move() {
	if [ -d "$root$1" ] && [ ! -L "$root$1" ]; then
		if [ -e "$root$2" ] || [ -L "$root$2" ]; then
			echo "$2 gibt es schon neben $1. Bitte prüfen, welches Verzeichnis gilt, und das andere beiseitelegen." >&2
			exit 1
		fi
		mv "$root$1" "$root$2"
	fi
	if [ -d "$root$2" ] && [ ! -e "$root$1" ] && [ ! -L "$root$1" ]; then
		ln -s "$2" "$root$1"
	fi
}
move /var/lib/$old /var/lib/pk95proxy
move /var/lib/$old-agent /var/lib/pk95proxy-agent
if [ -f "$root/var/lib/pk95proxy-agent/$old.prev" ]; then
	mv "$root/var/lib/pk95proxy-agent/$old.prev" "$root/var/lib/pk95proxy-agent/pk95proxy.prev"
fi

for u in "$units/$old".service "$units/$old"-*.service "$units/$old"-*.path "$units/$old"-*.timer; do
	[ -f "$u" ] || continue
	systemctl disable "${u##*/}" 2>/dev/null || true
	rm -f "$u"
done
rm -f "$root/usr/local/bin/$old" "$root/usr/local/sbin/$old-update-geoip"

trap - EXIT
echo "Umstellung fertig: Dienste pk95proxy*, Daten in /var/lib/pk95proxy"
