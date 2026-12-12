#!/bin/sh
# Vorabprüfung von install.sh, läuft vor dem ersten Eingriff.
#
# Das Panel überträgt beim Start seine eigene Konfiguration an Caddy und ersetzt damit alles,
# was dort läuft. Auf einem Server mit eigenen Seiten wären die sofort weg, darum bricht die
# Installation dort ab. PK95PROXY_TAKEOVER=1 erlaubt die Übernahme eines fremden Caddy.
set -eu

root=${PK95PROXY_ROOT:-${PROXYPANEL_ROOT:-}}
# Der frühere Name der Variable (bis 1.11) gilt weiter.
PK95PROXY_TAKEOVER=${PK95PROXY_TAKEOVER:-${PROXYPANEL_TAKEOVER:-}}
override=$root/etc/systemd/system/caddy.service.d/override.conf
caddyfile=$root/etc/caddy/Caddyfile

# Bereits umgestellt: Das ist ein Update, auch das aus dem Panel heraus. Bis 1.11 hieß der Ordner
# /var/lib/proxypanel, install.sh stellt ihn danach um.
if grep -qsE '(pk95proxy|proxypanel)/caddy/caddy.json' "$override"; then
	exit 0
fi

# Übernahme hilft nur bei einem Caddy, den das Panel danach wirklich steuert.
blocked=""
foreign=""
add_blocked() { blocked="$blocked
  - $1"; }
add_foreign() { foreign="$foreign
  - $1"; }

command -v caddy >/dev/null 2>&1 || add_blocked "Caddy ist nicht installiert. Bitte zuerst das Paket caddy einrichten."
id caddy >/dev/null 2>&1 || add_blocked "Der Benutzer caddy fehlt. Bitte Caddy aus dem Paket installieren."

# Die Paketfassung liefert nur eine Beispielseite auf Port 80, die darf ersetzt werden.
if [ -f "$caddyfile" ]; then
	normalized=$(sed -e 's/#.*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$caddyfile" | tr '\n' '|')
	case "$normalized" in
	':80 {|root * /usr/share/caddy|file_server|}|' | '') ;;
	*) add_foreign "$caddyfile enthält eine eigene Konfiguration." ;;
	esac
fi

live=""
live_ok=0
if live=$(curl -fsS -m 3 http://localhost:2019/config/ 2>/dev/null); then
	live_ok=1
	if printf '%s' "$live" | grep -qE '"(host|upstreams|tls)"'; then
		add_foreign "Der laufende Caddy bedient eigene Seiten."
	fi
fi

if listeners=$(ss -Hltunp 2>/dev/null); then
	# Spalte 5 ist die lokale Adresse, die Prozesse stehen in der letzten Spalte.
	on_web=$(printf '%s\n' "$listeners" | awk '$5 ~ /:(80|443)$/')
	if [ -n "$on_web" ]; then
		names=$(printf '%s\n' "$on_web" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | sort -u)
		others=$(printf '%s\n' "$names" | grep -vx 'caddy' || true)
		unnamed=$(printf '%s\n' "$on_web" | grep -vc 'users:((' || true)
		if [ -n "$others" ] || [ "$unnamed" != 0 ]; then
			add_blocked "Port 80 oder 443 ist belegt von: $(printf '%s' "${others:-unbekannt}" | tr '\n' ' ')"
		elif ! systemctl is-active -q caddy.service 2>/dev/null; then
			add_blocked "Auf Port 80 oder 443 läuft ein Caddy, der nicht zum Dienst caddy.service gehört."
		elif [ "$live_ok" != 1 ]; then
			add_blocked "Auf Port 80 oder 443 läuft Caddy, aber seine Verwaltung auf localhost:2019 antwortet nicht."
		fi
	fi
else
	add_blocked "Die belegten Ports ließen sich nicht ermitteln (Programm ss)."
fi

if command -v docker >/dev/null 2>&1; then
	published=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E ':(80|443)->' | awk '{print $1}' | tr '\n' ' ' || true)
	if [ -n "$published" ]; then
		add_blocked "Docker veröffentlicht Port 80 oder 443: $published"
	fi
fi

if [ -n "$blocked" ]; then
	cat >&2 <<EOF

Abbruch, es wurde nichts verändert.
PK95 Proxy braucht Port 80 und 443 für einen Caddy, den es selbst steuert:$blocked$foreign

EOF
	[ "${PK95PROXY_TAKEOVER:-}" = 1 ] && echo "PK95PROXY_TAKEOVER=1 hilft hier nicht." >&2
	exit 1
fi

[ -n "$foreign" ] || exit 0

if [ "${PK95PROXY_TAKEOVER:-}" != 1 ]; then
	cat >&2 <<EOF

Abbruch, es wurde nichts verändert.
Auf diesem Server läuft bereits ein Caddy mit eigenen Seiten:$foreign

Das Panel würde diese Konfiguration sofort ersetzen, die Seiten wären nicht mehr erreichbar.
Vorgehen und Rückweg stehen in der README unter "Installation neben bestehenden Seiten".
Wer das will, startet die Installation mit: PK95PROXY_TAKEOVER=1 sh deploy/install.sh

EOF
	exit 1
fi

# Sichern, bevor das Panel die Konfiguration ersetzt. Eine über die API gesetzte Konfiguration
# steht in keiner Datei, darum auch der laufende Stand.
backup=$root/var/backups/pk95proxy-takeover-$(date +%Y%m%d-%H%M%S)
umask 077
mkdir -p "$backup"
[ ! -d "$root/etc/caddy" ] || cp -a "$root/etc/caddy" "$backup/etc-caddy"
[ "$live_ok" != 1 ] || printf '%s\n' "$live" > "$backup/caddy-live.json"
cat >&2 <<EOF

Übernahme freigegeben. Bisherige Caddy-Konfiguration gesichert in: $backup
Die bisherigen Seiten fallen aus, sobald das Panel startet, bis sie im Panel eingetragen sind.
EOF
