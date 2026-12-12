#!/bin/sh
# Update eines Containers von 1.11 auf dieses Image, wie es PK95 Core nachts macht: dieselben
# Volumes unter /var/lib/proxypanel und /var/lib/proxypanel-agent, die Variablen PROXYPANEL_*.
# Erwartet: dieselben Daten, kein neues Startpasswort, Anmeldung mit dem bisherigen Passwort,
# die früheren Variablen gelten, nichts landet in den neuen (leeren) Verzeichnissen.
#
#   sh tools/upgrade-test.sh <neues-image> [altes-image]
set -eu
new=$1
old=${2:-ghcr.io/philippkuhlmann/pk95-proxy:1.11.1}
p=pk95-upgrade-test
gid=2345

cleanup() {
	docker rm -f "$p-old" "$p-new" >/dev/null 2>&1 || true
	docker volume rm "$p-data" "$p-agent" "$p-caddy" "$p-logs" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

fail() {
	echo "FEHLER: $*" >&2
	docker logs "$p-new" 2>&1 | tail -40 >&2 || true
	exit 1
}

# wait_http <port>: bis die Anmeldeseite antwortet.
wait_http() {
	i=0
	until curl -fsS -o /dev/null "http://127.0.0.1:$1/login"; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || return 1
		sleep 1
	done
}

volumes="-v $p-data:/var/lib/proxypanel -v $p-agent:/var/lib/proxypanel-agent -v $p-caddy:/var/lib/caddy -v $p-logs:/var/log/caddy"

echo "== 1.11: $old"
# shellcheck disable=SC2086
docker run -d --name "$p-old" $volumes -e PROXYPANEL_LISTEN=0.0.0.0:8090 -e PROXYPANEL_CERTS_GID=$gid \
	-p 127.0.0.1:18090:8090 "$old" >/dev/null
wait_http 18090 || { docker logs "$p-old" 2>&1 | tail -40; fail "altes Image startet nicht"; }
password=$(docker exec "$p-old" cat /var/lib/proxypanel/initial-admin-password)
docker exec "$p-old" test -f /var/lib/proxypanel/proxypanel.db || fail "altes Image ohne proxypanel.db"
docker stop -t 20 "$p-old" >/dev/null
docker rm "$p-old" >/dev/null

echo "== neu: $new (Port aus PROXYPANEL_LISTEN)"
# shellcheck disable=SC2086
docker run -d --name "$p-new" $volumes -e PROXYPANEL_LISTEN=0.0.0.0:8091 -e PROXYPANEL_CERTS_GID=$gid \
	-p 127.0.0.1:18091:8091 "$new" >/dev/null
wait_http 18091 || fail "neues Image antwortet nicht auf PROXYPANEL_LISTEN"

paths=$(docker exec "$p-new" /usr/local/bin/pk95proxy paths)
[ "$paths" = "DATA=/var/lib/proxypanel
AGENT=/var/lib/proxypanel-agent" ] || fail "Verzeichnisse: $paths"
docker exec "$p-new" test -f /var/lib/proxypanel/pk95proxy.db || fail "pk95proxy.db fehlt"
! docker exec "$p-new" test -e /var/lib/proxypanel/proxypanel.db || fail "proxypanel.db nicht umbenannt"
[ "$(docker exec "$p-new" cat /var/lib/proxypanel/initial-admin-password)" = "$password" ] || fail "neues Startpasswort: leere Instanz"
[ -z "$(docker exec "$p-new" find /var/lib/pk95proxy /var/lib/pk95proxy-agent -mindepth 1)" ] || fail "Dateien in den neuen Verzeichnissen"
[ "$(docker exec "$p-new" stat -c %g /var/lib/proxypanel/acme-export)" = "$gid" ] || fail "PROXYPANEL_CERTS_GID nicht übernommen"

jar=$(mktemp)
token=$(curl -fsS -c "$jar" http://127.0.0.1:18091/login | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$token" ] || fail "kein CSRF-Token auf der Anmeldeseite"
location=$(curl -sS -o /dev/null -w '%{redirect_url}' -b "$jar" -c "$jar" \
	--data-urlencode "username=admin" --data-urlencode "password=$password" --data-urlencode "csrf_token=$token" \
	http://127.0.0.1:18091/login)
rm -f "$jar"
[ "$location" = "http://127.0.0.1:18091/" ] || fail "Anmeldung mit dem bisherigen Passwort: $location"

echo "Update von 1.11 in Ordnung: Daten, Passwort, Variablen und Verzeichnisse"
