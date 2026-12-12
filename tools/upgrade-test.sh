#!/bin/sh
# Updates eines Containers auf dieses Image, wie sie PK95 Core nachts macht (gleiche Volumes):
#
# A) von 1.11 (Volumes unter /var/lib/proxypanel…, Variablen PROXYPANEL_*): dieselben Daten, kein
#    neues Startpasswort, Anmeldung mit dem bisherigen Passwort, die früheren Variablen gelten,
#    nichts landet in den neuen (leeren) Verzeichnissen.
# B) von 1.12 mit Hosts und lokaler CA in caddy.json: Caddy startet sofort mit den Hosts, ohne
#    lokale CA; unbekannte Namen scheitern auf 443 beim Verbindungsaufbau, interne Domains laufen
#    über HTTP.
#
#   sh tools/upgrade-test.sh <neues-image> [image-1.11] [image-1.12]
set -eu
new=$1
old11=${2:-ghcr.io/philippkuhlmann/pk95-proxy:1.11.1}
old12=${3:-ghcr.io/philippkuhlmann/pk95-proxy:1.12.3}
p=pk95-upgrade-test
gid=2345

cleanup() {
	docker rm -f "$p-old" "$p-new" >/dev/null 2>&1 || true
	docker volume rm "$p-data" "$p-agent" "$p-caddy" "$p-logs" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
	echo "FEHLER: $*" >&2
	for c in "$p-old" "$p-new"; do
		docker logs "$c" 2>&1 | tail -40 >&2 || true
	done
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

# login <port> <passwort> <cookie-datei>: meldet admin an, gibt das Ziel der Weiterleitung aus.
login() {
	token=$(curl -fsS -c "$3" "http://127.0.0.1:$1/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -1)
	[ -n "$token" ] || fail "kein CSRF-Token auf der Anmeldeseite"
	curl -sS -o /dev/null -w '%{redirect_url}' -b "$3" -c "$3" \
		--data-urlencode "username=admin" --data-urlencode "password=$2" --data-urlencode "csrf_token=$token" \
		"http://127.0.0.1:$1/login"
}

# status80 <host>: HTTP-Status von Caddy auf Port 80 für diesen Hostnamen.
status80() {
	curl -sS -o /dev/null -w '%{http_code}' -H "Host: $1" http://127.0.0.1:18080/ || true
}

# wait_status <host> <status>: bis Caddy auf Port 80 so antwortet (höchstens 30 s).
wait_status() {
	i=0
	until [ "$(status80 "$1")" = "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || return 1
		sleep 0.5
	done
}

# --- A) von 1.11 -------------------------------------------------------------------------------

cleanup
volumes="-v $p-data:/var/lib/proxypanel -v $p-agent:/var/lib/proxypanel-agent -v $p-caddy:/var/lib/caddy -v $p-logs:/var/log/caddy"

echo "== A) 1.11: $old11"
# shellcheck disable=SC2086
docker run -d --name "$p-old" $volumes -e PROXYPANEL_LISTEN=0.0.0.0:8090 -e PROXYPANEL_CERTS_GID=$gid \
	-p 127.0.0.1:18090:8090 "$old11" >/dev/null
wait_http 18090 || fail "altes Image startet nicht"
password=$(docker exec "$p-old" cat /var/lib/proxypanel/initial-admin-password)
docker exec "$p-old" test -f /var/lib/proxypanel/proxypanel.db || fail "altes Image ohne proxypanel.db"
docker stop -t 20 "$p-old" >/dev/null
docker rm "$p-old" >/dev/null

echo "== A) neu: $new (Port aus PROXYPANEL_LISTEN)"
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
location=$(login 18091 "$password" "$jar")
rm -f "$jar"
[ "$location" = "http://127.0.0.1:18091/" ] || fail "Anmeldung mit dem bisherigen Passwort: $location"
echo "A) Update von 1.11 in Ordnung: Daten, Passwort, Variablen und Verzeichnisse"

# --- B) von 1.12 mit Hosts und lokaler CA --------------------------------------------------------

cleanup
volumes="-v $p-data:/var/lib/pk95proxy -v $p-agent:/var/lib/pk95proxy-agent -v $p-caddy:/var/lib/caddy -v $p-logs:/var/log/caddy"
ports="-p 127.0.0.1:18092:8090 -p 127.0.0.1:18080:80 -p 127.0.0.1:18443:443"

echo "== B) 1.12: $old12"
# shellcheck disable=SC2086
docker run -d --name "$p-old" $volumes $ports -e PK95PROXY_LISTEN=0.0.0.0:8090 "$old12" >/dev/null
wait_http 18092 || fail "Image 1.12 startet nicht"
password=$(docker exec "$p-old" cat /var/lib/pk95proxy/initial-admin-password)
jar=$(mktemp)
location=$(login 18092 "$password" "$jar")
[ "$location" = "http://127.0.0.1:18092/" ] || fail "Anmeldung bei 1.12: $location"
csrf=$(curl -fsS -b "$jar" http://127.0.0.1:18092/ | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p' | head -1)
[ -n "$csrf" ] || fail "kein CSRF-Token für die API"
# Ziel ist das Panel selbst: Es antwortet ohne Anmeldung mit 303 auf /login.
for domain in app.example.com nas.home.arpa; do
	curl -fsS -o /dev/null -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
		-d "{\"kind\":\"proxy\",\"domains\":[\"$domain\"],\"scheme\":\"http\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8090,\"enabled\":true,\"security_headers\":\"basic\",\"tls_min\":\"1.2\"}" \
		http://127.0.0.1:18092/api/hosts || fail "Host $domain anlegen"
done
rm -f "$jar"
wait_status app.example.com 308 || fail "1.12: Host leitet nicht auf HTTPS weiter"
docker exec "$p-old" grep -q '"pki"' /var/lib/pk95proxy/caddy/caddy.json || fail "1.12 ohne pki in caddy.json, der Test prüft so nichts"
# 1.12: unbekannter Name auf 443 bekommt das Ersatzzertifikat der lokalen CA und die Standardseite.
i=0
until [ "$(curl -sk -o /dev/null -w '%{http_code}' --resolve unbekannt.example.com:18443:127.0.0.1 https://unbekannt.example.com:18443/ || true)" = "404" ]; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "1.12: unbekannter Name auf 443 ohne Standardseite"
	sleep 0.5
done
docker stop -t 20 "$p-old" >/dev/null
docker rm "$p-old" >/dev/null

echo "== B) neu: $new"
# shellcheck disable=SC2086
docker run -d --name "$p-new" $volumes $ports -e PK95PROXY_LISTEN=0.0.0.0:8090 "$new" >/dev/null
# Caddy startet aus der bereinigten caddy.json mit den Hosts, unabhängig vom Panel.
wait_status app.example.com 308 || fail "neu: Host fehlt nach dem Start"
docker logs "$p-new" 2>&1 | grep -q "lokale CA aus der gespeicherten Caddy-Konfiguration entfernt" || fail "caddy.json nicht bereinigt"
! docker logs "$p-new" 2>&1 | grep -qi "loading initial config" || fail "Caddy lehnt die gespeicherte Konfiguration ab"
wait_http 18092 || fail "neues Panel startet nicht"

# Nach dem Abgleich durch das Panel: keine lokale CA, auch nicht in der laufenden Konfiguration.
i=0
until [ "$(status80 nas.home.arpa)" = "303" ]; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "neu: interne Domain nicht über HTTP erreichbar: $(status80 nas.home.arpa)"
	sleep 0.5
done
[ "$(docker exec "$p-new" curl -fsS localhost:2019/config/apps/pki)" = "null" ] || fail "laufende Konfiguration mit pki"
! docker exec "$p-new" grep -q '"module": "internal"\|"pki"' /var/lib/pk95proxy/caddy/caddy.json || fail "caddy.json mit lokaler CA"
[ "$(status80 app.example.com)" = "308" ] || fail "neu: Host leitet nicht mehr auf HTTPS weiter"
[ "$(status80 unbekannt.example.com)" = "404" ] || fail "neu: Standardseite auf Port 80"
# Unbekannter Name auf 443: kein Zertifikat, der Verbindungsaufbau scheitert.
if curl -sk -o /dev/null --resolve unbekannt.example.com:18443:127.0.0.1 https://unbekannt.example.com:18443/; then
	fail "neu: unbekannter Name auf 443 bekommt eine Antwort"
fi
[ "$(docker exec "$p-new" cat /var/lib/pk95proxy/initial-admin-password)" = "$password" ] || fail "neues Startpasswort"

echo "B) Update von 1.12 in Ordnung: Hosts sofort da, keine lokale CA, 443 ohne Ersatzzertifikat, interne Domain über HTTP"
