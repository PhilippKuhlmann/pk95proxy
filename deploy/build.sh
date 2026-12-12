#!/bin/sh
# Prüft und baut das Panel. Läuft im Speicherkäfig von install.sh und ersetzt selbst nichts.
set -eu
if [ "${PK95PROXY_UPDATE_DEPS:-${PROXYPANEL_UPDATE_DEPS:-}}" = 1 ]; then
	# Auch neue Minor-Versionen: Sicherheitskorrekturen, etwa in golang.org/x/crypto, gibt es
	# oft nur dort. Die Tests unten entscheiden, ob das Ergebnis eingespielt wird.
	go get -u ./...
	go mod tidy
fi
# Ohne vet: Es analysiert auch die SQLite-Bibliothek und sprengt dabei das Speicherlimit.
# Für die Schwachstellenprüfung: welche Pakete das Panel wirklich einbindet.
go list -deps . > deps.txt
go test -vet=off -count=1 ./...
go build -o pk95proxy.new .
