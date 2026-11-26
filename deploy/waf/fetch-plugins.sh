#!/bin/sh
# Lädt die CRS-Plugins aus plugins.tsv, prüft die SHA-256-Summe und legt nur die Regeldateien ab:
# <ziel>/plugins/<id>/<id>-rule-exclusions-{config,before,after}.conf
# Aufruf: fetch-plugins.sh <plugins.tsv> <ziel>
set -eu
list=$1
dest=$2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$dest/plugins"
grep -v '^#' "$list" | while IFS="$(printf '\t')" read -r id tag sum; do
	[ -n "$id" ] || continue
	archive="$tmp/$id.tar.gz"
	curl -fsSL --retry 3 -o "$archive" "https://github.com/coreruleset/$id-rule-exclusions-plugin/archive/refs/tags/$tag.tar.gz"
	echo "$sum  $archive" | sha256sum -c - >/dev/null || { echo "Prüfsumme falsch: $id $tag" >&2; exit 1; }
	mkdir -p "$tmp/$id" "$dest/plugins/$id"
	tar -xzf "$archive" -C "$tmp/$id" --strip-components=1
	for part in config before after; do
		f="$tmp/$id/plugins/$id-rule-exclusions-$part.conf"
		if [ -f "$f" ]; then
			install -m 0644 "$f" "$dest/plugins/$id/"
		fi
	done
	[ -f "$dest/plugins/$id/$id-rule-exclusions-config.conf" ] || { echo "Plugin ohne Konfiguration: $id" >&2; exit 1; }
	echo "$id $tag"
done
