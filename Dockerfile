# PK95 Proxy als Container für PK95 Core (ghcr.io/philippkuhlmann/pk95-proxy).
# Läuft mit network_mode host und NET_ADMIN/NET_RAW: Caddy auf 80/443, Ländersperre,
# IP-Sperre und Blocklisten über nftables im Netz des LXC. Ohne Core: deploy/install.sh.

FROM golang:1.26.12-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Release-Builds setzen VERSION aus dem Tag (1.2.3), main-Builds "main", lokale "dev".
ARG VERSION=dev
# deps.txt (eingebettet) gibt an, welche Pakete das Panel wirklich nutzt.
RUN go list -deps . > deps.txt \
	&& CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/pk95proxy .

# Caddy mit Coraza (WAF) und OWASP CRS 4: Versionen in deploy/caddy/go.mod, Prüfsummen in go.sum.
# Die CRS-Plugins für Ausschlüsse kommen mit festem Tag und SHA-256 aus deploy/waf/plugins.tsv.
# caddy-deps.txt: die von Caddy eingebundenen Pakete für die Schwachstellenprüfung des Panels.
FROM golang:1.26.12-trixie AS caddy
WORKDIR /src
COPY deploy/caddy/ ./
RUN go mod download \
	&& mkdir -p /out \
	&& go list -deps . > /out/caddy-deps.txt \
	&& CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/caddy . \
	&& mkdir -p /out/waf \
	&& printf '{"caddy":"%s","coraza":"%s","crs":"%s"}\n' \
		"$(go list -m -f '{{.Version}}' github.com/caddyserver/caddy/v2)" \
		"$(go list -m -f '{{.Version}}' github.com/corazawaf/coraza-caddy/v2)" \
		"$(go list -m -f '{{.Version}}' github.com/corazawaf/coraza-coreruleset/v4 | sed 's/^v//')" \
		> /out/waf/versions.json
COPY deploy/waf/ /waf-src/
RUN sh /waf-src/fetch-plugins.sh /waf-src/plugins.tsv /out/waf

FROM debian:trixie-slim
# caddy in pk95proxy-certs: Der Exportdienst läuft als caddy und hält setgid an den Ordnern in acme-export.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates curl gzip nftables tzdata \
	&& rm -rf /var/lib/apt/lists/* \
	&& groupadd --system caddy \
	&& useradd --system --gid caddy --home-dir /var/lib/caddy --shell /usr/sbin/nologin caddy \
	&& groupadd --system pk95proxy-certs \
	&& useradd --system --user-group --home-dir /var/lib/pk95proxy --shell /usr/sbin/nologin \
		--groups caddy,pk95proxy-certs pk95proxy \
	&& usermod --append --groups pk95proxy-certs caddy
COPY --from=caddy /out/caddy /usr/bin/caddy
COPY --from=caddy /out/caddy-deps.txt /usr/share/pk95proxy/caddy-deps.txt
COPY --from=caddy /out/waf/ /usr/share/pk95-waf/
COPY --from=build /out/pk95proxy /usr/local/bin/pk95proxy
COPY deploy/update-geoip.sh /usr/local/sbin/pk95proxy-update-geoip
COPY deploy/container-entrypoint.sh /usr/local/sbin/pk95proxy-entrypoint
RUN chmod 0755 /usr/local/sbin/pk95proxy-update-geoip /usr/local/sbin/pk95proxy-entrypoint

# Daten, Zertifikate, Agent-Status und Access-Log überstehen ein neues Image. Bindet PK95 Core noch
# die Volumes unter /var/lib/proxypanel ein (Katalog bis Proxy 1.11), arbeitet das Panel dort
# (legacy.go), die Volumes hier bleiben dann leer.
VOLUME ["/var/lib/pk95proxy", "/var/lib/caddy", "/var/lib/pk95proxy-agent", "/var/log/caddy"]
# Adresse der Oberfläche: PK95PROXY_LISTEN (früher PROXYPANEL_LISTEN), sonst 0.0.0.0:8090. Kein
# ENV hier, ein Standardwert im Image hätte Vorrang vor der früheren Variable aus Core.
EXPOSE 80 443 443/udp 8090
STOPSIGNAL SIGTERM
# Erst hier: Ein neuer VERSION-Wert soll die Paket-Schichten oben nicht neu bauen.
ARG VERSION=dev
LABEL org.opencontainers.image.version=$VERSION
ENTRYPOINT ["/usr/local/sbin/pk95proxy-entrypoint"]
