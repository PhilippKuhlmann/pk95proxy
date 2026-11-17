# PK95 Proxy als Container für PK95 Core (ghcr.io/philippkuhlmann/pk95-proxy).
# Läuft mit network_mode host und NET_ADMIN/NET_RAW: Caddy auf 80/443, Ländersperre,
# IP-Sperre und Blocklisten über nftables im Netz des LXC. Ohne Core: deploy/install.sh.

FROM golang:1.26.11-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Release-Builds setzen VERSION aus dem Tag (1.2.3), main-Builds "main", lokale "dev".
ARG VERSION=dev
# deps.txt (eingebettet) gibt an, welche Pakete das Panel wirklich nutzt.
RUN go list -deps . > deps.txt \
	&& CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/proxypanel .

# Offizielles Caddy-Binary (statisch gebaut), dieselbe Version wie im Debian-Paket von caddyserver.com.
FROM caddy:2 AS caddy

FROM debian:trixie-slim
# caddy in proxypanel-certs: Der Exportdienst läuft als caddy und hält setgid an den Ordnern in acme-export.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates curl gzip nftables tzdata \
	&& rm -rf /var/lib/apt/lists/* \
	&& groupadd --system caddy \
	&& useradd --system --gid caddy --home-dir /var/lib/caddy --shell /usr/sbin/nologin caddy \
	&& groupadd --system proxypanel-certs \
	&& useradd --system --user-group --home-dir /var/lib/proxypanel --shell /usr/sbin/nologin \
		--groups caddy,proxypanel-certs proxypanel \
	&& usermod --append --groups proxypanel-certs caddy
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
COPY --from=build /out/proxypanel /usr/local/bin/proxypanel
COPY deploy/update-geoip.sh /usr/local/sbin/proxypanel-update-geoip
COPY deploy/container-entrypoint.sh /usr/local/sbin/proxypanel-entrypoint
RUN chmod 0755 /usr/local/sbin/proxypanel-update-geoip /usr/local/sbin/proxypanel-entrypoint

# Daten, Zertifikate, Agent-Status und Access-Log überstehen ein neues Image.
VOLUME ["/var/lib/proxypanel", "/var/lib/caddy", "/var/lib/proxypanel-agent", "/var/log/caddy"]
ENV PROXYPANEL_LISTEN=0.0.0.0:8090
EXPOSE 80 443 443/udp 8090
STOPSIGNAL SIGTERM
# Erst hier: Ein neuer VERSION-Wert soll die Paket-Schichten oben nicht neu bauen.
ARG VERSION=dev
LABEL org.opencontainers.image.version=$VERSION
ENTRYPOINT ["/usr/local/sbin/proxypanel-entrypoint"]
