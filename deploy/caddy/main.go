// Caddy für PK95 Proxy: der offizielle Caddy mit seinen Standardmodulen und dazu Coraza als WAF
// (http.handlers.waf) samt OWASP Core Rule Set. Die Versionen stehen in go.mod, die Prüfsummen in
// go.sum; der Image-Bau übernimmt beides unverändert.
//
// Die Standardmodule stehen einzeln da (wie in caddy/modules/standard), ohne den ACME-Server
// caddypki/acmeserver (http.handlers.acme_server). Das Panel nutzt ihn nicht, und nur über ihn
// erreicht Caddy go-jose v3, für dessen Schwachstellen es keinen Fix gibt (GO-2026-6810 bis -6813).
// Die interne CA für das Standardzertifikat (pki, Issuer "internal") bleibt.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyevents"
	_ "github.com/caddyserver/caddy/v2/modules/caddyevents/eventsconfig"
	_ "github.com/caddyserver/caddy/v2/modules/caddyfs"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/standard"
	_ "github.com/caddyserver/caddy/v2/modules/caddypki"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls/distributedstek"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls/standardstek"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
	_ "github.com/caddyserver/caddy/v2/modules/metrics"
	_ "github.com/corazawaf/coraza-caddy/v2"
)

func main() {
	caddycmd.Main()
}
