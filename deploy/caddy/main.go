// Caddy für PK95 Proxy: der offizielle Caddy mit seinen Standardmodulen und dazu Coraza als WAF
// (http.handlers.waf) samt OWASP Core Rule Set. Die Versionen stehen in go.mod, die Prüfsummen in
// go.sum; der Image-Bau übernimmt beides unverändert.
//
// Die Standardmodule stehen einzeln da (wie in caddy/modules/standard), ohne den ACME-Server
// caddypki/acmeserver (http.handlers.acme_server) und ohne die App pki. Das Panel nutzt beide nicht
// (ab 1.13 auch keine lokale CA mehr). caddypki selbst bleibt im Binary, weil caddytls es für den
// Issuer "internal" importiert.
//
// go-jose v3 (GO-2026-6810 bis -6813, ohne Fix) kam über caddypki → smallstep/certificates →
// go.step.sm/crypto. smallstep/certificates steht deshalb auf einem Stand nach v0.30.2, der auf
// go-jose v4 umgestellt ist (siehe go.mod). Zurück auf ein Release, sobald es v0.30.3 gibt.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyevents"
	_ "github.com/caddyserver/caddy/v2/modules/caddyevents/eventsconfig"
	_ "github.com/caddyserver/caddy/v2/modules/caddyfs"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/standard"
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
