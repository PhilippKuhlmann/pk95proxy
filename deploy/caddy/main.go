// Caddy für PK95 Proxy: der offizielle Caddy mit seinen Standardmodulen und dazu Coraza als WAF
// (http.handlers.waf) samt OWASP Core Rule Set. Die Versionen stehen in go.mod, die Prüfsummen in
// go.sum; der Image-Bau übernimmt beides unverändert.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/corazawaf/coraza-caddy/v2"
)

func main() {
	caddycmd.Main()
}
