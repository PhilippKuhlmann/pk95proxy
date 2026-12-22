package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type obj = map[string]any

// BuildCaddyConfig erzeugt die vollständige Caddy-JSON-Konfiguration. Deaktivierte
// Hosts fehlen darin, Caddy holt für sie also auch keine Zertifikate.
func BuildCaddyConfig(hosts []Host, settings Settings, accessLog string) ([]byte, error) {
	routes := []any{}
	publicDomains := []string{}
	allDomains := []any{}
	skipCerts := []any{}
	tlsPolicies := []any{}
	plainRoutes := []any{}
	plainDomains := []any{}
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		route := hostRoute(h, settings)
		routes = append(routes, route)
		if p := hostTLSPolicy(h); p != nil {
			tlsPolicies = append(tlsPolicies, p)
		}
		if h.AllowHTTP {
			plainRoutes = append(plainRoutes, route)
		}
		// Interne Namen (.local, .internal, …) bekommen kein öffentliches Zertifikat und es gibt keine
		// lokale CA mehr: Ohne eigenes Zertifikat sind sie nur über HTTP erreichbar, ohne Weiterleitung.
		httpOnly := []string{}
		for _, d := range h.Domains {
			if coveredByFile(settings.CertFiles, d) {
				if !h.AllowHTTP {
					allDomains = append(allDomains, d)
				}
				skipCerts = append(skipCerts, d)
				continue
			}
			if !qualifiesForPublicCert(d) {
				httpOnly = append(httpOnly, d)
				skipCerts = append(skipCerts, d)
				continue
			}
			if !h.AllowHTTP {
				allDomains = append(allDomains, d)
			}
			publicDomains = append(publicDomains, d)
		}
		if len(httpOnly) > 0 && !h.AllowHTTP {
			plain := h
			plain.Domains = httpOnly
			plainRoutes = append(plainRoutes, hostRoute(plain, settings))
			for _, d := range httpOnly {
				plainDomains = append(plainDomains, d)
			}
		}
		if h.AllowHTTP {
			for _, d := range h.Domains {
				plainDomains = append(plainDomains, d)
			}
		}
	}
	// Unbekannte Hostnamen bekommen die Standardseite und erscheinen in den Zugriffen.
	fallback := defaultRoute(settings)
	httpsRoutes := append(append([]any{}, routes...), fallback)
	// Die Weiterleitung auf HTTPS steht hier selbst: Caddys automatische Routen laufen vor allen
	// anderen und würden die Server-Kennung trotz hideServerRoute verraten.
	httpRoutes := []any{}
	if settings.HideServer {
		httpsRoutes = append([]any{hideServerRoute()}, httpsRoutes...)
		httpRoutes = append(httpRoutes, hideServerRoute())
	}
	// Country rules: nftables drops port 443 only, port 80 stays open for certificate validation
	// (Caddy answers it before any route). Hosts served over plain HTTP get the same rule here.
	if len(plainDomains) > 0 && len(settings.GeoHTTPRanges) > 0 {
		ranges := obj{"remote_ip": obj{"ranges": settings.GeoHTTPRanges}}
		if settings.GeoAllow {
			ranges = obj{"not": []any{ranges}}
		}
		ranges["host"] = plainDomains
		httpRoutes = append(httpRoutes, obj{"match": []any{ranges}, "handle": []any{errorHandler(403, "Forbidden")}, "terminal": true})
	}
	httpRoutes = append(httpRoutes, plainRoutes...)
	if len(allDomains) > 0 {
		httpRoutes = append(httpRoutes, obj{
			"match": []any{obj{"host": allDomains}},
			"handle": []any{obj{
				"handler": "static_response", "status_code": 308,
				"headers": obj{"Location": []any{"https://{http.request.host}{http.request.uri}"}},
			}},
			"terminal": true,
		})
	}
	httpRoutes = append(httpRoutes, fallback)

	httpsServer := obj{
		"listen":                  []any{":443"},
		"routes":                  httpsRoutes,
		"logs":                    obj{},
		"tls_connection_policies": []any{obj{}},
		"automatic_https":         obj{"disable_redirects": true},
		// 0-RTT-Daten bei HTTP/3 lassen sich wiederholt einspielen (Replay). Das BSI rät ab, und der
		// kleine Zeitgewinn beim Wiederverbinden ist das nicht wert. Wirkt erst nach einem Neustart von Caddy.
		"allow_0rtt": false,
	}
	// Für Namen mit eigenem Zertifikat holt Caddy keines.
	if len(skipCerts) > 0 {
		httpsServer["automatic_https"] = obj{"disable_redirects": true, "skip_certificates": skipCerts}
	}
	httpServer := obj{
		"listen": []any{":80"},
		"routes": httpRoutes,
		"logs":   obj{},
	}
	// Fehler wie 502 bei einem ausgefallenen Ziel laufen an den normalen Routen vorbei.
	if errorRoutes := caddyErrorRoutes(settings); errorRoutes != nil {
		httpsServer["errors"] = errorRoutes
		httpServer["errors"] = errorRoutes
	}
	setTrustedProxies(httpsServer, settings)
	setTrustedProxies(httpServer, settings)

	// Keine lokale CA (pki, Issuer "internal"): Unbekannte Namen und Aufrufe per IP-Adresse scheitern
	// auf Port 443 schon beim Verbindungsaufbau, weil es für sie kein Zertifikat gibt. Die
	// Standardaktion gilt damit nur für Port 80.
	apps := obj{
		"http": obj{"servers": obj{"https": httpsServer, "http": httpServer}},
	}
	policies := []any{}
	// Auch für diese Namen gelten E-Mail und die Einschränkung bei aktiver Länderregel.
	for _, name := range settings.ACMENames {
		found := false
		for _, d := range publicDomains {
			found = found || d == name
		}
		if !found {
			publicDomains = append(publicDomains, name)
		}
	}
	http01Only := len(settings.GeoCountries) > 0 || settings.Blocklists
	if (settings.ACMEEmail != "" || http01Only) && len(publicDomains) > 0 {
		issuer := obj{"module": "acme"}
		if settings.ACMEEmail != "" {
			issuer["email"] = settings.ACMEEmail
		}
		// Ländersperre und Blocklisten gelten für Port 443. Prüfungen von dort könnten scheitern und
		// zählen dann gegen das Limit, also nur über Port 80 prüfen lassen.
		if http01Only {
			issuer["challenges"] = obj{"tls-alpn": obj{"disabled": true}}
		}
		policies = append(policies, obj{"subjects": publicDomains, "issuers": []any{issuer}})
	}
	tlsApp := obj{}
	certApp := obj{}
	if len(settings.CertFiles) > 0 {
		files := make([]any, len(settings.CertFiles))
		for i, f := range settings.CertFiles {
			files[i] = obj{"certificate": f.Cert, "key": f.Key, "format": "pem"}
		}
		certApp["load_files"] = files
	}
	// Zertifikate für andere Anwendungen: Caddy holt und erneuert sie auch ohne passenden Host.
	if len(settings.ACMENames) > 0 {
		automate, _ := certApp["automate"].([]any)
		for _, name := range settings.ACMENames {
			automate = append(automate, name)
		}
		certApp["automate"] = automate
	}
	if len(certApp) > 0 {
		tlsApp["certificates"] = certApp
	}
	// Die erste passende Regel gilt, die allgemeine aus dem Block oben muss also ans Ende.
	httpsServer["tls_connection_policies"] = append(tlsPolicies, httpsServer["tls_connection_policies"].([]any)...)
	if len(policies) > 0 {
		tlsApp["automation"] = obj{"policies": policies}
	}
	if len(tlsApp) > 0 {
		apps["tls"] = tlsApp
	}

	cfg := obj{
		"admin": obj{"listen": "localhost:2019"},
		"logging": obj{"logs": obj{
			// admin.api würde jede Statusabfrage des Panels im Journal protokollieren.
			"default": obj{"exclude": defaultLogExclude(settings)},
			"access": obj{
				"include": []any{"http.log.access"},
				"encoder": obj{"format": "json"},
				"writer": obj{
					"output":         "file",
					"filename":       accessLog,
					"mode":           "0640",
					"roll_size_mb":   100,
					"roll_keep":      2,
					"roll_keep_days": 7,
				},
			},
		}},
		"apps": apps,
	}
	if len(settings.Waf) > 0 {
		cfg["logging"].(obj)["logs"].(obj)["waf"] = wafLogConfig(settings.WafLog)
	}
	return json.MarshalIndent(cfg, "", "  ")
}

type certFile struct {
	Cert, Key string
	Domains   []string
}

func coveredByFile(files []certFile, domain string) bool {
	for _, f := range files {
		if certCovers(f.Domains, domain) {
			return true
		}
	}
	return false
}

// caddyLiteral maskiert geschweifte Klammern: Caddy würde {...} sonst als Platzhalter
// auswerten, auch {env.*} und {file.*}. CSS in der eigenen Seite braucht sie unverändert.
func caddyLiteral(s string) string {
	return strings.NewReplacer("{", `\{`, "}", `\}`).Replace(s)
}

func defaultRoute(s Settings) obj {
	var handler obj
	switch s.DefaultAction {
	case defaultActionPage:
		handler = obj{
			"handler": "static_response", "status_code": 200, "body": caddyLiteral(s.DefaultHTML),
			"headers": obj{"Content-Type": []any{"text/html; charset=utf-8"}},
		}
	case defaultActionRedirect:
		handler = obj{
			"handler": "static_response", "status_code": 302,
			"headers": obj{"Location": []any{caddyLiteral(s.DefaultRedirect)}},
		}
	case defaultActionDrop:
		handler = obj{"handler": "static_response", "abort": true}
	default:
		handler = errorHandler(404, "Not Found")
	}
	return obj{"handle": []any{handler}}
}

// Die in TR-02102-2 (2026-01) empfohlenen Verfahren, soweit Caddy sie anbietet. CBC fehlt, weil das
// BSI es nur mit Encrypt-then-MAC empfiehlt und Go das nicht kann. CCM, DHE und Brainpool kennt Go nicht.
var (
	bsiCipherSuites = []any{
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	}
	bsiCurves = []any{"secp256r1", "secp384r1", "secp521r1"}
)

func hasTLSRules(h Host) bool { return h.TLSMin == tlsMin13 || h.TLSBSI }

// hostTLSPolicy liefert die TLS-Regel eines Hosts, nil bedeutet die Vorgabe von Caddy.
func hostTLSPolicy(h Host) obj {
	if !hasTLSRules(h) {
		return nil
	}
	domains := make([]any, len(h.Domains))
	for i, d := range h.Domains {
		domains[i] = d
	}
	p := obj{"match": obj{"sni": domains}, "protocol_min": "tls1.2"}
	if h.TLSMin == tlsMin13 {
		p["protocol_min"] = "tls1.3"
	}
	if h.TLSBSI {
		p["cipher_suites"] = bsiCipherSuites
		p["curves"] = bsiCurves
	}
	return p
}

// tlsBindingRoute weist Anfragen ab, deren TLS-Verbindung zu einem anderen Namen gehört. Sonst käme
// man über einen Host ohne Vorgaben, etwa mit TLS 1.2, trotzdem an diesen Host: Die TLS-Regel greift
// beim Verbindungsaufbau, der Host-Header kommt erst danach. Browser wiederholen bei 421 von selbst.
func tlsBindingRoute(h Host) obj {
	domains := make([]any, len(h.Domains))
	for i, d := range h.Domains {
		domains[i] = d
	}
	return obj{
		"match":    []any{obj{"protocol": "https", "not": []any{obj{"vars": obj{"{http.request.tls.server_name}": domains}}}}},
		"handle":   []any{errorHandler(421, "Misdirected Request")},
		"terminal": true,
	}
}

// setTrustedProxies: Requests from these proxies carry the visitor's address in X-Forwarded-For.
// Caddy reads the header from the right and takes the first address that is not a trusted proxy
// itself (trusted_proxies_strict). Entries to the left of it come from the client and are ignored.
// This address is client_ip everywhere: access lists, WAF bypass, error pages, X-Real-IP, the login
// service of access lists and the access log (statistics, IP bans).
func setTrustedProxies(server obj, settings Settings) {
	if len(settings.TrustedProxies) == 0 {
		return
	}
	server["trusted_proxies"] = obj{"source": "static", "ranges": settings.TrustedProxies}
	server["trusted_proxies_strict"] = 1
}

// accessRule ist das, was die Caddy-Konfiguration von einer Zugriffsliste braucht.
type accessRule struct {
	Allow, Deny []string
	HasUsers    bool
}

func ipRuleRoutes(r accessRule) []any {
	deny := func(match obj) obj {
		return obj{"match": []any{match}, "handle": []any{errorHandler(403, "Forbidden")}, "terminal": true}
	}
	routes := []any{}
	if len(r.Deny) > 0 {
		routes = append(routes, deny(obj{"client_ip": obj{"ranges": r.Deny}}))
	}
	if len(r.Allow) == 0 {
		// Ohne erlaubte Adresse und ohne Benutzer kommt niemand durch.
		return append(routes, obj{"handle": []any{errorHandler(403, "Forbidden")}, "terminal": true})
	}
	return append(routes, deny(obj{"not": []any{obj{"client_ip": obj{"ranges": r.Allow}}}}))
}

// accessListRoutes schickt die Login-Seite an den Anmeldedienst und fragt ihn vor jeder anderen Anfrage.
// Die Kopfzeilen setzt immer Caddy, ein Client kann sie also nicht vorgeben. Antwortet der Dienst mit
// 2xx, geht es weiter zum Ziel. Jede andere Antwort, etwa die Weiterleitung zum Login, geht an den Client.
func accessListRoutes(h Host) []any {
	identity := func() obj {
		return obj{
			headerAuthList:   []any{strconv.FormatInt(h.AccessListID, 10)},
			headerAuthIP:     []any{"{http.vars.client_ip}"},
			headerAuthScheme: []any{"{http.request.scheme}"},
		}
	}
	upstreams := []any{obj{"dial": authListen}}
	login := obj{
		"match":    []any{obj{"path": []any{authPathPrefix + "*"}}},
		"handle":   []any{obj{"handler": "reverse_proxy", "upstreams": upstreams, "headers": obj{"request": obj{"set": identity()}}}},
		"terminal": true,
	}
	verify := identity()
	verify["X-Forwarded-Method"] = []any{"{http.request.method}"}
	verify["X-Forwarded-Uri"] = []any{"{http.request.uri}"}
	check := obj{"handle": []any{obj{
		"handler":   "reverse_proxy",
		"upstreams": upstreams,
		"rewrite":   obj{"method": "GET", "uri": "/verify"},
		"headers":   obj{"request": obj{"set": verify}},
		"handle_response": []any{obj{
			"match":  obj{"status_code": []any{2}},
			"routes": []any{obj{"handle": []any{obj{"handler": "vars"}}}},
		}},
	}}}
	return []any{login, check}
}

// hideServerRoute entfernt Angaben zur eingesetzten Software, auch solche des Ziels. Die Antwort
// steht erst nach dem Ziel fest, darum "deferred". Die Route hat kein "terminal", es geht danach
// mit den Hosts weiter.
func hideServerRoute() obj {
	return obj{"handle": []any{obj{"handler": "headers", "response": obj{
		"deferred": true,
		"delete":   []any{"Server", "Via", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"},
	}}}}
}

// hostSecurityHeaders liefert die Header einer Stufe. "strict" kann Einbettungen in fremde Seiten
// (etwa Node-RED in Home Assistant) sowie Kamera und Standort verhindern, darum ist sie nicht
// die Vorgabe.
func hostSecurityHeaders(mode string) [][2]string {
	if mode == secHeadersOff {
		return nil
	}
	out := [][2]string{
		{"X-Content-Type-Options", "nosniff"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
	}
	if mode == secHeadersStrict {
		out = append(out,
			[2]string{"X-Frame-Options", "SAMEORIGIN"},
			[2]string{"Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"},
			[2]string{"Content-Security-Policy", "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"},
		)
	}
	return out
}

// securityHeaderRoute setzt jeden Header nur, wenn die Anwendung ihn nicht selbst sendet: Deren
// eigene Regeln kennen ihre Bedürfnisse besser.
func securityHeaderRoute(mode string) obj {
	handlers := []any{}
	for _, kv := range hostSecurityHeaders(mode) {
		handlers = append(handlers, obj{"handler": "headers", "response": obj{
			"deferred": true,
			"set":      obj{kv[0]: []any{kv[1]}},
			"require":  obj{"headers": obj{kv[0]: nil}},
		}})
	}
	if len(handlers) == 0 {
		return nil
	}
	return obj{"handle": handlers}
}

func hostRoute(h Host, settings Settings) obj {
	inner := []any{}
	if route := securityHeaderRoute(h.SecurityHeaders); route != nil {
		inner = append(inner, route)
	}
	if hasTLSRules(h) {
		inner = append(inner, tlsBindingRoute(h))
	}
	// Vor Zugriffsliste und Wartung: Ein Scanner soll auch keine Login-Seite zu sehen bekommen.
	if h.BlockExploits && h.Kind == kindProxy {
		inner = append(inner, exploitRoute())
	}
	// Reine IP-Listen prüft Caddy selbst, sie brauchen keinen Anmeldedienst und keine Login-Seite.
	rule, hasRule := settings.AccessRules[h.AccessListID]
	withLogin := h.AccessListID != 0 && hasRule && rule.HasUsers
	switch {
	case h.AccessListID == 0:
	case !hasRule:
		// Liste nicht gefunden: lieber zu als offen.
		inner = append(inner, obj{"handle": []any{errorHandler(403, "Forbidden")}, "terminal": true})
	case !rule.HasUsers:
		inner = append(inner, ipRuleRoutes(rule)...)
	}
	// Nach der Zugriffsprüfung: Ein interner Host verrät Fremden auch keine Wartung.
	if h.Maintenance && h.Kind == kindProxy {
		inner = append(inner, maintenanceRoutes(h, settings)...)
	}
	if withLogin {
		inner = append(inner, accessListRoutes(h)...)
	}
	handlers := []any{}
	if h.HSTS {
		handlers = append(handlers, obj{"handler": "headers", "response": obj{
			"set": obj{"Strict-Transport-Security": []any{"max-age=31536000"}},
		}})
	}
	switch h.Kind {
	case kindRedirect:
		location := caddyLiteral(h.RedirectURL)
		// Pfad und Abfrage hängen an einer Adresse ohne abschließenden Schrägstrich, sonst entstünde "//".
		if h.RedirectKeepPath {
			location = strings.TrimRight(location, "/") + "{http.request.uri}"
		}
		handlers = append(handlers, obj{"handler": "static_response", "status_code": h.RedirectCode,
			"headers": obj{"Location": []any{location}}})
		inner = append(inner, obj{"handle": handlers})
		return wrapHostRoute(h, inner)
	case kindDead:
		handlers = append(handlers, errorHandler(404, "Not Found"))
		inner = append(inner, obj{"handle": handlers})
		return wrapHostRoute(h, inner)
	case kindStatus:
		// Die Seite ist eine statische Datei, jeder Pfad liefert sie aus.
		handlers = append(handlers,
			obj{"handler": "headers", "response": obj{"set": obj{
				"Content-Security-Policy": []any{"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
				"Cache-Control":           []any{"no-cache"},
				"X-Robots-Tag":            []any{"noindex"},
			}}},
			obj{"handler": "rewrite", "uri": "/" + strconv.FormatInt(h.ID, 10) + ".html"},
			obj{"handler": "file_server", "root": settings.StatusRoot})
		inner = append(inner, obj{"handle": handlers})
		return wrapHostRoute(h, inner)
	}
	proxy := obj{
		"handler":   "reverse_proxy",
		"upstreams": []any{obj{"dial": net.JoinHostPort(h.UpstreamHost, strconv.Itoa(h.UpstreamPort))}},
	}
	if h.Scheme == "https" {
		tls := obj{}
		if h.SkipVerify {
			tls["insecure_skip_verify"] = true
			// Ziele wie ein weiterer Proxy wählen ihr Zertifikat anhand von SNI aus.
			// Der Name steht fest pro Host, Caddy löst hier keine Platzhalter pro Anfrage auf.
			if !h.UpstreamHostHeader && len(h.Domains) > 0 {
				tls["server_name"] = h.Domains[0]
			}
		}
		// HTTP/1.1 wie bei NPM: Über HTTP/2 lehnt ein vorgeschalteter nginx
		// Anfragen je nach Server-Block mit 421 ab.
		proxy["transport"] = obj{"protocol": "http", "tls": tls, "versions": []any{"1.1"}}
	}
	// Caddy setzt X-Forwarded-For/-Proto/-Host selbst. Diese beiden sendet NPM
	// zusätzlich, und manche Anwendungen verlassen sich darauf.
	requestHeaders := obj{
		"X-Real-IP":          []any{"{http.vars.client_ip}"},
		"X-Forwarded-Scheme": []any{"{http.request.scheme}"},
	}
	if h.UpstreamHostHeader {
		requestHeaders["Host"] = []any{"{http.reverse_proxy.upstream.hostport}"}
	}
	proxyRequest := obj{"set": requestHeaders}
	// Das Sitzungs-Cookie geht den Dienst nichts an.
	if withLogin {
		proxyRequest["replace"] = obj{"Cookie": []any{obj{"search_regexp": "(^|; *)(" + regexp.QuoteMeta(authCookie) + "|" + regexp.QuoteMeta(legacyAuthCookie) + ")=[^;]*", "replace": ""}}}
	}
	proxy["headers"] = obj{"request": proxyRequest}
	// Die WAF prüft erst nach Zugriffsliste und Wartung, direkt vor dem Ziel. Eigene Netze (WAF2)
	// gehen vorher ohne WAF zum Ziel; client_ip beachtet vertrauenswürdige Proxys.
	if c, ok := settings.Waf[h.ID]; ok {
		if ranges := hostWafBypass(c, settings.WafBypass); len(ranges) > 0 {
			list := make([]any, len(ranges))
			for i, r := range ranges {
				list[i] = r
			}
			inner = append(inner, obj{"match": []any{obj{"client_ip": obj{"ranges": list}}},
				"handle": append(append([]any{}, handlers...), proxy), "terminal": true})
		}
		handlers = append(handlers, wafHandler(c, settings.WafDir))
	}
	handlers = append(handlers, proxy)
	inner = append(inner, obj{"handle": handlers})
	return wrapHostRoute(h, inner)
}

func wrapHostRoute(h Host, inner []any) obj {
	domains := make([]any, len(h.Domains))
	for i, d := range h.Domains {
		domains[i] = d
	}
	return obj{
		"match":    []any{obj{"host": domains}},
		"handle":   []any{obj{"handler": "subroute", "routes": inner}},
		"terminal": true,
	}
}

// httpOnlyDomain: the first name Caddy serves only over HTTP (internal name without an uploaded
// certificate), or "".
func httpOnlyDomain(domains []string, files []certFile) string {
	for _, d := range domains {
		if !qualifiesForPublicCert(d) && !coveredByFile(files, d) {
			return d
		}
	}
	return ""
}

// qualifiesForPublicCert entspricht Caddys eigener Regel: Für interne Namen stellt Let's Encrypt
// kein Zertifikat aus. Sie laufen ohne eigenes Zertifikat nur über HTTP.
func qualifiesForPublicCert(d string) bool {
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if strings.HasSuffix(d, suffix) {
			return false
		}
	}
	return true
}

type CaddyClient struct {
	base string
	http *http.Client
}

func NewCaddyClient(base string) *CaddyClient {
	return &CaddyClient{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 20 * time.Second}}
}

// caddyDownError: Die Admin-API war nicht erreichbar; die Konfiguration selbst ist nicht schuld.
type caddyDownError struct{ err error }

func (e *caddyDownError) Error() string { return "Admin-API nicht erreichbar: " + e.err.Error() }
func (e *caddyDownError) Unwrap() error { return e.err }

func defaultLogExclude(s Settings) []any {
	out := []any{"http.log.access", "admin.api"}
	if len(s.Waf) > 0 {
		out = append(out, "http.handlers.waf")
	}
	return out
}

// wafLogConfig: Treffer der WAF als JSON in eine eigene Datei, die das Panel einliest.
func wafLogConfig(file string) obj {
	return obj{
		"include": []any{"http.handlers.waf"},
		"level":   "INFO",
		"encoder": obj{"format": "json"},
		"writer": obj{
			"output":         "file",
			"filename":       file,
			"mode":           "0640",
			"roll_size_mb":   50,
			"roll_keep":      2,
			"roll_keep_days": 7,
		},
	}
}

func (c *CaddyClient) Load(cfg []byte) error {
	req, err := http.NewRequest(http.MethodPost, c.base+"/load", bytes.NewReader(cfg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &caddyDownError{err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("Status %d", resp.StatusCode)
	}
	return nil
}

// Healthy prüft die Admin-API und ob unsere Server geladen sind. Ein frisch
// gestartetes Caddy ohne Konfiguration zählt als nicht synchron.
func (c *CaddyClient) Healthy(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/config/apps/http/servers/https/listen", nil)
	if err != nil {
		return false
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return resp.StatusCode == http.StatusOK && bytes.Contains(body, []byte("443"))
}
