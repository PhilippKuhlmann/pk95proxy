package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rangeSpec struct {
	Window time.Duration
	Bucket time.Duration
	TTL    time.Duration
}

var ranges = map[string]rangeSpec{
	"1h":  {time.Hour, time.Minute, 5 * time.Second},
	"24h": {24 * time.Hour, 30 * time.Minute, 15 * time.Second},
	"7d":  {7 * 24 * time.Hour, 3 * time.Hour, time.Minute},
	"30d": {30 * 24 * time.Hour, 12 * time.Hour, 2 * time.Minute},
}

// statsBounds liefert die Grenzen der Abschnitte (len = Anzahl + 1, UTC-Millisekunden) und die
// Schrittweite, in der die Datenbank gruppiert. Bis 30 min sind die Abschnitte gleich lang und
// am Unix-Epoch ausgerichtet, für ganze und halbe Stunden Versatz ist das auch lokal richtig. Ab
// 3 h (Tage, Wochen) folgen sie der Wanduhr in loc: 0, 3, 6 … Uhr bzw. 0 und 12 Uhr. Dann wird
// in Viertelstunden gruppiert, das Raster jeder Zeitzone (auch +5:45).
func statsBounds(now time.Time, spec rangeSpec, loc *time.Location) (bounds []int64, groupMS int64) {
	n := int(spec.Window / spec.Bucket)
	if spec.Bucket < 3*time.Hour || (24*time.Hour)%spec.Bucket != 0 {
		step := spec.Bucket.Milliseconds()
		to := (now.UnixMilli()/step + 1) * step
		bounds = make([]int64, n+1)
		for i := range bounds {
			bounds[i] = to - int64(n-i)*step
		}
		return bounds, step
	}
	stepH := int(spec.Bucket / time.Hour)
	y, m, d := now.In(loc).Date()
	seen := map[int64]bool{}
	var all []int64
	// Rückwärts ab morgen, mit Reserve für Tage mit 23 Stunden.
	for k := 1; k >= -(n*stepH/24 + 2); k-- {
		for h := 0; h < 24; h += stepH {
			// Eine ausgefallene Stunde (Umstellung um 0 Uhr) rückt Go auf die nächste gültige.
			ts := time.Date(y, m, d+k, h, 0, 0, 0, loc).UnixMilli()
			if !seen[ts] {
				seen[ts] = true
				all = append(all, ts)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	end := sort.Search(len(all), func(i int) bool { return all[i] > now.UnixMilli() })
	return all[end-n : end+1], int64(15 * time.Minute / time.Millisecond)
}

type StatsFilter struct {
	Range    string
	Host     string
	HideBots bool
	Client   string
	// Auszublendende Clients, sortiert und mit NUL verbunden (siehe joinClients): Der Filter ist
	// Schlüssel des Caches und muss deshalb vergleichbar bleiben. Namen mit NUL lehnt
	// parseClientFilter ab; aus User-Agents entstehen sie nicht.
	ExcludeClients string
}

// maxClientFilter begrenzt exclude_client, damit eine Anfrage keine beliebig lange SQL-Liste erzeugt.
const maxClientFilter = 100

// parseClientFilter liest client und exclude_client. exclude_client wiederholt sich für mehrere
// Clients (exclude_client=a&exclude_client=b) und wird nicht an Kommas geteilt, weil Namen Kommas
// enthalten können. Verglichen wird exakt mit der Spalte client; leere Werte zählen nicht.
func parseClientFilter(q url.Values) (client string, exclude []string, err error) {
	client = q.Get("client")
	seen := map[string]bool{}
	for _, name := range q["exclude_client"] {
		if strings.ContainsRune(name, 0) {
			return "", nil, invalid("Ungültiger Client-Name")
		}
		if name != "" && !seen[name] {
			seen[name] = true
			exclude = append(exclude, name)
		}
	}
	if len(exclude) > maxClientFilter {
		return "", nil, invalid("Höchstens %d Clients ausblenden", maxClientFilter)
	}
	sort.Strings(exclude)
	return client, exclude, nil
}

func joinClients(names []string) string { return strings.Join(names, "\x00") }

func splitClients(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// clientClauses baut die Bedingungen für client und exclude_client. col ist "client" oder
// "+client": Das Plus hält den Planer beim Zeitindex, wo ohnehin ein ganzer Zeitraum gelesen wird.
func clientClauses(col, client string, exclude []string) (clauses []string, args []any) {
	if client != "" {
		clauses = append(clauses, col+" = ?")
		args = append(args, client)
	}
	if len(exclude) > 0 {
		clauses = append(clauses, col+" NOT IN ("+strings.TrimSuffix(strings.Repeat("?,", len(exclude)), ",")+")")
		for _, name := range exclude {
			args = append(args, name)
		}
	}
	return clauses, args
}

type Bucket struct {
	TS int64 `json:"ts"`
	// Ende des Abschnitts. Ab 3 h folgen die Grenzen der Ortszeit: Am Tag der Zeitumstellung
	// ist ein Abschnitt eine Stunde kürzer oder länger als bucket_ms.
	End      int64 `json:"end"`
	S2xx     int64 `json:"s2xx"`
	S3xx     int64 `json:"s3xx"`
	S4xx     int64 `json:"s4xx"`
	S5xx     int64 `json:"s5xx"`
	Bytes    int64 `json:"bytes"`
	BytesIn  int64 `json:"bytes_in"`
	Requests int64 `json:"requests"`
}

type TopItem struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
	Bytes int64  `json:"bytes"`
}

type Stats struct {
	Range      string `json:"range"`
	From       int64  `json:"from"`
	To         int64  `json:"to"`
	ComputedAt int64  `json:"computed_at"`
	BucketMS   int64  `json:"bucket_ms"`
	Requests   int64  `json:"requests"`
	Visitors   int64  `json:"visitors"`
	Bytes      int64  `json:"bytes"`
	BytesIn    int64  `json:"bytes_in"`
	// Ab hier ist der Upload erfasst, 0 bedeutet von Anfang an.
	UploadSince int64   `json:"upload_since"`
	Errors4xx   int64   `json:"errors_4xx"`
	Errors5xx   int64   `json:"errors_5xx"`
	Bots        int64   `json:"bots"`
	AvgMS       float64 `json:"avg_ms"`
	P95MS       float64 `json:"p95_ms"`

	Series    []Bucket  `json:"series"`
	Hosts     []TopItem `json:"hosts"`
	Paths     []TopItem `json:"paths"`
	IPs       []TopItem `json:"ips"`
	Countries []TopItem `json:"countries"`
	Clients   []TopItem `json:"clients"`
	Protos    []TopItem `json:"protos"`
	Statuses  []TopItem `json:"statuses"`
	Referers  []TopItem `json:"referers"`
}

// statsCache schont die Maschine: Lange Zeiträume werden nur selten neu berechnet.
type statsCache struct {
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
	// Nur eine Berechnung gleichzeitig, damit sich Abfragen nicht aufstauen.
	slot chan struct{}
}

// cacheKey trennt die Ergebnisarten (Statistik, Client-Liste) bei gleichem Filter.
type cacheKey struct {
	kind string
	f    StatsFilter
}

type cacheEntry struct {
	val     any
	expires time.Time
}

func newStatsCache() *statsCache {
	return &statsCache{entries: map[cacheKey]cacheEntry{}, slot: make(chan struct{}, 1)}
}

// statsTTL begrenzt die CPU-Last: Das Ergebnis bleibt mindestens zehnmal so lange
// gültig, wie die Berechnung gedauert hat. Ein offenes Dashboard belegt so auch bei
// sehr vielen Daten höchstens rund 10 % eines Kerns.
func statsTTL(base, took time.Duration) time.Duration {
	if adaptive := 10 * took; adaptive > base {
		return adaptive
	}
	return base
}

func (c *statsCache) get(k cacheKey) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[k]; ok && time.Now().Before(e.expires) {
		return e.val, true
	}
	return nil, false
}

func (c *statsCache) put(k cacheKey, v any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) > 200 {
		c.entries = map[cacheKey]cacheEntry{}
	}
	c.entries[k] = cacheEntry{v, time.Now().Add(ttl)}
}

// cached liefert ein noch gültiges Ergebnis oder berechnet es neu; es läuft höchstens eine
// Berechnung gleichzeitig. Das Ergebnis gilt mindestens base (siehe statsTTL).
func cached[T any](ctx context.Context, c *statsCache, k cacheKey, base time.Duration, compute func(now time.Time) (T, error)) (T, error) {
	var zero T
	if v, ok := c.get(k); ok {
		return v.(T), nil
	}
	select {
	case c.slot <- struct{}{}:
		defer func() { <-c.slot }()
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	// Während des Wartens hat womöglich eine andere Anfrage dasselbe berechnet.
	if v, ok := c.get(k); ok {
		return v.(T), nil
	}
	now := time.Now()
	v, err := compute(now)
	if err != nil {
		return zero, err
	}
	c.put(k, v, statsTTL(base, time.Since(now)))
	return v, nil
}

// statsWhere filtert nach Zeitraum, Host, Bots und Clients.
func statsWhere(f StatsFilter, from, to int64) (string, []any) {
	where := ` WHERE ts >= ? AND ts < ?`
	args := []any{from, to}
	if f.Host != "" {
		where += ` AND host = ?`
		args = append(args, f.Host)
	}
	if f.HideBots {
		where += ` AND is_bot = 0`
	}
	clauses, cArgs := clientClauses("+client", f.Client, splitClients(f.ExcludeClients))
	for _, c := range clauses {
		where += ` AND ` + c
	}
	return where, append(args, cArgs...)
}

func (a *App) computeStats(ctx context.Context, f StatsFilter) (*Stats, error) {
	spec, ok := ranges[f.Range]
	if !ok {
		return nil, invalid("Unbekannter Zeitraum")
	}
	return cached(ctx, a.cache, cacheKey{"stats", f}, spec.TTL, func(now time.Time) (*Stats, error) {
		return a.buildStats(ctx, f, spec, now)
	})
}

// buildStats nimmt die verdichteten Stunden, wo sie passen (stats_rollup.go), sonst die Rohdaten.
func (a *App) buildStats(ctx context.Context, f StatsFilter, spec rangeSpec, now time.Time) (*Stats, error) {
	if s, err := a.buildStatsRollup(ctx, f, spec, now); err != nil || s != nil {
		return s, err
	}
	return a.buildStatsRaw(ctx, f, spec, now)
}

func (a *App) buildStatsRaw(ctx context.Context, f StatsFilter, spec rangeSpec, now time.Time) (*Stats, error) {
	bucketMS := spec.Bucket.Milliseconds()
	bounds, groupMS := statsBounds(now, spec, time.Local)
	from, to := bounds[0], bounds[len(bounds)-1]
	where, args := statsWhere(f, from, to)

	s := &Stats{Range: f.Range, From: from, To: to, BucketMS: bucketMS, ComputedAt: now.UnixMilli()}
	db := a.db.sql

	// Zeitverlauf; die Summen ergeben sich daraus, das spart einen Tabellendurchlauf.
	series := make([]Bucket, len(bounds)-1)
	for i := range series {
		series[i] = Bucket{TS: bounds[i], End: bounds[i+1]}
	}
	// Gruppiert wird in Schritten, die in jeden Abschnitt ganz hineinpassen.
	rows, err := db.QueryContext(ctx, `SELECT ts / `+strconv.FormatInt(groupMS, 10)+` AS b,
		COUNT(*), COALESCE(SUM(bytes),0), COALESCE(SUM(bytes_in),0),
		SUM(status BETWEEN 200 AND 299), SUM(status BETWEEN 300 AND 399),
		SUM(status BETWEEN 400 AND 499), SUM(status >= 500),
		SUM(is_bot), COALESCE(SUM(duration_ms),0)
		FROM requests`+where+` GROUP BY b`, args...)
	if err != nil {
		return nil, err
	}
	var totalDuration float64
	for rows.Next() {
		var b, n, by, in, s2, s3, s4, s5, bots int64
		var dur float64
		if err := rows.Scan(&b, &n, &by, &in, &s2, &s3, &s4, &s5, &bots, &dur); err != nil {
			rows.Close()
			return nil, err
		}
		s.Requests += n
		s.Bytes += by
		s.BytesIn += in
		s.Errors4xx += s4
		s.Errors5xx += s5
		s.Bots += bots
		totalDuration += dur
		if i := sort.Search(len(series), func(i int) bool { return series[i].End > b*groupMS }); i < len(series) {
			sb := &series[i]
			sb.S2xx += s2
			sb.S3xx += s3
			sb.S4xx += s4
			sb.S5xx += s5
			sb.Bytes += by
			sb.BytesIn += in
			sb.Requests += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.Series = series
	if raw, err := getSetting(db, "bytes_in_since"); err == nil {
		s.UploadSince, _ = strconv.ParseInt(raw, 10, 64)
	}
	if s.Requests > 0 {
		s.AvgMS = totalDuration / float64(s.Requests)
	}

	if err := db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT ip) FROM requests`+where, args...).Scan(&s.Visitors); err != nil {
		return nil, err
	}
	if s.Requests > 0 {
		offset := int64(float64(s.Requests) * 0.95)
		if offset >= s.Requests {
			offset = s.Requests - 1
		}
		pArgs := append(append([]any{}, args...), offset)
		if err := db.QueryRowContext(ctx, `SELECT duration_ms FROM requests`+where+` ORDER BY duration_ms LIMIT 1 OFFSET ?`, pArgs...).Scan(&s.P95MS); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Zeilen können zwischen den Abfragen hinzukommen oder wegfallen.
			s.P95MS = 0
		}
	}

	top := func(expr, extra string, limit int) ([]TopItem, error) {
		q := `SELECT ` + expr + ` AS k, COUNT(*) AS c, COALESCE(SUM(bytes),0) FROM requests` + where + extra +
			` GROUP BY k ORDER BY c DESC, k LIMIT ` + strconv.Itoa(limit)
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		items := []TopItem{}
		for rows.Next() {
			var it TopItem
			if err := rows.Scan(&it.Key, &it.Count, &it.Bytes); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		return items, rows.Err()
	}
	for _, t := range []struct {
		dst   *[]TopItem
		expr  string
		extra string
		limit int
	}{
		{&s.Hosts, "host", "", 10},
		{&s.Protos, "proto", "", 6},
		{&s.Paths, "path", "", 10},
		{&s.IPs, "ip", "", 10},
		{&s.Countries, "country", "", 300},
		{&s.Clients, "client", "", 10},
		{&s.Statuses, "CAST(status AS TEXT)", "", 10},
		{&s.Referers, "referer", " AND referer <> ''", 10},
	} {
		items, err := top(t.expr, t.extra, t.limit)
		if err != nil {
			return nil, err
		}
		*t.dst = items
	}
	return s, nil
}

type ClientCount struct {
	Client string `json:"client"`
	Count  int64  `json:"count"`
	// Alle Zugriffe dieses Clients im Zeitraum sind Bots; hide_bots blendet ihn also ganz aus.
	IsBot bool `json:"is_bot"`
}

// maxClientList begrenzt die Auswahl in Core auf die häufigsten Clients.
const maxClientList = 100

// listClients nennt die häufigsten Client-Namen im Zeitraum mit ihrer Anzahl, damit Core eine
// Auswahl zum Filtern anbieten kann. Client-Filter gelten hier bewusst nicht, sonst verschwänden
// die ausgeblendeten Clients aus der Auswahl.
func (a *App) listClients(ctx context.Context, f StatsFilter) ([]ClientCount, error) {
	spec, ok := ranges[f.Range]
	if !ok {
		return nil, invalid("Unbekannter Zeitraum")
	}
	f.Client, f.ExcludeClients = "", ""
	return cached(ctx, a.cache, cacheKey{"clients", f}, spec.TTL, func(now time.Time) ([]ClientCount, error) {
		bounds, _ := statsBounds(now, spec, time.Local)
		where, args := statsWhere(f, bounds[0], bounds[len(bounds)-1])
		rows, err := a.db.sql.QueryContext(ctx, `SELECT client, COUNT(*) AS c, MIN(is_bot) FROM requests`+where+
			` GROUP BY client ORDER BY c DESC, client LIMIT `+strconv.Itoa(maxClientList), args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []ClientCount{}
		for rows.Next() {
			var c ClientCount
			if err := rows.Scan(&c.Client, &c.Count, &c.IsBot); err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, rows.Err()
	})
}

// --- Zugriffsliste -------------------------------------------------------

type RequestFilter struct {
	Host    string
	IP      string
	Country string
	Status  string // "404", "5xx" oder leer
	Query   string // Teilstring im Pfad
	// Exakt wie die Schlüssel in /api/stats: protos, paths (Pfad ohne Query) und referers (voller
	// Referer-Header, wie gespeichert).
	Proto    string
	Path     string
	Referer  string
	HideBots bool
	Client   string
	// Diese Clients ausblenden.
	ExcludeClients []string
	Before         int64
	After          int64
	// Zeitraum in ms, From inklusiv, To exklusiv; 0 heißt offen.
	From  int64
	To    int64
	Limit int
}

// requestsQuery baut das SQL für listRequests.
func requestsQuery(f RequestFilter) (string, []any, error) {
	clauses := []string{}
	args := []any{}
	// Mit exaktem Pfad oder Referer ist deren Index fast immer der beste: Er liefert wenige Treffer
	// schon in id-Reihenfolge. Das Plus hält den Planer von idx_requests_host_ts, der sonst den
	// ganzen Zeitraum des Hosts liest und sortiert (gemessen 3 s statt unter 1 ms bei 2 Mio. Zeilen).
	hostCol, tsCol := "host", "ts"
	if f.Path != "" || f.Referer != "" {
		hostCol, tsCol = "+host", "+ts"
	}
	if f.Host != "" {
		clauses = append(clauses, hostCol+" = ?")
		args = append(args, f.Host)
	}
	if f.IP != "" {
		clauses = append(clauses, "ip = ?")
		args = append(args, f.IP)
	}
	if f.Country != "" {
		clauses = append(clauses, "country = ?")
		args = append(args, f.Country)
	}
	if f.Status != "" {
		if len(f.Status) == 3 && strings.HasSuffix(f.Status, "xx") {
			base, err := strconv.Atoi(f.Status[:1])
			if err != nil {
				return "", nil, invalid("Ungültiger Statusfilter")
			}
			clauses = append(clauses, "status >= ? AND status < ?")
			args = append(args, base*100, (base+1)*100)
		} else {
			code, err := strconv.Atoi(f.Status)
			if err != nil {
				return "", nil, invalid("Ungültiger Statusfilter")
			}
			clauses = append(clauses, "status = ?")
			args = append(args, code)
		}
	}
	if f.Query != "" {
		clauses = append(clauses, `path LIKE ? ESCAPE '\'`)
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Query)
		args = append(args, "%"+escaped+"%")
	}
	// Exakte Vergleiche; die Indexe liefern die Treffer schon in id-Reihenfolge.
	for _, c := range []struct{ col, v string }{{"proto", f.Proto}, {"path", f.Path}, {"referer", f.Referer}} {
		if c.v != "" {
			clauses = append(clauses, c.col+" = ?")
			args = append(args, c.v)
		}
	}
	if f.HideBots {
		clauses = append(clauses, "is_bot = 0")
	}
	// Im SQL gefiltert, damit before/after und limit auch mit Filter stimmen.
	cClauses, cArgs := clientClauses("client", f.Client, f.ExcludeClients)
	clauses = append(clauses, cClauses...)
	args = append(args, cArgs...)
	// Über idx_requests_ts bzw. mit Host über idx_requests_host_ts.
	if f.From > 0 {
		clauses = append(clauses, tsCol+" >= ?")
		args = append(args, f.From)
	}
	if f.To > 0 {
		clauses = append(clauses, tsCol+" < ?")
		args = append(args, f.To)
	}
	if f.Before > 0 {
		clauses = append(clauses, "id < ?")
		args = append(args, f.Before)
	}
	if f.After > 0 {
		clauses = append(clauses, "id > ?")
		args = append(args, f.After)
	}
	q := `SELECT id,ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer,is_page FROM requests`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	return q, args, nil
}

func (a *App) listRequests(ctx context.Context, f RequestFilter) ([]RequestRow, error) {
	q, args, err := requestsQuery(f)
	if err != nil {
		return nil, err
	}
	rows, err := a.db.sql.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RequestRow{}
	for rows.Next() {
		var r RequestRow
		if err := rows.Scan(&r.ID, &r.TS, &r.Host, &r.Method, &r.Path, &r.Proto, &r.Status, &r.Bytes, &r.BytesIn, &r.DurationMS, &r.IP, &r.Country, &r.Client, &r.IsBot, &r.UA, &r.Referer, &r.IsPage); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Prüfung von Zertifikaten und Zielen ---------------------------------

type DomainCheck struct {
	Domain   string `json:"domain"`
	Status   string `json:"status"` // "ok", "pending" oder "http" (interner Name ohne Zertifikat, nur HTTP)
	Issuer   string `json:"issuer,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"`
	// Erkennt eigene Zertifikate wieder.
	Fingerprint string `json:"-"`
}

type HostCheck struct {
	HostID        int64         `json:"host_id"`
	UpstreamKnown bool          `json:"upstream_known"`
	UpstreamUp    bool          `json:"upstream_up"`
	Upstream      string        `json:"upstream_error,omitempty"`
	Domains       []DomainCheck `json:"domains"`
}

type hostChecker struct {
	probe string
	mu    sync.Mutex
	last  []HostCheck
	at    time.Time
	key   string
}

func newHostChecker(probe string) *hostChecker { return &hostChecker{probe: probe} }

// Check fragt Caddy per TLS-Handshake, welches Zertifikat es ausliefert. Den Zustand
// der Ziele liefern die Health Checks. Das zeigt
// genau das, was auch Besucher sehen, unabhängig vom Zertifikatsspeicher.
func (c *hostChecker) Check(ctx context.Context, hosts []Host) []HostCheck {
	key := ""
	for _, h := range hosts {
		key += fmt.Sprintf("%d:%d:%v;", h.ID, h.UpdatedAt, h.Enabled)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == key && time.Since(c.at) < 15*time.Second {
		return c.last
	}
	results := make([]HostCheck, 0, len(hosts))
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		wg.Add(1)
		go func(h Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hc := HostCheck{HostID: h.ID, Domains: []DomainCheck{}}
			for _, d := range h.Domains {
				dc := c.checkDomain(ctx, d)
				// Interne Namen ohne eigenes Zertifikat laufen nur über HTTP, es wird keines geholt.
				if dc.Status != "ok" && !qualifiesForPublicCert(d) {
					dc = DomainCheck{Domain: d, Status: "http"}
				}
				hc.Domains = append(hc.Domains, dc)
			}
			mu.Lock()
			results = append(results, hc)
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	c.last, c.at, c.key = results, time.Now(), key
	return results
}

func (c *hostChecker) checkDomain(ctx context.Context, domain string) DomainCheck {
	dc := DomainCheck{Domain: domain, Status: "pending"}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 2 * time.Second},
		// Nur zum Auslesen des Zertifikats; es werden keine Daten übertragen.
		Config: &tls.Config{ServerName: domain, InsecureSkipVerify: true},
	}
	if guardCheck(c.probe) != nil {
		return dc
	}
	conn, err := dialer.DialContext(ctx, "tcp", c.probe)
	if err != nil {
		return dc
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	// Ein Zertifikat für einen anderen Namen (bis 1.12 das Ersatzzertifikat) zählt nicht als gültig.
	if len(certs) == 0 || certs[0].VerifyHostname(domain) != nil {
		return dc
	}
	dc.Status = "ok"
	dc.Issuer = certs[0].Issuer.CommonName
	if len(certs[0].Issuer.Organization) > 0 {
		dc.Issuer = certs[0].Issuer.Organization[0]
	}
	dc.NotAfter = certs[0].NotAfter.Unix()
	sum := sha256.Sum256(certs[0].Raw)
	dc.Fingerprint = hex.EncodeToString(sum[:])
	return dc
}
