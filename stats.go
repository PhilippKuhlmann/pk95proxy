package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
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

type StatsFilter struct {
	Range    string
	Host     string
	HideBots bool
}

type Bucket struct {
	TS       int64 `json:"ts"`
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
	entries map[StatsFilter]cacheEntry
	// Nur eine Berechnung gleichzeitig, damit sich Abfragen nicht aufstauen.
	slot chan struct{}
}

type cacheEntry struct {
	stats   *Stats
	expires time.Time
}

func newStatsCache() *statsCache {
	return &statsCache{entries: map[StatsFilter]cacheEntry{}, slot: make(chan struct{}, 1)}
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

func (c *statsCache) get(f StatsFilter) *Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[f]; ok && time.Now().Before(e.expires) {
		return e.stats
	}
	return nil
}

func (c *statsCache) put(f StatsFilter, s *Stats, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) > 200 {
		c.entries = map[StatsFilter]cacheEntry{}
	}
	c.entries[f] = cacheEntry{s, time.Now().Add(ttl)}
}

func (a *App) computeStats(ctx context.Context, f StatsFilter) (*Stats, error) {
	spec, ok := ranges[f.Range]
	if !ok {
		return nil, invalid("Unbekannter Zeitraum")
	}
	if s := a.cache.get(f); s != nil {
		return s, nil
	}
	select {
	case a.cache.slot <- struct{}{}:
		defer func() { <-a.cache.slot }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Während des Wartens hat womöglich eine andere Anfrage dasselbe berechnet.
	if s := a.cache.get(f); s != nil {
		return s, nil
	}
	now := time.Now()
	bucketMS := spec.Bucket.Milliseconds()
	to := (now.UnixMilli()/bucketMS + 1) * bucketMS
	from := to - spec.Window.Milliseconds()

	where := ` WHERE ts >= ? AND ts < ?`
	args := []any{from, to}
	if f.Host != "" {
		where += ` AND host = ?`
		args = append(args, f.Host)
	}
	if f.HideBots {
		where += ` AND is_bot = 0`
	}

	s := &Stats{Range: f.Range, From: from, To: to, BucketMS: bucketMS, ComputedAt: now.UnixMilli()}
	db := a.db.sql

	// Zeitverlauf; die Summen ergeben sich daraus, das spart einen Tabellendurchlauf.
	series := make([]Bucket, 0, spec.Window/spec.Bucket)
	byBucket := map[int64]int{}
	for ts := from; ts < to; ts += bucketMS {
		byBucket[ts] = len(series)
		series = append(series, Bucket{TS: ts})
	}
	rows, err := db.QueryContext(ctx, `SELECT ts / `+strconv.FormatInt(bucketMS, 10)+` AS b,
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
		if i, ok := byBucket[b*bucketMS]; ok {
			series[i] = Bucket{TS: b * bucketMS, S2xx: s2, S3xx: s3, S4xx: s4, S5xx: s5, Bytes: by, BytesIn: in, Requests: n}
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
			` GROUP BY k ORDER BY c DESC LIMIT ` + strconv.Itoa(limit)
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
	a.cache.put(f, s, statsTTL(spec.TTL, time.Since(now)))
	return s, nil
}

// --- Zugriffsliste -------------------------------------------------------

type RequestFilter struct {
	Host     string
	IP       string
	Country  string
	Status   string // "404", "5xx" oder leer
	Query    string // Teilstring im Pfad
	HideBots bool
	Before   int64
	After    int64
	Limit    int
}

func (a *App) listRequests(ctx context.Context, f RequestFilter) ([]RequestRow, error) {
	clauses := []string{}
	args := []any{}
	if f.Host != "" {
		clauses = append(clauses, "host = ?")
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
				return nil, invalid("Ungültiger Statusfilter")
			}
			clauses = append(clauses, "status >= ? AND status < ?")
			args = append(args, base*100, (base+1)*100)
		} else {
			code, err := strconv.Atoi(f.Status)
			if err != nil {
				return nil, invalid("Ungültiger Statusfilter")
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
	if f.HideBots {
		clauses = append(clauses, "is_bot = 0")
	}
	if f.Before > 0 {
		clauses = append(clauses, "id < ?")
		args = append(args, f.Before)
	}
	if f.After > 0 {
		clauses = append(clauses, "id > ?")
		args = append(args, f.After)
	}
	q := `SELECT id,ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer FROM requests`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := a.db.sql.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RequestRow{}
	for rows.Next() {
		var r RequestRow
		if err := rows.Scan(&r.ID, &r.TS, &r.Host, &r.Method, &r.Path, &r.Proto, &r.Status, &r.Bytes, &r.BytesIn, &r.DurationMS, &r.IP, &r.Country, &r.Client, &r.IsBot, &r.UA, &r.Referer); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Prüfung von Zertifikaten und Zielen ---------------------------------

type DomainCheck struct {
	Domain   string `json:"domain"`
	Status   string `json:"status"` // "ok" oder "pending"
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
				hc.Domains = append(hc.Domains, c.checkDomain(ctx, d))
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
	conn, err := dialer.DialContext(ctx, "tcp", c.probe)
	if err != nil {
		return dc
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	// Für unbekannte Namen liefert Caddy ein Ersatzzertifikat, das zählt nicht als gültig.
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
