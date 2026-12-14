package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	healthInterval  = time.Minute
	healthTimeout   = 8 * time.Second
	healthRetry     = 15 * time.Second
	healthParallel  = 6
	healthKeepDays  = 31
	healthBucket    = 30 * time.Minute
	healthUserAgent = "PK95-Proxy-Healthcheck/1"
	// Erst so viele Fehlschläge in Folge gelten als Ausfall.
	healthFailThreshold = 2
)

type HealthResult struct {
	OK        bool
	Status    int
	LatencyMS float64
	Error     string
}

// probeHost fragt das Ziel direkt ab, nicht über Caddy. Die Prüfung erscheint so
// nicht in der Zugriffsstatistik. Jede HTTP-Antwort unter 500 zählt als erreichbar,
// auch 302 oder 401: Der Dienst antwortet dann, er verlangt nur etwas vom Client.
func probeHost(ctx context.Context, h Host) HealthResult {
	serverName := h.UpstreamHost
	if h.SkipVerify && !h.UpstreamHostHeader {
		serverName = h.Domains[0]
	}
	transport := &http.Transport{
		DialContext:       guardedDial(&net.Dialer{}),
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ServerName: serverName, InsecureSkipVerify: h.SkipVerify},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       healthTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	target := h.Scheme + "://" + net.JoinHostPort(h.UpstreamHost, strconv.Itoa(h.UpstreamPort)) + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return HealthResult{Error: "Ungültiges Ziel"}
	}
	if !h.UpstreamHostHeader {
		req.Host = h.Domains[0]
	}
	req.Header.Set("User-Agent", healthUserAgent)

	start := time.Now()
	resp, err := client.Do(req)
	latency := float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		return HealthResult{LatencyMS: latency, Error: describeProbeError(err)}
	}
	resp.Body.Close()
	r := HealthResult{OK: resp.StatusCode < 500, Status: resp.StatusCode, LatencyMS: latency}
	if !r.OK {
		r.Error = "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	return r
}

func describeProbeError(err error) string {
	var certErr *tls.CertificateVerificationError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Verbindung abgelehnt"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "Ziel nicht erreichbar"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "Zeitüberschreitung"
	case errors.As(err, &certErr):
		return "Zertifikat des Ziels ungültig"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Zeitüberschreitung"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "Name nicht auflösbar"
	}
	if strings.Contains(err.Error(), "tls:") {
		return "TLS-Fehler"
	}
	return "Verbindung fehlgeschlagen"
}

type healthState struct {
	Known     bool
	Up        bool
	Since     int64
	Fails     int
	LastTS    int64
	Status    int
	LatencyMS float64
	Error     string
}

// nextHealth berechnet den neuen Zustand und meldet, ob er gewechselt hat. Ein
// einzelner Fehlschlag ändert den Zustand nicht, das vermeidet Fehlalarme.
func nextHealth(prev healthState, r HealthResult, now int64) (healthState, bool) {
	next := prev
	flipped := false
	if !next.Known {
		next.Known, next.Up, next.Since = true, true, now
	}
	next.LastTS, next.Status, next.LatencyMS, next.Error = now, r.Status, r.LatencyMS, r.Error
	if r.OK {
		next.Fails = 0
		if !next.Up {
			next.Up, next.Since, flipped = true, now, true
		}
		return next, flipped
	}
	next.Fails++
	if next.Up && next.Fails >= healthFailThreshold {
		next.Up, next.Since, flipped = false, now, true
	}
	return next, flipped
}

func (d *DB) loadHealthState(q querier, hostID int64) (healthState, error) {
	s := healthState{}
	err := q.QueryRow(`SELECT up, since, fails, last_ts, status, latency_ms, error FROM health_state WHERE host_id=?`, hostID).
		Scan(&s.Up, &s.Since, &s.Fails, &s.LastTS, &s.Status, &s.LatencyMS, &s.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	s.Known = err == nil
	return s, err
}

// recordHealth speichert ein Prüfergebnis samt Zustandswechsel und gibt den neuen Zustand zurück.
func (a *App) recordHealth(ctx context.Context, hostID int64, r HealthResult, now int64) (healthState, error) {
	tx, err := a.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return healthState{}, err
	}
	defer tx.Rollback()
	// Der Host kann während der laufenden Prüfung gelöscht worden sein.
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM hosts WHERE id=? AND enabled=1`, hostID).Scan(&exists); err != nil {
		return healthState{}, err
	}
	if exists == 0 {
		return healthState{}, nil
	}
	prev, err := a.db.loadHealthState(tx, hostID)
	if err != nil {
		return healthState{}, err
	}
	next, flipped := nextHealth(prev, r, now)
	if _, err := tx.Exec(`INSERT INTO health_checks(host_id,ts,ok,status,latency_ms) VALUES(?,?,?,?,?)`, hostID, now, r.OK, r.Status, r.LatencyMS); err != nil {
		return healthState{}, err
	}
	if _, err := tx.Exec(`INSERT INTO health_state(host_id,up,since,fails,last_ts,status,latency_ms,error) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(host_id) DO UPDATE SET up=excluded.up, since=excluded.since, fails=excluded.fails, last_ts=excluded.last_ts,
		status=excluded.status, latency_ms=excluded.latency_ms, error=excluded.error`,
		hostID, next.Up, next.Since, next.Fails, next.LastTS, next.Status, next.LatencyMS, next.Error); err != nil {
		return healthState{}, err
	}
	if flipped {
		if _, err := tx.Exec(`INSERT INTO health_events(host_id,ts,up,detail) VALUES(?,?,?,?)`, hostID, now, next.Up, r.Error); err != nil {
			return healthState{}, err
		}
	}
	return next, tx.Commit()
}

// probe prüft einen Upstream; im Demo-Modus antwortet die Attrappe.
func (a *App) probe(ctx context.Context, h Host) HealthResult {
	if a.healthProbe != nil {
		return a.healthProbe(ctx, h)
	}
	return probeHost(ctx, h)
}

func (a *App) checkHost(ctx context.Context, h Host) error {
	state, err := a.recordHealth(ctx, h.ID, a.probe(ctx, h), time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if state.Known && state.Up && state.Fails == 1 {
		// Erster Fehlschlag: bald nachprüfen, statt eine Minute auf Gewissheit zu warten.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(healthRetry):
		}
		_, err = a.recordHealth(ctx, h.ID, a.probe(ctx, h), time.Now().UnixMilli())
	}
	return err
}

func logHealthError(ctx context.Context, err error) {
	if ctx.Err() == nil {
		log.Printf("Health Check: %v", err)
	}
}

func (a *App) checkAllHosts(ctx context.Context) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		logHealthError(ctx, err)
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, healthParallel)
	for _, h := range hosts {
		// Während einer Wartung darf das Ziel ausfallen, das soll keinen Alarm auslösen und
		// nicht in die Verfügbarkeit eingehen.
		if !h.Enabled || h.Kind != kindProxy || h.Maintenance {
			continue
		}
		wg.Add(1)
		go func(h Host) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if err := a.checkHost(ctx, h); err != nil {
				logHealthError(ctx, err)
			}
		}(h)
	}
	wg.Wait()
}

func (a *App) runHealthChecks(ctx context.Context) {
	ticker := time.NewTicker(healthInterval)
	defer ticker.Stop()
	for {
		a.checkAllHosts(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-a.healthKick:
		}
	}
}

// kickHealth stößt nach einer Änderung sofort eine Prüfung an.
func (a *App) kickHealth() {
	select {
	case a.healthKick <- struct{}{}:
	default:
	}
}

// --- Auswertung ----------------------------------------------------------

type HealthBucket struct {
	TS    int64 `json:"ts"`
	OK    int64 `json:"ok"`
	Total int64 `json:"total"`
}

type HostHealth struct {
	HostID      int64          `json:"host_id"`
	Domains     []string       `json:"domains"`
	Target      string         `json:"target"`
	Enabled     bool           `json:"enabled"`
	Maintenance bool           `json:"maintenance"`
	Known       bool           `json:"known"`
	Up          bool           `json:"up"`
	Since       int64          `json:"since"`
	Fails       int            `json:"fails"`
	LastTS      int64          `json:"last_ts"`
	Status      int            `json:"status"`
	LatencyMS   float64        `json:"latency_ms"`
	Error       string         `json:"error"`
	Uptime24h   *float64       `json:"uptime_24h"`
	Uptime7d    *float64       `json:"uptime_7d"`
	Uptime30d   *float64       `json:"uptime_30d"`
	AvgMS       *float64       `json:"avg_ms"`
	Timeline    []HealthBucket `json:"timeline"`
}

type HealthEvent struct {
	ID     int64  `json:"id"`
	HostID int64  `json:"host_id"`
	Domain string `json:"domain"`
	TS     int64  `json:"ts"`
	Up     bool   `json:"up"`
	Detail string `json:"detail"`
}

type HealthReport struct {
	Hosts  []HostHealth  `json:"hosts"`
	Events []HealthEvent `json:"events"`
	Now    int64         `json:"now"`
}

func ratio(ok, total int64) *float64 {
	if total == 0 {
		return nil
	}
	v := float64(ok) / float64(total) * 100
	return &v
}

func (a *App) healthReport(ctx context.Context) (*HealthReport, error) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	day := int64(24 * time.Hour / time.Millisecond)
	bucket := healthBucket.Milliseconds()
	to := (now/bucket + 1) * bucket
	from := to - day

	report := &HealthReport{Hosts: make([]HostHealth, 0, len(hosts)), Events: []HealthEvent{}, Now: now}
	byID := map[int64]*HostHealth{}
	domainOf := map[int64]string{}
	for _, h := range hosts {
		// Weiterleitungen, 404-Hosts und Statusseiten haben kein Ziel, das ausfallen könnte.
		if h.Kind != kindProxy {
			continue
		}
		hh := HostHealth{
			HostID: h.ID, Domains: h.Domains, Enabled: h.Enabled, Maintenance: h.Maintenance,
			Target:   h.Scheme + "://" + net.JoinHostPort(h.UpstreamHost, strconv.Itoa(h.UpstreamPort)),
			Timeline: make([]HealthBucket, 0, day/bucket),
		}
		for ts := from; ts < to; ts += bucket {
			hh.Timeline = append(hh.Timeline, HealthBucket{TS: ts})
		}
		report.Hosts = append(report.Hosts, hh)
		domainOf[h.ID] = h.Domains[0]
	}
	for i := range report.Hosts {
		byID[report.Hosts[i].HostID] = &report.Hosts[i]
	}

	db := a.db.sql
	rows, err := db.QueryContext(ctx, `SELECT host_id, up, since, fails, last_ts, status, latency_ms, error FROM health_state`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var s healthState
		if err := rows.Scan(&id, &s.Up, &s.Since, &s.Fails, &s.LastTS, &s.Status, &s.LatencyMS, &s.Error); err != nil {
			rows.Close()
			return nil, err
		}
		if hh := byID[id]; hh != nil {
			hh.Known, hh.Up, hh.Since, hh.Fails, hh.LastTS, hh.Status, hh.LatencyMS, hh.Error = true, s.Up, s.Since, s.Fails, s.LastTS, s.Status, s.LatencyMS, s.Error
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Ein Durchlauf für alle Zeiträume.
	d1, d7 := now-day, now-7*day
	rows, err = db.QueryContext(ctx, `SELECT host_id,
		COALESCE(SUM(ts>=? AND ok),0), COALESCE(SUM(ts>=?),0),
		COALESCE(SUM(ts>=? AND ok),0), COALESCE(SUM(ts>=?),0),
		COALESCE(SUM(ok),0), COUNT(*),
		AVG(CASE WHEN ts>=? AND ok THEN latency_ms END)
		FROM health_checks WHERE ts>=? GROUP BY host_id`, d1, d1, d7, d7, d1, now-30*day)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, ok1, n1, ok7, n7, ok30, n30 int64
		var avg sql.NullFloat64
		if err := rows.Scan(&id, &ok1, &n1, &ok7, &n7, &ok30, &n30, &avg); err != nil {
			rows.Close()
			return nil, err
		}
		if hh := byID[id]; hh != nil {
			hh.Uptime24h, hh.Uptime7d, hh.Uptime30d = ratio(ok1, n1), ratio(ok7, n7), ratio(ok30, n30)
			if avg.Valid {
				v := avg.Float64
				hh.AvgMS = &v
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = db.QueryContext(ctx, `SELECT host_id, ts/`+strconv.FormatInt(bucket, 10)+` AS b, SUM(ok), COUNT(*) FROM health_checks WHERE ts>=? GROUP BY host_id, b`, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, b, ok, total int64
		if err := rows.Scan(&id, &b, &ok, &total); err != nil {
			rows.Close()
			return nil, err
		}
		hh := byID[id]
		if hh == nil {
			continue
		}
		if i := (b*bucket - from) / bucket; i >= 0 && i < int64(len(hh.Timeline)) {
			hh.Timeline[i].OK, hh.Timeline[i].Total = ok, total
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = db.QueryContext(ctx, `SELECT id, host_id, ts, up, detail FROM health_events ORDER BY id DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e HealthEvent
		if err := rows.Scan(&e.ID, &e.HostID, &e.TS, &e.Up, &e.Detail); err != nil {
			return nil, err
		}
		e.Domain = domainOf[e.HostID]
		report.Events = append(report.Events, e)
	}
	return report, rows.Err()
}
