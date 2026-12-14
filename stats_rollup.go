package main

// Verdichtete Statistik (1.10.0). /api/stats über 7 oder 30 Tage las bisher jedes Mal alle Zugriffe des
// Zeitraums. Jetzt werden abgeschlossene Stunden einmal verdichtet:
//
//   - stats_q: je Viertelstunde (UTC), Host und Bot-Flag die Summen. Daraus kommen Zeitreihe, Summen,
//     avg und die Top-Hosts, exakt für jede Zeitzone (alle Versätze sind Vielfache von 15 min).
//   - stats_h: je Stunde, Host und Bot-Flag die Zählungen je Dimension (ip, country, client, proto,
//     status, path, referer) und ein Latenz-Histogramm (lat). ip ist ungekappt, visitors bleibt exakt;
//     path und referer sind auf die häufigsten rollupTopCap je Stunde, Host und Bot-Flag gekappt.
//
// Ein Zeitraum setzt sich aus Rohdaten bis zur ersten verdichteten Stunde, den verdichteten Stunden
// und Rohdaten ab dem Ende der Verdichtung zusammen. Mit Client-Filter, ohne Verdichtung oder bei
// zu kleiner Überschneidung rechnet buildStats wie bisher nur aus den Rohdaten.

import (
	"context"
	"database/sql"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	rollupQuarter = int64(15 * 60_000)
	rollupHour    = int64(3_600_000)
	rollupDay     = 24 * rollupHour
	// So weit hinter jetzt bleibt die Verdichtung, damit spät eingelesene Zeilen noch mitkommen.
	rollupLag    = 10 * time.Minute
	rollupTopCap = 500
	// Stunden je Durchgang beim Nachverdichten älterer Zeiten.
	rollupBatch = 24

	// Latenz-Histogramm: Stufe 0 für 0 ms, Stufe 1 bis 0,1 ms, danach je Stufe 2 % mehr.
	latBase = 0.1
	latStep = 1.02
)

const rollupSchema = `
CREATE TABLE IF NOT EXISTS stats_q(
	q INTEGER NOT NULL,
	host TEXT NOT NULL,
	bot INTEGER NOT NULL,
	n INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	bytes_in INTEGER NOT NULL,
	s2 INTEGER NOT NULL,
	s3 INTEGER NOT NULL,
	s4 INTEGER NOT NULL,
	s5 INTEGER NOT NULL,
	dur REAL NOT NULL,
	pages INTEGER NOT NULL,
	PRIMARY KEY(q, host, bot)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_h(
	dim TEXT NOT NULL,
	h INTEGER NOT NULL,
	host TEXT NOT NULL,
	bot INTEGER NOT NULL,
	key TEXT NOT NULL,
	n INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	PRIMARY KEY(dim, h, host, bot, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_d(
	dim TEXT NOT NULL,
	d INTEGER NOT NULL,
	host TEXT NOT NULL,
	bot INTEGER NOT NULL,
	key TEXT NOT NULL,
	n INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	PRIMARY KEY(dim, d, host, bot, key)
) WITHOUT ROWID;
`

// rollupDims: Dimensionen mit Ausdruck, Zusatzbedingung, Länge der Rangliste in /api/stats (0 =
// keine) und Kappung je Stunde (0 = keine).
var rollupDims = []struct {
	dim, expr, extra string
	limit, cap       int
}{
	{"ip", "ip", "", 10, 0},
	{"country", "country", "", 300, 0},
	{"client", "client", "", 10, 0},
	{"proto", "proto", "", 6, 0},
	{"status", "CAST(status AS TEXT)", "", 10, 0},
	{"path", "path", "", 10, rollupTopCap},
	{"referer", "referer", " AND referer <> ''", 10, rollupTopCap},
	// Adressen mit Seitenaufrufen, für die Besucher in /api/hosts/daily; keine Rangliste.
	{"pip", "ip", " AND is_page = 1", 0, 0},
}

func floorHour(ms int64) int64 { return ms / rollupHour * rollupHour }
func ceilHour(ms int64) int64  { return (ms + rollupHour - 1) / rollupHour * rollupHour }
func floorDay(ms int64) int64  { return ms / rollupDay * rollupDay }
func ceilDay(ms int64) int64   { return (ms + rollupDay - 1) / rollupDay * rollupDay }

func latBucket(ms float64) int {
	if ms <= 0 {
		return 0
	}
	if ms <= latBase {
		return 1
	}
	return 1 + int(math.Ceil(math.Log(ms/latBase)/math.Log(latStep)))
}

// latValue ist die Obergrenze der Stufe b, auf Mikrosekunden gerundet.
func latValue(b int) float64 {
	if b <= 0 {
		return 0
	}
	return math.Round(latBase*math.Pow(latStep, float64(b-1))*1000) / 1000
}

// rollupCoverage: verdichtete Stunden [from, to); from == to heißt nichts verdichtet.
func (d *DB) rollupCoverage(q querier) (from, to int64) {
	f, _ := getSetting(q, "stats_rollup_from")
	t, _ := getSetting(q, "stats_rollup_to")
	from, _ = strconv.ParseInt(f, 10, 64)
	to, _ = strconv.ParseInt(t, 10, 64)
	if to < from {
		return 0, 0
	}
	return from, to
}

func setRollupCoverage(tx *sql.Tx, from, to int64) error {
	if err := setSetting(tx, "stats_rollup_from", strconv.FormatInt(from, 10)); err != nil {
		return err
	}
	return setSetting(tx, "stats_rollup_to", strconv.FormatInt(to, 10))
}

// rollupHour verdichtet die Stunde h und setzt danach die Abdeckung, beides in einer Transaktion.
func (d *DB) rollupHour(ctx context.Context, h, covFrom, covTo int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	end := h + rollupHour
	if _, err := tx.Exec(`DELETE FROM stats_q WHERE q >= ? AND q < ?`, h, end); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM stats_h WHERE h = ?`, h); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO stats_q(q, host, bot, n, bytes, bytes_in, s2, s3, s4, s5, dur, pages)
		SELECT ts / ? * ?, host, is_bot, COUNT(*), COALESCE(SUM(bytes),0), COALESCE(SUM(bytes_in),0),
			SUM(status BETWEEN 200 AND 299), SUM(status BETWEEN 300 AND 399), SUM(status BETWEEN 400 AND 499), SUM(status >= 500),
			COALESCE(SUM(duration_ms),0), SUM(is_page)
		FROM requests WHERE ts >= ? AND ts < ? GROUP BY 1, host, is_bot`, rollupQuarter, rollupQuarter, h, end); err != nil {
		return err
	}
	insert, err := tx.Prepare(`INSERT INTO stats_h(dim, h, host, bot, key, n, bytes) VALUES(?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insert.Close()
	type row struct {
		host     string
		bot      int
		key      string
		n, bytes int64
	}
	for _, dm := range rollupDims {
		rows, err := tx.Query(`SELECT host, is_bot, `+dm.expr+` AS k, COUNT(*) AS c, COALESCE(SUM(bytes),0) FROM requests
			WHERE ts >= ? AND ts < ?`+dm.extra+` GROUP BY host, is_bot, k ORDER BY host, is_bot, c DESC, k`, h, end)
		if err != nil {
			return err
		}
		var list []row
		kept := map[string]int{}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.host, &r.bot, &r.key, &r.n, &r.bytes); err != nil {
				rows.Close()
				return err
			}
			group := r.host + "\x00" + strconv.Itoa(r.bot)
			if dm.cap > 0 && kept[group] >= dm.cap {
				continue
			}
			kept[group]++
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range list {
			if _, err := insert.Exec(dm.dim, h, r.host, r.bot, r.key, r.n, r.bytes); err != nil {
				return err
			}
		}
	}
	// Latenz-Histogramm.
	rows, err := tx.Query(`SELECT host, is_bot, duration_ms FROM requests WHERE ts >= ? AND ts < ?`, h, end)
	if err != nil {
		return err
	}
	type hk struct {
		host string
		bot  int
		b    int
	}
	hist := map[hk]int64{}
	for rows.Next() {
		var k hk
		var dur float64
		if err := rows.Scan(&k.host, &k.bot, &dur); err != nil {
			rows.Close()
			return err
		}
		k.b = latBucket(dur)
		hist[k]++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for k, n := range hist {
		if _, err := insert.Exec("lat", h, k.host, k.bot, strconv.Itoa(k.b), n, 0); err != nil {
			return err
		}
	}
	// Ist der UTC-Tag dieser Stunde damit ganz verdichtet, kommt er in stats_d: dieselben Zeilen
	// wie in stats_h, über den Tag summiert. So liest ein Monat 30 statt 720 Gruppen je Adresse.
	if day := floorDay(h); day >= covFrom && day+rollupDay <= covTo {
		if _, err := tx.Exec(`DELETE FROM stats_d WHERE d = ?`, day); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO stats_d(dim, d, host, bot, key, n, bytes)
			SELECT dim, ?, host, bot, key, SUM(n), SUM(bytes) FROM stats_h WHERE h >= ? AND h < ?
			GROUP BY dim, host, bot, key`, day, day, day+rollupDay); err != nil {
			return err
		}
	}
	if err := setRollupCoverage(tx, covFrom, covTo); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *App) withTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := a.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// rollupStep verdichtet neue Stunden bis zum Ziel und danach bis zu rollupBatch ältere (neueste
// zuerst). Meldet, ob noch ältere Stunden fehlen.
func (a *App) rollupStep(ctx context.Context, now time.Time) (bool, error) {
	db := a.db.sql
	var minTS, maxTS sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MIN(ts), MAX(ts) FROM requests`).Scan(&minTS, &maxTS); err != nil {
		return false, err
	}
	if !minTS.Valid {
		return false, nil
	}
	// Nur Stunden, die vorbei sind und bis zu denen das Einlesen schon gekommen ist.
	target := floorHour(min(now.Add(-rollupLag).UnixMilli(), maxTS.Int64))
	from, to := a.db.rollupCoverage(db)
	if from == to {
		from, to = target, target
		if err := a.withTx(ctx, func(tx *sql.Tx) error { return setRollupCoverage(tx, from, to) }); err != nil {
			return false, err
		}
	}
	for to < target {
		if err := a.db.rollupHour(ctx, to, from, to+rollupHour); err != nil {
			return false, err
		}
		to += rollupHour
	}
	oldest := floorHour(minTS.Int64)
	for i := 0; i < rollupBatch && from > oldest; i++ {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if err := a.db.rollupHour(ctx, from-rollupHour, from-rollupHour, to); err != nil {
			return false, err
		}
		from -= rollupHour
	}
	return from > oldest, nil
}

// runStatsRollup verdichtet im Hintergrund: beim Start fehlende Stunden (neueste zuerst), danach
// jede Minute die neu abgeschlossenen. Dazu wärmt es die häufigen Abfragen vor.
func (a *App) runStatsRollup(ctx context.Context) {
	for ctx.Err() == nil {
		more, err := a.rollupStep(ctx, time.Now())
		if err != nil && ctx.Err() == nil {
			log.Printf("Statistik-Verdichtung: %v", err)
		}
		if more && err == nil {
			// Ältere Stunden in kleinen Schritten, damit das Einlesen nicht wartet.
			select {
			case <-ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		a.prewarmStats(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// prewarmStats rechnet die häufigsten Abfragen vorab, damit auch der erste Aufruf sofort kommt.
func (a *App) prewarmStats(ctx context.Context) {
	for _, r := range []string{"24h", "7d", "30d"} {
		if _, err := a.computeStats(ctx, StatsFilter{Range: r}); err != nil && ctx.Err() == nil {
			log.Printf("Statistik vorwärmen (%s): %v", r, err)
		}
	}
}

// pruneRollups passt die Verdichtung an gelöschte Rohdaten an: Stunden vor der ältesten
// verbliebenen Zeile fallen weg, eine teilweise gelöschte Stunde wird wieder aus Rohdaten gerechnet.
func (a *App) pruneRollups(ctx context.Context) {
	// Demo: Ältere Tage gibt es nur verdichtet (Rohzeilen 2 Tage, backfillDemoStats).
	if a.demo {
		return
	}
	var minTS sql.NullInt64
	if err := a.db.sql.QueryRowContext(ctx, `SELECT MIN(ts) FROM requests`).Scan(&minTS); err != nil {
		return
	}
	err := a.withTx(ctx, func(tx *sql.Tx) error {
		from, to := a.db.rollupCoverage(tx)
		keep := int64(math.MaxInt64)
		if minTS.Valid {
			keep = ceilHour(minTS.Int64)
		}
		if _, err := tx.Exec(`DELETE FROM stats_q WHERE q < ?`, keep); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM stats_h WHERE h < ?`, keep); err != nil {
			return err
		}
		// Ein angebrochener Tag fällt aus stats_d; seine übrigen Stunden stehen in stats_h.
		if _, err := tx.Exec(`DELETE FROM stats_d WHERE d < ?`, keep); err != nil {
			return err
		}
		if !minTS.Valid {
			return setRollupCoverage(tx, 0, 0)
		}
		from = max(from, keep)
		return setRollupCoverage(tx, from, max(to, from))
	})
	if err != nil {
		log.Printf("Statistik-Verdichtung: %v", err)
	}
}

// --- Abfrage -------------------------------------------------------------

type rollupPlan struct {
	f      StatsFilter
	segs   [][2]int64 // Rohdaten-Abschnitte
	r0, r1 int64      // verdichtete Stunden [r0, r1)
	cond   string     // Host- und Bot-Filter auf den verdichteten Tabellen
	args   []any
}

// planRollup teilt [from, to) in verdichtete Stunden und Rohdaten an den Rändern. ok ist false bei
// Client-Filter oder wenn keine ganze verdichtete Stunde hineinfällt.
func (a *App) planRollup(f StatsFilter, from, to int64) (rollupPlan, bool) {
	if f.Client != "" || f.ExcludeClients != "" {
		return rollupPlan{}, false
	}
	covFrom, covTo := a.db.rollupCoverage(a.db.sql)
	p := rollupPlan{f: f, r0: max(ceilHour(from), covFrom), r1: min(floorHour(to), covTo)}
	if p.r1-p.r0 < rollupHour {
		return rollupPlan{}, false
	}
	if p.r0 > from {
		p.segs = append(p.segs, [2]int64{from, p.r0})
	}
	if to > p.r1 {
		p.segs = append(p.segs, [2]int64{p.r1, to})
	}
	if f.Host != "" {
		p.cond, p.args = ` AND host = ?`, []any{f.Host}
	}
	if f.HideBots {
		p.cond += ` AND bot = 0`
	}
	return p, true
}

func (p rollupPlan) qWhere() (string, []any) {
	return ` WHERE q >= ? AND q < ?` + p.cond, append([]any{p.r0, p.r1}, p.args...)
}

// src liefert cols aus den verdichteten Zeilen der Dimension dim: ganze UTC-Tage aus stats_d, die
// Stunden davor und danach aus stats_h.
func (p rollupPlan) src(dim, cols string) (string, []any) {
	var parts []string
	var args []any
	add := func(table, col string, a, b int64) {
		if b <= a {
			return
		}
		parts = append(parts, `SELECT `+cols+` FROM `+table+` WHERE dim = ? AND `+col+` >= ? AND `+col+` < ?`+p.cond)
		args = append(append(args, dim, a, b), p.args...)
	}
	if d0, d1 := ceilDay(p.r0), floorDay(p.r1); d1 > d0 {
		add("stats_h", "h", p.r0, d0)
		add("stats_d", "d", d0, d1)
		add("stats_h", "h", d1, p.r1)
	} else {
		add("stats_h", "h", p.r0, p.r1)
	}
	return strings.Join(parts, " UNION ALL "), args
}

func (p rollupPlan) hWhere(dim string) (string, []any) {
	return ` WHERE dim = ? AND h >= ? AND h < ?` + p.cond, append([]any{dim, p.r0, p.r1}, p.args...)
}

// unionTop baut eine Rangliste aus Rohdaten-Abschnitten und verdichteten Zeilen. groups ist die
// Zahl aller verschiedenen Schlüssel, für die Dimension ip also die Besucher.
func (a *App) unionTop(ctx context.Context, p rollupPlan, rawExpr, rawExtra, rollSelect string, rollArgs []any, limit int) (items []TopItem, groups int64, err error) {
	var parts []string
	var args []any
	for _, s := range p.segs {
		where, wa := statsWhere(p.f, s[0], s[1])
		parts = append(parts, `SELECT `+rawExpr+` AS k, COUNT(*) AS c, COALESCE(SUM(bytes),0) AS b FROM requests`+where+rawExtra+` GROUP BY k`)
		args = append(args, wa...)
	}
	parts = append(parts, rollSelect)
	args = append(args, rollArgs...)
	q := `SELECT k, SUM(c) AS c, SUM(b), COUNT(*) OVER () FROM (` + strings.Join(parts, " UNION ALL ") + `) GROUP BY k ORDER BY c DESC, k LIMIT ` + strconv.Itoa(limit)
	rows, err := a.db.sql.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items = []TopItem{}
	for rows.Next() {
		var it TopItem
		if err := rows.Scan(&it.Key, &it.Count, &it.Bytes, &groups); err != nil {
			return nil, 0, err
		}
		items = append(items, it)
	}
	return items, groups, rows.Err()
}

// buildStatsRollup rechnet wie buildStatsRaw, nutzt aber die verdichteten Stunden. Liefert nil, wenn
// die Verdichtung für diesen Zeitraum nicht passt (Client-Filter, keine Abdeckung).
func (a *App) buildStatsRollup(ctx context.Context, f StatsFilter, spec rangeSpec, now time.Time) (*Stats, error) {
	db := a.db.sql
	bucketMS := spec.Bucket.Milliseconds()
	bounds, groupMS := statsBounds(now, spec, time.Local)
	if groupMS%rollupQuarter != 0 {
		// Abschnitte unter einer Viertelstunde (1h) passen nicht auf stats_q.
		return nil, nil
	}
	from, to := bounds[0], bounds[len(bounds)-1]
	p, ok := a.planRollup(f, from, to)
	if !ok {
		return nil, nil
	}

	s := &Stats{Range: f.Range, From: from, To: to, BucketMS: bucketMS, ComputedAt: now.UnixMilli()}
	series := make([]Bucket, len(bounds)-1)
	for i := range series {
		series[i] = Bucket{TS: bounds[i], End: bounds[i+1]}
	}
	var totalDuration float64
	add := func(start, n, by, in, s2, s3, s4, s5, bots int64, dur float64) {
		s.Requests += n
		s.Bytes += by
		s.BytesIn += in
		s.Errors4xx += s4
		s.Errors5xx += s5
		s.Bots += bots
		totalDuration += dur
		if i := sort.Search(len(series), func(i int) bool { return series[i].End > start }); i < len(series) {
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
	scanSums := func(q string, args []any, factor int64) error {
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b, n, by, in, s2, s3, s4, s5, bots int64
			var dur float64
			if err := rows.Scan(&b, &n, &by, &in, &s2, &s3, &s4, &s5, &bots, &dur); err != nil {
				return err
			}
			add(b*factor, n, by, in, s2, s3, s4, s5, bots, dur)
		}
		return rows.Err()
	}
	for _, seg := range p.segs {
		where, args := statsWhere(f, seg[0], seg[1])
		if err := scanSums(`SELECT ts / `+strconv.FormatInt(groupMS, 10)+` AS b,
			COUNT(*), COALESCE(SUM(bytes),0), COALESCE(SUM(bytes_in),0),
			SUM(status BETWEEN 200 AND 299), SUM(status BETWEEN 300 AND 399),
			SUM(status BETWEEN 400 AND 499), SUM(status >= 500),
			SUM(is_bot), COALESCE(SUM(duration_ms),0)
			FROM requests`+where+` GROUP BY b`, args, groupMS); err != nil {
			return nil, err
		}
	}
	qWhere, qArgs := p.qWhere()
	if err := scanSums(`SELECT q, SUM(n), SUM(bytes), SUM(bytes_in), SUM(s2), SUM(s3), SUM(s4), SUM(s5),
		SUM(CASE WHEN bot = 1 THEN n ELSE 0 END), SUM(dur) FROM stats_q`+qWhere+` GROUP BY q`, qArgs, 1); err != nil {
		return nil, err
	}
	s.Series = series
	if raw, err := getSetting(db, "bytes_in_since"); err == nil {
		s.UploadSince, _ = strconv.ParseInt(raw, 10, 64)
	}
	if s.Requests > 0 {
		s.AvgMS = totalDuration / float64(s.Requests)
	}

	// p95 aus dem Histogramm: Obergrenze der Stufe, höchstens 2 % über dem genauen Wert.
	if s.Requests > 0 {
		hist := map[int]int64{}
		for _, seg := range p.segs {
			where, wa := statsWhere(f, seg[0], seg[1])
			rows, err := db.QueryContext(ctx, `SELECT duration_ms FROM requests`+where, wa...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var d float64
				if err := rows.Scan(&d); err != nil {
					rows.Close()
					return nil, err
				}
				hist[latBucket(d)]++
			}
			rows.Close()
		}
		latSrc, latArgs := p.src("lat", "key, n")
		rows, err := db.QueryContext(ctx, `SELECT key, SUM(n) FROM (`+latSrc+`) GROUP BY key`, latArgs...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k string
			var n int64
			if err := rows.Scan(&k, &n); err != nil {
				rows.Close()
				return nil, err
			}
			b, _ := strconv.Atoi(k)
			hist[b] += n
		}
		rows.Close()
		keys := make([]int, 0, len(hist))
		for b := range hist {
			keys = append(keys, b)
		}
		sort.Ints(keys)
		offset := min(int64(float64(s.Requests)*0.95), s.Requests-1)
		var seen int64
		for _, b := range keys {
			seen += hist[b]
			if seen > offset {
				s.P95MS = latValue(b)
				break
			}
		}
	}

	// Ranglisten.
	hosts, _, err := a.unionTop(ctx, p, "host", "", `SELECT host AS k, SUM(n) AS c, SUM(bytes) AS b FROM stats_q`+qWhere+` GROUP BY k`, qArgs, 10)
	if err != nil {
		return nil, err
	}
	s.Hosts = hosts
	for _, dm := range rollupDims {
		if dm.limit == 0 {
			continue
		}
		src, sa := p.src(dm.dim, "key, n, bytes")
		items, groups, err := a.unionTop(ctx, p, dm.expr, dm.extra, `SELECT key AS k, SUM(n) AS c, SUM(bytes) AS b FROM (`+src+`) GROUP BY k`, sa, dm.limit)
		if err != nil {
			return nil, err
		}
		switch dm.dim {
		case "ip":
			// Besucher exakt: alle verschiedenen Adressen der Rangliste, ohne eigenen Durchlauf.
			s.IPs, s.Visitors = items, groups
		case "country":
			s.Countries = items
		case "client":
			s.Clients = items
		case "proto":
			s.Protos = items
		case "status":
			s.Statuses = items
		case "path":
			s.Paths = items
		case "referer":
			s.Referers = items
		}
	}
	return s, nil
}

// --- /api/hosts/daily ----------------------------------------------------

type dailyRow struct {
	host string
	day  int
	c    DailyCounts
}

// dailyFromRollup liefert Zugriffe, Seitenaufrufe und Besucher je Host und Tag sowie die Besucher je
// Host über den ganzen Zeitraum wie die Abfragen in buildHostsDaily. ok ist false, wenn die
// Verdichtung nicht passt: Client-Filter, Erfassung der Seitenaufrufe beginnt erst im Zeitraum
// (dann gelten geschätzte Werte), Tagesgrenzen nicht auf vollen UTC-Stunden (Zeitzonen mit
// halben Stunden) oder keine Abdeckung.
func (a *App) dailyFromRollup(ctx context.Context, f StatsFilter, bounds []int64, since int64) (rows []dailyRow, totals map[string]int64, ok bool, err error) {
	if since > bounds[0] {
		return nil, nil, false, nil
	}
	for _, b := range bounds {
		if b%rollupHour != 0 {
			return nil, nil, false, nil
		}
	}
	p, ok := a.planRollup(f, bounds[0], bounds[len(bounds)-1])
	if !ok {
		return nil, nil, false, nil
	}
	day := dayCaseSQL(bounds)
	db := a.db.sql

	// Zugriffe und Seitenaufrufe je Host und Tag.
	var parts []string
	var args []any
	for _, seg := range p.segs {
		where, wa := statsWhere(f, seg[0], seg[1])
		parts = append(parts, `SELECT host, `+day+` AS d, COUNT(*) AS n, SUM(is_page) AS pg FROM requests`+where+` GROUP BY host, d`)
		args = append(args, wa...)
	}
	qWhere, qArgs := p.qWhere()
	parts = append(parts, `SELECT host, `+day+` AS d, SUM(n) AS n, SUM(pages) AS pg FROM (SELECT host, q AS ts, n, pages FROM stats_q`+qWhere+`) GROUP BY host, d`)
	args = append(args, qArgs...)
	byKey := map[[2]any]int{}
	r, err := db.QueryContext(ctx, `SELECT host, d, SUM(n), SUM(pg) FROM (`+strings.Join(parts, " UNION ALL ")+`) GROUP BY host, d`, args...)
	if err != nil {
		return nil, nil, false, err
	}
	for r.Next() {
		var row dailyRow
		if err := r.Scan(&row.host, &row.day, &row.c.Requests, &row.c.Pages); err != nil {
			r.Close()
			return nil, nil, false, err
		}
		byKey[[2]any{row.host, row.day}] = len(rows)
		rows = append(rows, row)
	}
	r.Close()
	if err := r.Err(); err != nil {
		return nil, nil, false, err
	}

	// Besucher: verschiedene Adressen mit Seitenaufruf, aus Rohdaten und verdichteten Stunden.
	parts, args = nil, nil
	for _, seg := range p.segs {
		where, wa := statsWhere(f, seg[0], seg[1])
		parts = append(parts, `SELECT host, `+day+` AS d, ip FROM requests`+where+` AND is_page = 1`)
		args = append(args, wa...)
	}
	pWhere, pArgs := p.hWhere("pip")
	parts = append(parts, `SELECT host, `+day+` AS d, ip FROM (SELECT host, h AS ts, key AS ip FROM stats_h`+pWhere+`)`)
	args = append(args, pArgs...)
	union := strings.Join(parts, " UNION ALL ")
	r, err = db.QueryContext(ctx, `SELECT host, d, COUNT(DISTINCT ip) FROM (`+union+`) GROUP BY host, d`, args...)
	if err != nil {
		return nil, nil, false, err
	}
	for r.Next() {
		var host string
		var d int
		var v int64
		if err := r.Scan(&host, &d, &v); err != nil {
			r.Close()
			return nil, nil, false, err
		}
		if i, found := byKey[[2]any{host, d}]; found {
			rows[i].c.Visitors = v
		}
	}
	r.Close()
	if err := r.Err(); err != nil {
		return nil, nil, false, err
	}
	totals = map[string]int64{}
	r, err = db.QueryContext(ctx, `SELECT host, COUNT(DISTINCT ip) FROM (`+union+`) GROUP BY host`, args...)
	if err != nil {
		return nil, nil, false, err
	}
	defer r.Close()
	for r.Next() {
		var host string
		var v int64
		if err := r.Scan(&host, &v); err != nil {
			return nil, nil, false, err
		}
		totals[host] = v
	}
	return rows, totals, true, r.Err()
}
