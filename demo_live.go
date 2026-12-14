package main

// Zugriffe der Demo aus dem Generator (demo_traffic.go, nach ProxyDemo.php in Core v1.39.0):
// beim Start Rohzeilen der letzten 2 Tage, ältere Tage bis 30 Tage zurück nur verdichtet (aus
// Stichproben hochgerechnet), danach jede Minute neue Zeilen ins access.log. Das Einlesen, die
// Verdichtung, die IP-Sperre und die WAF-Auswertung laufen darauf wie im Betrieb.

import (
	"context"
	"database/sql"
	"log"
	"os"
	"sort"
	"strconv"
	"time"
)

const (
	demoRawDays   = 2
	demoStatsDays = 30
)

func unixMinute(t time.Time) int64 { return t.Unix() / 60 }

const demoInsertRequest = `INSERT INTO requests(ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer,is_page)
	VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

func insertDemoRows(stmt *sql.Stmt, rows []RequestRow) error {
	for _, r := range rows {
		if _, err := stmt.Exec(r.TS, r.Host, r.Method, r.Path, r.Proto, r.Status, r.Bytes, r.BytesIn, r.DurationMS,
			r.IP, r.Country, r.Client, r.IsBot, r.UA, r.Referer, r.IsPage); err != nil {
			return err
		}
	}
	return nil
}

// seedDemoTraffic: Rohzeilen der letzten 2 Tage bis zur laufenden Minute und WAF-Treffer der
// letzten 30 Tage.
func seedDemoTraffic(ctx context.Context, a *App, g *demoTraffic, now time.Time) error {
	end := unixMinute(now)
	err := a.withTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.Prepare(demoInsertRequest)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for m := end - demoRawDays*1440; m < end; m++ {
			if err := insertDemoRows(stmt, g.minuteRows(m)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	evs := g.wafEvents(now.Add(-demoStatsDays*24*time.Hour).UnixMilli(), end*60_000)
	return a.db.insertWafEvents(ctx, evs, 0, 0)
}

// backfillDemoStats füllt die Verdichtung für die Tage vor den Rohzeilen direkt aus dem Generator,
// wie rollupHour sie aus Rohzeilen bilden würde (stats_q, stats_h, für ganze Tage stats_d), in
// einer Transaktion. Danach gilt die Abdeckung bis zum Beginn der Rohzeilen; runStatsRollup
// verdichtet von dort weiter.
func backfillDemoStats(ctx context.Context, a *App, g *demoTraffic, now time.Time) error {
	rawStart := floorHour((unixMinute(now) - demoRawDays*1440) * 60_000)
	oldest := floorDay(now.Add(-demoStatsDays * 24 * time.Hour).UnixMilli())
	return a.withTx(ctx, func(tx *sql.Tx) error {
		insQ, err := tx.Prepare(`INSERT OR REPLACE INTO stats_q(q, host, bot, n, bytes, bytes_in, s2, s3, s4, s5, dur, pages) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer insQ.Close()
		insH, err := tx.Prepare(`INSERT OR REPLACE INTO stats_h(dim, h, host, bot, key, n, bytes) VALUES(?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer insH.Close()
		insD, err := tx.Prepare(`INSERT OR REPLACE INTO stats_d(dim, d, host, bot, key, n, bytes) VALUES(?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer insD.Close()
		day := map[demoDimKey]*demoCount{}
		for h := oldest; h < rawStart; h += rollupHour {
			if err := ctx.Err(); err != nil {
				return err
			}
			var rows []RequestRow
			for m := h / 60_000; m < (h+rollupHour)/60_000; m++ {
				rows = append(rows, g.minuteRows(m)...)
			}
			if err := insertDemoQuarters(insQ, rows); err != nil {
				return err
			}
			for k, c := range demoHourDims(rows) {
				if _, err := insH.Exec(k.dim, h, k.host, k.bot, k.key, c.n, c.bytes); err != nil {
					return err
				}
				if d := day[k]; d != nil {
					d.n, d.bytes = d.n+c.n, d.bytes+c.bytes
				} else {
					day[k] = &demoCount{c.n, c.bytes}
				}
			}
			// Tag zu Ende (UTC wie floorDay): nur ganze Tage kommen in stats_d.
			if next := h + rollupHour; next%rollupDay == 0 {
				if next <= rawStart {
					for k, c := range day {
						if _, err := insD.Exec(k.dim, floorDay(h), k.host, k.bot, k.key, c.n, c.bytes); err != nil {
							return err
						}
					}
				}
				day = map[demoDimKey]*demoCount{}
			}
		}
		return setRollupCoverage(tx, oldest, rawStart)
	})
}

type demoDimKey struct {
	dim, host string
	bot       int
	key       string
}

type demoCount struct{ n, bytes int64 }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// insertDemoQuarters: stats_q wie in rollupHour, je Viertelstunde, Host und Bot.
func insertDemoQuarters(ins *sql.Stmt, rows []RequestRow) error {
	type qk struct {
		q    int64
		host string
		bot  int
	}
	type qv struct {
		n, bytes, bytesIn, s2, s3, s4, s5, pages int64
		dur                                      float64
	}
	agg := map[qk]*qv{}
	for _, r := range rows {
		k := qk{r.TS / rollupQuarter * rollupQuarter, r.Host, boolInt(r.IsBot)}
		v := agg[k]
		if v == nil {
			v = &qv{}
			agg[k] = v
		}
		v.n++
		v.bytes += r.Bytes
		v.bytesIn += r.BytesIn
		v.dur += r.DurationMS
		switch {
		case r.Status >= 200 && r.Status <= 299:
			v.s2++
		case r.Status >= 300 && r.Status <= 399:
			v.s3++
		case r.Status >= 400 && r.Status <= 499:
			v.s4++
		case r.Status >= 500:
			v.s5++
		}
		if r.IsPage {
			v.pages++
		}
	}
	for k, v := range agg {
		if _, err := ins.Exec(k.q, k.host, k.bot, v.n, v.bytes, v.bytesIn, v.s2, v.s3, v.s4, v.s5, v.dur, v.pages); err != nil {
			return err
		}
	}
	return nil
}

// demoHourDims: stats_h einer Stunde wie in rollupHour (Dimensionen aus rollupDims mit Kappung,
// dazu das Latenz-Histogramm).
func demoHourDims(rows []RequestRow) map[demoDimKey]demoCount {
	out := map[demoDimKey]demoCount{}
	for _, dm := range rollupDims {
		agg := map[demoDimKey]*demoCount{}
		for _, r := range rows {
			var key string
			switch dm.dim {
			case "ip":
				key = r.IP
			case "country":
				key = r.Country
			case "client":
				key = r.Client
			case "proto":
				key = r.Proto
			case "status":
				key = strconv.Itoa(r.Status)
			case "path":
				key = r.Path
			case "referer":
				if r.Referer == "" {
					continue
				}
				key = r.Referer
			case "pip":
				if !r.IsPage {
					continue
				}
				key = r.IP
			default:
				continue
			}
			k := demoDimKey{dm.dim, r.Host, boolInt(r.IsBot), key}
			if c := agg[k]; c != nil {
				c.n, c.bytes = c.n+1, c.bytes+r.Bytes
			} else {
				agg[k] = &demoCount{1, r.Bytes}
			}
		}
		if dm.cap > 0 {
			// Je Host und Bot nur die häufigsten, wie ORDER BY c DESC, k in rollupHour.
			groups := map[string][]demoDimKey{}
			for k := range agg {
				g := k.host + "\x00" + strconv.Itoa(k.bot)
				groups[g] = append(groups[g], k)
			}
			for _, keys := range groups {
				if len(keys) <= dm.cap {
					continue
				}
				sort.Slice(keys, func(i, j int) bool {
					if agg[keys[i]].n != agg[keys[j]].n {
						return agg[keys[i]].n > agg[keys[j]].n
					}
					return keys[i].key < keys[j].key
				})
				for _, k := range keys[dm.cap:] {
					delete(agg, k)
				}
			}
		}
		for k, c := range agg {
			out[k] = *c
		}
	}
	for _, r := range rows {
		k := demoDimKey{"lat", r.Host, boolInt(r.IsBot), strconv.Itoa(latBucket(r.DurationMS))}
		c := out[k]
		c.n++
		out[k] = c
	}
	return out
}

// runDemoTraffic schreibt nach jeder vollen Minute deren Zugriffe ins access.log (das Einlesen
// holt sie wie Caddys Log) und legt die WAF-Treffer an, beginnend mit der Minute des Starts.
func runDemoTraffic(ctx context.Context, a *App, g *demoTraffic, start time.Time) {
	next := unixMinute(start)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(time.Unix((next+1)*60, 0))):
		}
		if err := writeDemoMinute(ctx, a, g, next); err != nil && ctx.Err() == nil {
			log.Printf("Demo-Zugriffe: %v", err)
		}
		next++
	}
}

func writeDemoMinute(ctx context.Context, a *App, g *demoTraffic, m int64) error {
	f, err := os.OpenFile(a.cfg.AccessLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	for _, r := range g.minuteRows(m) {
		if _, err := f.Write(append(demoLogLine(r), '\n')); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	evs := g.wafEvents(m*60_000, (m+1)*60_000)
	if len(evs) == 0 {
		return nil
	}
	if err := a.db.insertWafEvents(ctx, evs, 0, 0); err != nil {
		return err
	}
	a.wafObserve(ctx, evs)
	return nil
}
