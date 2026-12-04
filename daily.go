package main

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- Echte Aufrufe pro Host und Tag (/api/hosts/daily) ----------------------

// pagePathSQL ist pageByPath in SQL: keine Dateiendung im letzten Pfadabschnitt und nicht unter
// den Pfaden für Schnittstellen und Assets. rtrim(path, <alle Zeichen außer '/'>) schneidet bis
// zum letzten '/' ab; was danach folgt, ist der letzte Abschnitt. LIKE vergleicht ASCII ohne
// Rücksicht auf Groß- und Kleinschreibung, wie pageByPath.
const pagePathSQL = `(lower(path) <> '/api'` +
	` AND path NOT LIKE '/api/%' AND path NOT LIKE '/livewire%' AND path NOT LIKE '/build/%'` +
	` AND path NOT LIKE '/assets/%' AND path NOT LIKE '/static/%' AND path NOT LIKE '/\_next/%' ESCAPE '\'` +
	` AND path NOT LIKE '/favicon%'` +
	` AND instr(substr(path, length(rtrim(path, replace(path, '/', ''))) + 1), '.') = 0)`

// estimatedPageSQL schätzt Seitenaufrufe für Zeilen von vor der Erfassung: GET, 2xx oder 304
// und ein Pfad, der nach einer Seite aussieht.
const estimatedPageSQL = `(method = 'GET' AND (status BETWEEN 200 AND 299 OR status = 304) AND ` + pagePathSQL + `)`

type DailyCounts struct {
	Pages    int64 `json:"pages"`
	Visitors int64 `json:"visitors"`
	Requests int64 `json:"requests"`
}

type DailyPoint struct {
	Date string `json:"date"`
	DailyCounts
	// Der Tag liegt ganz oder teilweise vor der Erfassung, pages ist geschätzt.
	Estimated bool `json:"estimated"`
}

type HostDaily struct {
	Host string `json:"host"`
	// configured, ip (direkt auf die IP), none (ohne Host-Header) oder unknown, siehe hostType.
	HostType string       `json:"host_type"`
	Total    DailyCounts  `json:"total"`
	Series   []DailyPoint `json:"series"`
}

type DailyReport struct {
	Days  []string `json:"days"`
	From  int64    `json:"from"`
	To    int64    `json:"to"`
	Since string   `json:"since_page_tracking"`
	// Zeitpunkt der Berechnung; das Ergebnis liegt wie die Statistik eine Weile im Cache.
	ComputedAt int64       `json:"computed_at"`
	Hosts      []HostDaily `json:"hosts"`
}

// dayBounds liefert n+1 Grenzen der letzten n Tage (heute eingeschlossen) an lokaler Mitternacht.
// Bei der Zeitumstellung hat ein Tag 23 oder 25 Stunden.
func dayBounds(now time.Time, n int, loc *time.Location) []int64 {
	y, m, d := now.In(loc).Date()
	b := make([]int64, n+1)
	for i := range b {
		b[i] = time.Date(y, m, d-n+1+i, 0, 0, 0, 0, loc).UnixMilli()
	}
	return b
}

// dayCaseSQL ordnet ts dem Tag zu (0 = ältester). Die Grenzen sind ganze Zahlen aus dayBounds.
func dayCaseSQL(bounds []int64) string {
	var b strings.Builder
	b.WriteString("CASE")
	for i := 1; i < len(bounds)-1; i++ {
		b.WriteString(" WHEN ts < " + strconv.FormatInt(bounds[i], 10) + " THEN " + strconv.Itoa(i-1))
	}
	b.WriteString(" ELSE " + strconv.Itoa(len(bounds)-2) + " END")
	return b.String()
}

func (a *App) handleHostsDaily(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	days := 7
	switch q.Get("days") {
	case "", "7":
	case "30":
		days = 30
	default:
		writeErr(w, invalid("days muss 7 oder 30 sein"))
		return
	}
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	f := StatsFilter{Range: strconv.Itoa(days), Host: q.Get("host"), HideBots: q.Get("hide_bots") == "1",
		Client: client, ExcludeClients: joinClients(exclude)}
	rep, err := a.hostsDaily(r.Context(), f, days)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *App) hostsDaily(ctx context.Context, f StatsFilter, days int) (*DailyReport, error) {
	base := ranges["7d"].TTL
	if days > 7 {
		base = ranges["30d"].TTL
	}
	return cached(ctx, a.cache, cacheKey{"daily", f}, base, func(now time.Time) (*DailyReport, error) {
		return a.buildHostsDaily(ctx, f, days, now, time.Local)
	})
}

func (a *App) buildHostsDaily(ctx context.Context, f StatsFilter, days int, now time.Time, loc *time.Location) (*DailyReport, error) {
	db := a.db.sql
	bounds := dayBounds(now, days, loc)
	rep := &DailyReport{From: bounds[0], To: bounds[days], ComputedAt: now.UnixMilli(), Hosts: []HostDaily{}}
	for i := 0; i < days; i++ {
		rep.Days = append(rep.Days, time.UnixMilli(bounds[i]).In(loc).Format(time.DateOnly))
	}
	// Ab hier gibt es is_page; 0 bedeutet von Anfang an (neue Datenbank).
	var since int64
	if raw, err := getSetting(db, "page_tracking_since"); err == nil {
		since, _ = strconv.ParseInt(raw, 10, 64)
	}
	if since > 0 {
		rep.Since = time.UnixMilli(since).In(loc).Format(time.DateOnly)
	}
	// Seitenaufruf je Zeile: erfasst oder, vor der Erfassung, geschätzt.
	page := `CASE WHEN ts >= ` + strconv.FormatInt(since, 10) + ` THEN is_page ELSE ` + estimatedPageSQL + ` END`
	// Besucher zählen auf erfassten Tagen über Seitenaufrufe, auf geschätzten über alle Zugriffe.
	// Geschätzt ist jeder Tag, der vor der Erfassung beginnt, also bis zur ersten Grenze ab since.
	estEnd := int64(0)
	if since > 0 {
		estEnd = bounds[days]
		for _, b := range bounds {
			if b >= since {
				estEnd = b
				break
			}
		}
	}
	visitor := `CASE WHEN ts < ` + strconv.FormatInt(estEnd, 10) + ` OR is_page = 1 THEN ip END`

	where, args := statsWhere(f, bounds[0], bounds[days])
	hosts := map[string]*HostDaily{}
	get := func(host string) *HostDaily {
		h := hosts[host]
		if h == nil {
			h = &HostDaily{Host: host, Series: make([]DailyPoint, days)}
			for i := range h.Series {
				h.Series[i] = DailyPoint{Date: rep.Days[i], Estimated: since > 0 && bounds[i] < since}
			}
			hosts[host] = h
		}
		return h
	}
	counts, totals, ok, err := a.dailyFromRollup(ctx, f, bounds, since)
	if err != nil {
		return nil, err
	}
	if !ok {
		if counts, totals, err = a.dailyRaw(ctx, where, args, bounds, page, visitor); err != nil {
			return nil, err
		}
	}
	for _, r := range counts {
		if r.day < 0 || r.day >= days {
			continue
		}
		h := get(r.host)
		h.Series[r.day].DailyCounts = r.c
		h.Total.Requests += r.c.Requests
		h.Total.Pages += r.c.Pages
	}
	for host, v := range totals {
		if h := hosts[host]; h != nil {
			h.Total.Visitors = v
		}
	}
	domains, err := a.configuredDomains()
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		h.HostType = hostType(h.Host, domains)
		rep.Hosts = append(rep.Hosts, *h)
	}
	sort.Slice(rep.Hosts, func(i, j int) bool {
		if rep.Hosts[i].Total.Pages != rep.Hosts[j].Total.Pages {
			return rep.Hosts[i].Total.Pages > rep.Hosts[j].Total.Pages
		}
		return rep.Hosts[i].Host < rep.Hosts[j].Host
	})
	return rep, nil
}

// dailyRaw zählt je Host und Tag aus den Rohdaten; dailyFromRollup liefert dasselbe aus der
// Verdichtung.
func (a *App) dailyRaw(ctx context.Context, where string, args []any, bounds []int64, page, visitor string) ([]dailyRow, map[string]int64, error) {
	db := a.db.sql
	rows, err := db.QueryContext(ctx, `SELECT host, `+dayCaseSQL(bounds)+` AS d, COUNT(*), SUM(`+page+`),
		COUNT(DISTINCT `+visitor+`) FROM requests`+where+` GROUP BY host, d`, args...)
	if err != nil {
		return nil, nil, err
	}
	var counts []dailyRow
	for rows.Next() {
		var r dailyRow
		if err := rows.Scan(&r.host, &r.day, &r.c.Requests, &r.c.Pages, &r.c.Visitors); err != nil {
			rows.Close()
			return nil, nil, err
		}
		counts = append(counts, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	// Besucher über den ganzen Zeitraum lassen sich nicht aus den Tagen summieren.
	rows, err = db.QueryContext(ctx, `SELECT host, COUNT(DISTINCT `+visitor+`) FROM requests`+where+` GROUP BY host`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	totals := map[string]int64{}
	for rows.Next() {
		var host string
		var v int64
		if err := rows.Scan(&host, &v); err != nil {
			return nil, nil, err
		}
		totals[host] = v
	}
	return counts, totals, rows.Err()
}
