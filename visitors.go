package main

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// --- Besucher eines Hosts an einem Tag (/api/hosts/visitors) ----------------

const (
	maxVisitors     = 200
	maxVisitorPaths = 100
)

// Art des Hostnamens in den Zugriffen. Unbekannte Namen beantwortet Caddy mit der Standardseite und
// protokolliert sie mit dem Host-Header, wie er kam: Wer die öffentliche IP direkt aufruft (Scanner,
// Browser mit http://<IP>), erscheint mit der IP als Host.
const (
	hostTypeConfigured = "configured" // eine Domain eines eingerichteten Hosts
	hostTypeIP         = "ip"         // direkt auf eine IP-Adresse, ohne Domain
	hostTypeNone       = "none"       // ohne Host-Header
	hostTypeUnknown    = "unknown"    // ein Name, für den es keinen Host gibt
)

func hostType(host string, domains []string) string {
	switch {
	case host == "":
		return hostTypeNone
	case net.ParseIP(host) != nil:
		return hostTypeIP
	case certCovers(domains, host):
		return hostTypeConfigured
	}
	return hostTypeUnknown
}

// configuredDomains liefert die Domains aller Hosts, auch Wildcards.
func (a *App) configuredDomains() ([]string, error) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, h := range hosts {
		for _, d := range h.Domains {
			domains = append(domains, strings.ToLower(d))
		}
	}
	return domains, nil
}

type VisitorPath struct {
	TS      int64  `json:"ts"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Status  int    `json:"status"`
	Client  string `json:"client"`
	Referer string `json:"referer"`
}

type Visitor struct {
	IP      string   `json:"ip"`
	Country string   `json:"country"`
	Clients []string `json:"clients"`
	// Alle Zugriffe dieser Adresse sind als Bot erkannt.
	IsBot    bool  `json:"is_bot"`
	Pages    int64 `json:"pages"`
	Requests int64 `json:"requests"`
	// Erster und letzter Eintrag der Auswahl in paths, vor der Kürzung.
	First          int64         `json:"first"`
	Last           int64         `json:"last"`
	Paths          []VisitorPath `json:"paths"`
	PathsTruncated bool          `json:"paths_truncated"`
}

type VisitorsReport struct {
	Host     string `json:"host"`
	HostType string `json:"host_type"`
	Date     string `json:"date"`
	From     int64  `json:"from"`
	To       int64  `json:"to"`
	// Der Tag beginnt vor der Erfassung, Seitenaufrufe sind geschätzt.
	Estimated  bool      `json:"estimated"`
	PagesOnly  bool      `json:"pages_only"`
	ComputedAt int64     `json:"computed_at"`
	Visitors   []Visitor `json:"visitors"`
	// Alle Adressen der Auswahl; mehr als maxVisitors stehen nicht in visitors.
	TotalVisitors     int64 `json:"total_visitors"`
	VisitorsTruncated bool  `json:"visitors_truncated"`
}

type visitorsQuery struct {
	f         StatsFilter // ohne Host: "" heißt hier „ohne Host-Header“, nicht „alle“
	host      string
	date      string
	pagesOnly bool
}

func (a *App) handleHostsVisitors(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	if !q.Has("host") {
		writeErr(w, invalid("host fehlt"))
		return
	}
	date := q.Get("date")
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		writeErr(w, invalid("date muss JJJJ-MM-TT sein"))
		return
	}
	pagesOnly := true
	switch q.Get("pages_only") {
	case "", "1":
	case "0":
		pagesOnly = false
	default:
		writeErr(w, invalid("pages_only muss 0 oder 1 sein"))
		return
	}
	client, exclude, err := parseClientFilter(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	vq := visitorsQuery{
		f:    StatsFilter{HideBots: q.Get("hide_bots") == "1", Client: client, ExcludeClients: joinClients(exclude)},
		host: strings.ToLower(q.Get("host")), date: date, pagesOnly: pagesOnly,
	}
	rep, err := a.hostVisitors(r.Context(), vq)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *App) hostVisitors(ctx context.Context, vq visitorsQuery) (*VisitorsReport, error) {
	// Host, Tag und Auswahl stecken in kind, so bleibt der Schlüssel vergleichbar.
	kind := "visitors\x00" + vq.host + "\x00" + vq.date + "\x00" + strconv.FormatBool(vq.pagesOnly)
	return cached(ctx, a.cache, cacheKey{kind, vq.f}, ranges["24h"].TTL, func(now time.Time) (*VisitorsReport, error) {
		return a.buildHostVisitors(ctx, vq, now, time.Local)
	})
}

// dayRange liefert Anfang und Ende eines lokalen Tages; bei der Zeitumstellung 23 oder 25 Stunden.
func dayRange(date string, loc *time.Location) (int64, int64, error) {
	d, err := time.ParseInLocation(time.DateOnly, date, loc)
	if err != nil {
		return 0, 0, invalid("date muss JJJJ-MM-TT sein")
	}
	y, m, day := d.Date()
	return time.Date(y, m, day, 0, 0, 0, 0, loc).UnixMilli(), time.Date(y, m, day+1, 0, 0, 0, 0, loc).UnixMilli(), nil
}

func (a *App) buildHostVisitors(ctx context.Context, vq visitorsQuery, now time.Time, loc *time.Location) (*VisitorsReport, error) {
	db := a.db.sql
	from, to, err := dayRange(vq.date, loc)
	if err != nil {
		return nil, err
	}
	domains, err := a.configuredDomains()
	if err != nil {
		return nil, err
	}
	rep := &VisitorsReport{Host: vq.host, HostType: hostType(vq.host, domains), Date: vq.date, From: from, To: to,
		PagesOnly: vq.pagesOnly, ComputedAt: now.UnixMilli(), Visitors: []Visitor{}}

	var since int64
	if raw, err := getSetting(db, "page_tracking_since"); err == nil {
		since, _ = strconv.ParseInt(raw, 10, 64)
	}
	rep.Estimated = since > 0 && from < since
	// Seitenaufruf je Zeile wie in /api/hosts/daily: erfasst oder, vor der Erfassung, geschätzt.
	page := `(CASE WHEN ts >= ` + strconv.FormatInt(since, 10) + ` THEN is_page ELSE ` + estimatedPageSQL + ` END)`

	// Der Host steht immer in der Bedingung, auch leer; das nutzt idx_requests_host_ts.
	where, args := statsWhere(vq.f, from, to)
	where += ` AND host = ?`
	args = append(args, vq.host)

	// Die Auswahl für paths, first und last: Seitenaufrufe oder alle Zugriffe.
	sel, having := "1", ""
	if vq.pagesOnly {
		sel, having = page, ` HAVING pages > 0`
	}
	rows, err := db.QueryContext(ctx, `SELECT ip, MAX(country), MIN(is_bot), SUM(`+page+`) AS pages, COUNT(*) AS n,
		MIN(CASE WHEN `+sel+` THEN ts END), MAX(CASE WHEN `+sel+` THEN ts END), COUNT(*) OVER ()
		FROM requests`+where+` GROUP BY ip`+having+` ORDER BY pages DESC, n DESC, ip LIMIT `+strconv.Itoa(maxVisitors), args...)
	if err != nil {
		return nil, err
	}
	index := map[string]int{}
	for rows.Next() {
		var v Visitor
		if err := rows.Scan(&v.IP, &v.Country, &v.IsBot, &v.Pages, &v.Requests, &v.First, &v.Last, &rep.TotalVisitors); err != nil {
			rows.Close()
			return nil, err
		}
		v.Clients, v.Paths = []string{}, []VisitorPath{}
		index[v.IP] = len(rep.Visitors)
		rep.Visitors = append(rep.Visitors, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rep.VisitorsTruncated = rep.TotalVisitors > int64(len(rep.Visitors))
	if len(rep.Visitors) == 0 {
		return rep, nil
	}

	// Nur die gelisteten Adressen. "+ip" hält den Planer bei idx_requests_host_ts.
	ipWhere := where + ` AND +ip IN (` + strings.TrimSuffix(strings.Repeat("?,", len(rep.Visitors)), ",") + `)`
	ipArgs := append([]any{}, args...)
	for _, v := range rep.Visitors {
		ipArgs = append(ipArgs, v.IP)
	}

	// Clients je Adresse über alle ihre Zugriffe, der häufigste zuerst.
	rows, err = db.QueryContext(ctx, `SELECT ip, client, COUNT(*) AS n FROM requests`+ipWhere+
		` GROUP BY ip, client ORDER BY ip, n DESC, client`, ipArgs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip, client string
		var n int64
		if err := rows.Scan(&ip, &client, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if i, ok := index[ip]; ok && client != "" {
			rep.Visitors[i].Clients = append(rep.Visitors[i].Clients, client)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Pfade chronologisch; je Adresse einer mehr als erlaubt, daran zeigt sich die Kürzung.
	rows, err = db.QueryContext(ctx, `SELECT ip, ts, method, path, status, client, referer FROM (
		SELECT id, ip, ts, method, path, status, client, referer, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY ts, id) AS rn
		FROM requests`+ipWhere+` AND `+sel+`) WHERE rn <= `+strconv.Itoa(maxVisitorPaths+1)+` ORDER BY ip, ts, id`, ipArgs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip string
		var p VisitorPath
		if err := rows.Scan(&ip, &p.TS, &p.Method, &p.Path, &p.Status, &p.Client, &p.Referer); err != nil {
			rows.Close()
			return nil, err
		}
		i, ok := index[ip]
		if !ok {
			continue
		}
		if v := &rep.Visitors[i]; len(v.Paths) < maxVisitorPaths {
			v.Paths = append(v.Paths, p)
		} else {
			v.PathsTruncated = true
		}
	}
	rows.Close()
	return rep, rows.Err()
}
