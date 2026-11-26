package main

// Protokoll der WAF: Coraza schreibt jede passende Regel einzeln ins Log (Logger http.handlers.waf),
// dazu unsere Zusammenfassung (Regel wafSummaryRuleID) mit Anomalie-Wert, Host-Header und Methode.
// Das Panel bündelt die Zeilen über die Transaktions-ID zu einem Eintrag pro Anfrage.
//
// Datenschutz: Der Pfad steht ohne Query, gefundene Werte (data) werden nie gespeichert, nur die
// Stelle (target, etwa ARGS:user). Request-Bodies landen nie im Protokoll.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wafActionDetected = "detected"
	wafActionBlocked  = "blocked"

	wafPendingMax   = 10_000
	wafPendingAge   = 10 * time.Second
	wafNoisyPerDay  = 200
	wafMaxRules     = 50
	wafMaxTargetLen = 100
)

type WafRule struct {
	ID       int    `json:"id"`
	Msg      string `json:"msg"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
}

type WafEvent struct {
	ID      int64     `json:"id"`
	TS      int64     `json:"ts"`
	Host    string    `json:"host"`
	HostID  int64     `json:"host_id"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	IP      string    `json:"ip"`
	Country string    `json:"country"`
	Score   int       `json:"score"`
	Action  string    `json:"action"`
	Rules   []WafRule `json:"rules"`
}

// --- Parser --------------------------------------------------------------

var (
	wafFieldRe  = regexp.MustCompile(`\[([a-z_0-9]+) "((?:[^"\\]|\\.)*)"\]`)
	wafTargetRe = regexp.MustCompile(`found within ([A-Z_]+(?::\S*?)?): `)
)

// Regeln, die nur zählen oder berichten, sind keine eigenen Treffer.
func wafReportingRule(id int) bool {
	return id == wafSummaryRuleID || id == 949110 || id == 959100 || (id >= 980000 && id < 981000)
}

type wafPending struct {
	first   time.Time
	ts      int64
	ip      string
	uri     string
	rules   []WafRule
	seen    map[int]bool
	blocked bool
}

type wafParser struct {
	pending map[string]*wafPending
	// Ordnet einen Host-Header einem eingerichteten Host zu.
	lookup func(name string) (int64, string)
	geo    *Geo
}

func newWafParser(lookup func(string) (int64, string), geo *Geo) *wafParser {
	return &wafParser{pending: map[string]*wafPending{}, lookup: lookup, geo: geo}
}

type wafLogLine struct {
	TS       float64 `json:"ts"`
	Logger   string  `json:"logger"`
	Msg      string  `json:"msg"`
	UniqueID string  `json:"unique_id"`
	ClientIP string  `json:"client_ip"`
}

func unquoteField(v string) string {
	if s, err := strconv.Unquote(`"` + v + `"`); err == nil {
		return s
	}
	return v
}

// line verarbeitet eine Logzeile und liefert einen fertigen Eintrag, sobald die Zusammenfassung kommt.
func (p *wafParser) line(raw []byte, now time.Time) *WafEvent {
	var l wafLogLine
	if json.Unmarshal(raw, &l) != nil || l.Logger != "http.handlers.waf" {
		return nil
	}
	ts := int64(l.TS * 1000)
	// coraza-caddy meldet einen Block zusätzlich als eigene Zeile.
	if l.Msg == "WAF rule violation detected" && l.UniqueID != "" {
		pend := p.get(l.UniqueID, now, ts)
		pend.blocked = true
		if pend.ip == "" {
			pend.ip = l.ClientIP
		}
		return nil
	}
	if !strings.HasPrefix(l.Msg, "[client ") {
		return nil
	}
	fields := map[string]string{}
	for _, m := range wafFieldRe.FindAllStringSubmatch(l.Msg, -1) {
		if _, dup := fields[m[1]]; !dup {
			fields[m[1]] = unquoteField(m[2])
		}
	}
	txID := fields["unique_id"]
	id, err := strconv.Atoi(fields["id"])
	if txID == "" || err != nil {
		return nil
	}
	pend := p.get(txID, now, ts)
	if pend.ip == "" {
		pend.ip = fields["client"]
	}
	if pend.uri == "" {
		pend.uri = fields["uri"]
	}
	if strings.Contains(l.Msg, "Coraza: Access denied") {
		pend.blocked = true
	}
	if id == wafSummaryRuleID {
		delete(p.pending, txID)
		return p.finish(pend, fields["data"])
	}
	if wafReportingRule(id) || pend.seen[id] || len(pend.rules) >= wafMaxRules {
		return nil
	}
	pend.seen[id] = true
	target := ""
	if m := wafTargetRe.FindStringSubmatch(fields["data"]); m != nil {
		target = truncate(m[1], wafMaxTargetLen)
	}
	pend.rules = append(pend.rules, WafRule{ID: id, Msg: truncate(fields["msg"], 200), Severity: strings.ToUpper(fields["severity"]), Target: target})
	return nil
}

func (p *wafParser) get(txID string, now time.Time, ts int64) *wafPending {
	pend := p.pending[txID]
	if pend == nil {
		if len(p.pending) >= wafPendingMax {
			p.pending = map[string]*wafPending{}
		}
		pend = &wafPending{first: now, ts: ts, seen: map[int]bool{}}
		p.pending[txID] = pend
	}
	return pend
}

// finish baut den Eintrag aus den gesammelten Zeilen und der Zusammenfassung "pk95|score|schwelle|host|methode".
func (p *wafParser) finish(pend *wafPending, summary string) *WafEvent {
	if len(pend.rules) == 0 {
		return nil
	}
	ev := &WafEvent{TS: pend.ts, IP: pend.ip, Path: truncate(stripQuery(pend.uri), 500), Rules: pend.rules, Action: wafActionDetected}
	if parts := strings.SplitN(summary, "|", 5); len(parts) == 5 && parts[0] == "pk95" {
		ev.Score, _ = strconv.Atoi(parts[1])
		ev.Host = strings.ToLower(hostnameOf(parts[3]))
		ev.Method = truncate(parts[4], 16)
	}
	if pend.blocked {
		ev.Action = wafActionBlocked
	}
	if p.lookup != nil {
		ev.HostID, ev.Host = p.lookup(ev.Host)
	}
	ev.Country = p.geo.Country(ev.IP)
	return ev
}

// expire liefert angefangene Einträge, deren Zusammenfassung ausblieb (etwa bei Abbruch der Verbindung).
func (p *wafParser) expire(now time.Time) []WafEvent {
	var out []WafEvent
	for id, pend := range p.pending {
		if now.Sub(pend.first) < wafPendingAge {
			continue
		}
		delete(p.pending, id)
		if ev := p.finish(pend, ""); ev != nil {
			out = append(out, *ev)
		}
	}
	return out
}

// --- Einlesen ------------------------------------------------------------

// wafHostLookup ordnet Host-Header den eingerichteten Hosts zu (auch über Wildcards).
func (a *App) wafHostLookup() func(string) (int64, string) {
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		hosts = nil
	}
	return func(name string) (int64, string) {
		for _, h := range hosts {
			if certCovers(h.Domains, name) {
				return h.ID, name
			}
		}
		return 0, name
	}
}

func (a *App) runWafIngest(ctx context.Context) {
	for ctx.Err() == nil {
		err := a.tailWafOnce(ctx)
		if err == errLogRotated {
			continue
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("WAF-Protokoll: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *App) tailWafOnce(ctx context.Context) error {
	path := a.wafLog()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Noch kein Host mit WAF.
		}
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	inode := fileInode(fi)
	iStr, _ := getSetting(a.db.sql, "waf_tail_inode")
	oStr, _ := getSetting(a.db.sql, "waf_tail_offset")
	savedInode, _ := strconv.ParseUint(iStr, 10, 64)
	offset, _ := strconv.ParseInt(oStr, 10, 64)
	if savedInode != inode || offset > fi.Size() {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	parser := newWafParser(a.wafHostLookup(), a.geo)
	reader := bufio.NewReaderSize(f, 64*1024)
	var pendingLine bytes.Buffer
	var batch []WafEvent
	saved := offset
	lastLookup := time.Now()
	flush := func() error {
		if err := a.db.insertWafEvents(ctx, batch, inode, offset); err != nil {
			return err
		}
		saved = offset
		a.wafObserve(ctx, batch)
		batch = batch[:0]
		return nil
	}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			pendingLine.Write(line)
			if err == nil {
				offset += int64(pendingLine.Len())
				if ev := parser.line(bytes.TrimSpace(pendingLine.Bytes()), time.Now()); ev != nil {
					batch = append(batch, *ev)
				}
				pendingLine.Reset()
				if len(batch) >= ingestBatch {
					if err := flush(); err != nil {
						return err
					}
				}
				continue
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		batch = append(batch, parser.expire(time.Now())...)
		if len(batch) > 0 || offset != saved {
			if err := flush(); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
		// Neue Hosts kennen.
		if time.Since(lastLookup) > time.Minute {
			parser.lookup, lastLookup = a.wafHostLookup(), time.Now()
		}
		cur, statErr := os.Stat(path)
		if statErr == nil && fileInode(cur) != inode {
			if n, _ := reader.Peek(1); len(n) == 0 {
				return errLogRotated
			}
		}
		if statErr == nil && fileInode(cur) == inode && cur.Size() < offset {
			return errLogRotated
		}
	}
}

func (d *DB) insertWafEvents(ctx context.Context, evs []WafEvent, inode uint64, offset int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(evs) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO waf_events(ts,host_id,host,method,path,ip,country,score,action,rules,rule_ids) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i := range evs {
			ev := &evs[i]
			rules, _ := json.Marshal(ev.Rules)
			ids := ","
			for _, r := range ev.Rules {
				ids += strconv.Itoa(r.ID) + ","
			}
			res, err := stmt.Exec(ev.TS, ev.HostID, ev.Host, ev.Method, ev.Path, ev.IP, ev.Country, ev.Score, ev.Action, string(rules), ids)
			if err != nil {
				return err
			}
			ev.ID, _ = res.LastInsertId()
		}
	}
	if err := setSetting(tx, "waf_tail_inode", strconv.FormatUint(inode, 10)); err != nil {
		return err
	}
	if err := setSetting(tx, "waf_tail_offset", strconv.FormatInt(offset, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Auswertung: IP-Sperre und viele Treffer im Lernmodus ----------------

type wafStatsState struct {
	mu sync.Mutex
	// Treffer heute je Host im Modus detect, für den Tag in day.
	day   string
	count map[int64]int
	sent  map[int64]bool
}

func (a *App) wafObserve(ctx context.Context, evs []WafEvent) {
	if len(evs) == 0 {
		return
	}
	a.guardObserveWaf(ctx, evs)
	a.wafNoisy(evs, time.Now())
}

// wafNoisy meldet einen Host im Modus detect, sobald er heute wafNoisyPerDay Treffer hat, einmal am Tag.
func (a *App) wafNoisy(evs []WafEvent, now time.Time) {
	all, err := a.db.loadWafConfigs(a.db.sql)
	if err != nil {
		return
	}
	day := now.Format(time.DateOnly)
	st := &a.wafStats
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.day != day {
		st.day, st.count, st.sent = day, map[int64]int{}, map[int64]bool{}
		raw, _ := getSetting(a.db.sql, "waf_noisy_sent")
		var sent map[string]string
		_ = json.Unmarshal([]byte(raw), &sent)
		for id, d := range sent {
			if n, err := strconv.ParseInt(id, 10, 64); err == nil && d == day {
				st.sent[n] = true
			}
		}
	}
	y, m, d := now.Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, now.Location()).UnixMilli()
	for _, ev := range evs {
		if ev.HostID == 0 || all[ev.HostID].Mode != wafModeDetect || st.sent[ev.HostID] {
			continue
		}
		if _, ok := st.count[ev.HostID]; !ok {
			// Erster Treffer seit dem Start: die schon gespeicherten Einträge davor mitzählen.
			var n int
			_ = a.db.sql.QueryRow(`SELECT COUNT(*) FROM waf_events WHERE host_id=? AND ts>=? AND id<?`, ev.HostID, start, ev.ID).Scan(&n)
			st.count[ev.HostID] = n
		}
		st.count[ev.HostID]++
		if st.count[ev.HostID] < wafNoisyPerDay {
			continue
		}
		st.sent[ev.HostID] = true
		sent := map[string]string{}
		for id := range st.sent {
			sent[strconv.FormatInt(id, 10)] = day
		}
		if raw, err := json.Marshal(sent); err == nil {
			_ = setSetting(a.db.sql, "waf_noisy_sent", string(raw))
		}
		a.emitWafEvent(notifyMessage{
			Subject: "PK95 Proxy: viele WAF-Treffer auf " + ev.Host, Type: "waf.noisy", Severity: "warning",
			Text: ev.Host + " steht auf „nur erkennen“ und hatte heute " + strconv.Itoa(st.count[ev.HostID]) +
				" Treffer. Ausnahmen prüfen oder auf „blockieren“ stellen.",
			Data: map[string]any{"host_id": ev.HostID, "domain": ev.Host, "detected": st.count[ev.HostID], "top_rules": a.wafTopRules(ev.HostID, start, 3)},
		})
	}
}

type wafRuleCount struct {
	ID    int    `json:"id"`
	Msg   string `json:"msg"`
	Count int64  `json:"count"`
}

func (a *App) wafTopRules(hostID, since int64, n int) []wafRuleCount {
	out := []wafRuleCount{}
	rows, err := a.db.sql.Query(`SELECT json_extract(r.value,'$.id') AS rid, MAX(json_extract(r.value,'$.msg')), COUNT(*) AS c
		FROM waf_events, json_each(waf_events.rules) r WHERE host_id=? AND ts>=? GROUP BY rid ORDER BY c DESC, rid LIMIT ?`, hostID, since, n)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c wafRuleCount
		if rows.Scan(&c.ID, &c.Msg, &c.Count) == nil {
			out = append(out, c)
		}
	}
	return out
}

// --- API: Protokoll ------------------------------------------------------

// handleWafEvents: neueste zuerst, Filter und Paging wie /api/requests.
func (a *App) handleWafEvents(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	f := fieldErrors{}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	clauses, args := []string{}, []any{}
	add := func(c string, v ...any) { clauses = append(clauses, c); args = append(args, v...) }
	if v := q.Get("host"); v != "" {
		add("host = ?", strings.ToLower(v))
	}
	for _, k := range []string{"host_id", "rule", "before", "after"} {
		v := q.Get(k)
		if v == "" {
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			f[k] = "Eine positive Zahl"
			continue
		}
		switch k {
		case "host_id":
			add("host_id = ?", n)
		case "rule":
			add("rule_ids LIKE ?", "%,"+strconv.FormatInt(n, 10)+",%")
		case "before":
			add("id < ?", n)
		case "after":
			add("id > ?", n)
		}
	}
	switch v := q.Get("action"); v {
	case "":
	case wafActionDetected, wafActionBlocked:
		add("action = ?", v)
	default:
		f["action"] = "detected oder blocked"
	}
	if v := q.Get("ip"); v != "" {
		add("ip = ?", v)
	}
	if v := q.Get("country"); v != "" {
		add("country = ?", strings.ToUpper(v))
	}
	if v := q.Get("q"); v != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v) + "%"
		add(`(path LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\' OR rules LIKE ? ESCAPE '\')`, like, like, like)
	}
	from, to, err := parseTimeRange(q)
	if err != nil {
		f["from"] = err.Error()
	}
	if from > 0 {
		add("ts >= ?", from)
	}
	if to > 0 {
		add("ts < ?", to)
	}
	if len(f) > 0 {
		writeWafErr(w, f)
		return
	}
	query := `SELECT id,ts,host_id,host,method,path,ip,country,score,action,rules FROM waf_events`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	rows, err := a.db.sql.QueryContext(r.Context(), query, append(args, limit)...)
	if err != nil {
		writeWafErr(w, err)
		return
	}
	defer rows.Close()
	out := []WafEvent{}
	for rows.Next() {
		var ev WafEvent
		var rules string
		if err := rows.Scan(&ev.ID, &ev.TS, &ev.HostID, &ev.Host, &ev.Method, &ev.Path, &ev.IP, &ev.Country, &ev.Score, &ev.Action, &rules); err != nil {
			writeWafErr(w, err)
			return
		}
		ev.Rules = []WafRule{}
		_ = json.Unmarshal([]byte(rules), &ev.Rules)
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		writeWafErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// --- API: Zusammenfassung ------------------------------------------------

type wafCounts struct {
	Detected int64 `json:"detected"`
	Blocked  int64 `json:"blocked"`
}

type wafDay struct {
	Date string `json:"date"`
	wafCounts
}

type wafHostSum struct {
	Host   string `json:"host"`
	HostID int64  `json:"host_id"`
	Mode   string `json:"mode"`
	wafCounts
}

type wafRuleSum struct {
	ID  int    `json:"id"`
	Msg string `json:"msg"`
	wafCounts
}

type wafIPSum struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	wafCounts
}

type WafSummary struct {
	Days       []string     `json:"days,omitempty"`
	From       int64        `json:"from"`
	To         int64        `json:"to"`
	ComputedAt int64        `json:"computed_at"`
	Total      wafCounts    `json:"total"`
	Series     []wafDay     `json:"series,omitempty"`
	Hosts      []wafHostSum `json:"hosts"`
	Rules      []wafRuleSum `json:"rules"`
	IPs        []wafIPSum   `json:"ips"`
}

// wafSummaryBounds: lokale Tagesgrenzen für days (heute eingeschlossen) oder für from/to. Eine
// Reihe gibt es bei days und bei Bereichen über mehrere Tage.
func wafSummaryBounds(days int, from, to int64, now time.Time, loc *time.Location) (bounds []int64, series bool) {
	if days > 0 {
		return dayBounds(now, days, loc), true
	}
	bounds = []int64{from}
	y, m, d := time.UnixMilli(from).In(loc).Date()
	for i := 1; ; i++ {
		next := time.Date(y, m, d+i, 0, 0, 0, 0, loc).UnixMilli()
		if next >= to {
			break
		}
		bounds = append(bounds, next)
	}
	bounds = append(bounds, to)
	return bounds, len(bounds) > 2
}

func (a *App) handleWafSummary(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	days := 0
	switch v := q.Get("days"); v {
	case "":
	case "1", "7", "30":
		days, _ = strconv.Atoi(v)
	default:
		writeWafErr(w, fieldErrors{"days": "1, 7 oder 30"})
		return
	}
	from, to, err := parseTimeRange(q)
	if err != nil {
		writeWafErr(w, fieldErrors{"from": err.Error()})
		return
	}
	if (from == 0) != (to == 0) {
		writeWafErr(w, fieldErrors{"to": "from und to gehören zusammen"})
		return
	}
	if days > 0 && from > 0 {
		writeWafErr(w, fieldErrors{"days": "Entweder days oder from/to"})
		return
	}
	if days == 0 && from == 0 {
		days = 1
	}
	var hostID int64
	if v := q.Get("host_id"); v != "" {
		if hostID, err = strconv.ParseInt(v, 10, 64); err != nil || hostID <= 0 {
			writeWafErr(w, fieldErrors{"host_id": "Eine positive Zahl"})
			return
		}
	}
	host := strings.ToLower(q.Get("host"))
	key := cacheKey{"waf\x00" + strconv.Itoa(days) + "\x00" + strconv.FormatInt(from, 10) + "\x00" + strconv.FormatInt(to, 10) + "\x00" + strconv.FormatInt(hostID, 10), StatsFilter{Host: host}}
	rep, err := cached(r.Context(), a.cache, key, ranges["24h"].TTL, func(now time.Time) (*WafSummary, error) {
		return a.buildWafSummary(r.Context(), days, from, to, hostID, host, now, time.Local)
	})
	if err != nil {
		writeWafErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *App) buildWafSummary(ctx context.Context, days int, from, to, hostID int64, host string, now time.Time, loc *time.Location) (*WafSummary, error) {
	db := a.db.sql
	bounds, series := wafSummaryBounds(days, from, to, now, loc)
	n := len(bounds) - 1
	rep := &WafSummary{From: bounds[0], To: bounds[n], ComputedAt: now.UnixMilli(), Hosts: []wafHostSum{}, Rules: []wafRuleSum{}, IPs: []wafIPSum{}}
	if days > 0 {
		for i := 0; i < n; i++ {
			rep.Days = append(rep.Days, time.UnixMilli(bounds[i]).In(loc).Format(time.DateOnly))
		}
	}
	where := ` WHERE ts >= ? AND ts < ?`
	args := []any{rep.From, rep.To}
	if hostID > 0 {
		where += ` AND host_id = ?`
		args = append(args, hostID)
	}
	if host != "" {
		where += ` AND host = ?`
		args = append(args, host)
	}
	counts := `COALESCE(SUM(action='detected'),0), COALESCE(SUM(action='blocked'),0)`
	if series {
		rep.Series = make([]wafDay, n)
		for i := range rep.Series {
			rep.Series[i].Date = time.UnixMilli(bounds[i]).In(loc).Format(time.DateOnly)
		}
	}
	scan := func(query string, each func(*sql.Rows) error) error {
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := each(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	dayExpr := "0" // Ein einzelner Abschnitt braucht kein CASE.
	if n > 1 {
		dayExpr = dayCaseSQL(bounds)
	}
	if err := scan(`SELECT `+dayExpr+` AS d, `+counts+` FROM waf_events`+where+` GROUP BY d`, func(rows *sql.Rows) error {
		var d int
		var c wafCounts
		if err := rows.Scan(&d, &c.Detected, &c.Blocked); err != nil {
			return err
		}
		rep.Total.Detected += c.Detected
		rep.Total.Blocked += c.Blocked
		if series && d >= 0 && d < n {
			rep.Series[d].wafCounts = c
		}
		return nil
	}); err != nil {
		return nil, err
	}
	modes, err := a.db.loadWafConfigs(db)
	if err != nil {
		return nil, err
	}
	if err := scan(`SELECT host, host_id, `+counts+`, COUNT(*) AS c FROM waf_events`+where+` GROUP BY host, host_id ORDER BY c DESC, host LIMIT 20`, func(rows *sql.Rows) error {
		var s wafHostSum
		var c int64
		if err := rows.Scan(&s.Host, &s.HostID, &s.Detected, &s.Blocked, &c); err != nil {
			return err
		}
		s.Mode = wafModeOff
		if cfg, ok := modes[s.HostID]; ok {
			s.Mode = cfg.Mode
		}
		rep.Hosts = append(rep.Hosts, s)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scan(`SELECT json_extract(r.value,'$.id') AS rid, MAX(json_extract(r.value,'$.msg')), `+counts+`, COUNT(*) AS c
		FROM waf_events, json_each(waf_events.rules) r`+where+` GROUP BY rid ORDER BY c DESC, rid LIMIT 20`, func(rows *sql.Rows) error {
		var s wafRuleSum
		var c int64
		if err := rows.Scan(&s.ID, &s.Msg, &s.Detected, &s.Blocked, &c); err != nil {
			return err
		}
		rep.Rules = append(rep.Rules, s)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scan(`SELECT ip, MAX(country), `+counts+`, COUNT(*) AS c FROM waf_events`+where+` GROUP BY ip ORDER BY c DESC, ip LIMIT 20`, func(rows *sql.Rows) error {
		var s wafIPSum
		var c int64
		if err := rows.Scan(&s.IP, &s.Country, &s.Detected, &s.Blocked, &c); err != nil {
			return err
		}
		rep.IPs = append(rep.IPs, s)
		return nil
	}); err != nil {
		return nil, err
	}
	sort.SliceStable(rep.Hosts, func(i, j int) bool {
		return rep.Hosts[i].Detected+rep.Hosts[i].Blocked > rep.Hosts[j].Detected+rep.Hosts[j].Blocked
	})
	return rep, nil
}
