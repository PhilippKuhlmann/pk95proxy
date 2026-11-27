package main

// Protokoll der WAF: Coraza schreibt jede passende Regel einzeln ins Log (Logger http.handlers.waf),
// dazu unsere Zusammenfassung (Regel wafSummaryRuleID) mit Anomalie-Wert, Host-Header und Methode.
// Das Panel bündelt die Zeilen über die Transaktions-ID zu einem Eintrag pro Anfrage.
//
// Datenschutz: Der Pfad steht ohne Query. Den gefundenen Wert (data) gibt es nur aus dem Pfad, aus
// Argumentnamen und aus dem User-Agent, nie aus Query-Werten, Bodies, Cookies oder Authorization.
// Request-Bodies landen nie im Protokoll.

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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wafActionDetected = "detect"
	wafActionBlocked  = "block"

	wafPendingMax   = 10_000
	wafPendingAge   = 10 * time.Second
	wafMaxRules     = 50
	wafMaxTargetLen = 100
	wafMaxDataLen   = 64

	// proxy.waf.spike: so viele Blocks einer IP oder Treffer eines Hosts in wafSpikeWindow.
	wafSpikeIP       = 20
	wafSpikeHost     = 100
	wafSpikeWindow   = 10 * time.Minute
	wafSpikeCooldown = time.Hour
	wafSpikePerMin   = 10
)

type WafRule struct {
	ID       int    `json:"id"`
	Msg      string `json:"msg"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	// Gefundener Wert, gekürzt; nur aus Pfad, Argumentnamen und User-Agent (wafDataAllowed).
	Data string `json:"data,omitempty"`
	// Paranoia-Stufe der Regel (CRS-Tag paranoia-level/N), WAF2.
	Paranoia int `json:"paranoia"`
}

type WafEvent struct {
	ID      int64     `json:"id"`
	TS      int64     `json:"ts"`
	HostID  int64     `json:"host_id"`
	Host    string    `json:"domain"`
	IP      string    `json:"ip"`
	Country string    `json:"country"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Score   int       `json:"anomaly_score"`
	Action  string    `json:"action"`
	Rules   []WafRule `json:"rules"`
	// WAF2: Erkennungswert (alle Stufen bis zur Erkennungsstufe), niedrigste Stufe der Regeln
	// („würde ab Stufe N blocken“) und Blockstufe des Hosts; 0 bei Treffern von vor 1.9.0.
	DetectionScore int `json:"detection_score"`
	MinParanoia    int `json:"min_paranoia"`
	BlockParanoia  int `json:"block_paranoia"`
}

// wafDataAllowed: Nur aus diesen Stellen darf der gefundene Wert ins Protokoll. Query-Werte nicht,
// dort stehen oft Tokens; Bodies, Cookies und Authorization ohnehin nicht.
func wafDataAllowed(target string) bool {
	name, key, _ := strings.Cut(target, ":")
	switch name {
	case "REQUEST_FILENAME", "REQUEST_BASENAME", "ARGS_NAMES", "ARGS_GET_NAMES":
		return true
	case "REQUEST_HEADERS":
		return strings.EqualFold(key, "User-Agent")
	}
	return false
}

// --- Parser --------------------------------------------------------------

var (
	wafParanoiaRe = regexp.MustCompile(`\[tag "paranoia-level/([1-4])"\]`)
	wafFieldRe    = regexp.MustCompile(`\[([a-z_0-9]+) "((?:[^"\\]|\\.)*)"\]`)
	wafTargetRe   = regexp.MustCompile(`found within ([A-Z_]+(?::\S*?)?): `)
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
	rule := WafRule{ID: id, Msg: truncate(fields["msg"], 200), Severity: strings.ToUpper(fields["severity"]), Paranoia: 1}
	if m := wafParanoiaRe.FindStringSubmatch(l.Msg); m != nil {
		rule.Paranoia, _ = strconv.Atoi(m[1])
	}
	// data lautet "Matched Data: <Treffer> found within <Stelle>: <ganzer Wert>".
	data := fields["data"]
	if m := wafTargetRe.FindStringSubmatchIndex(data); m != nil {
		rule.Target = truncate(data[m[2]:m[3]], wafMaxTargetLen)
		if matched, ok := strings.CutPrefix(strings.TrimSuffix(data[:m[0]], " "), "Matched Data: "); ok && wafDataAllowed(data[m[2]:m[3]]) {
			rule.Data = truncate(matched, wafMaxDataLen)
		}
	}
	pend.rules = append(pend.rules, rule)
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
	ev.MinParanoia = 4
	for _, r := range pend.rules {
		ev.MinParanoia = min(ev.MinParanoia, max(r.Paranoia, 1))
	}
	// pk95v2|block|schwelle|erkennung|blockstufe|host|methode (1.9.0), pk95|block|schwelle|host|methode (1.8.0).
	switch parts := strings.SplitN(summary, "|", 7); {
	case len(parts) == 7 && parts[0] == "pk95v2":
		ev.Score, _ = strconv.Atoi(parts[1])
		ev.DetectionScore, _ = strconv.Atoi(parts[3])
		ev.BlockParanoia, _ = strconv.Atoi(parts[4])
		ev.Host = strings.ToLower(hostnameOf(parts[5]))
		ev.Method = truncate(parts[6], 16)
	case len(parts) >= 5 && parts[0] == "pk95":
		parts = strings.SplitN(summary, "|", 5)
		ev.Score, _ = strconv.Atoi(parts[1])
		ev.DetectionScore = ev.Score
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
		stmt, err := tx.Prepare(`INSERT INTO waf_events(ts,host_id,host,method,path,ip,country,score,action,rules,rule_ids,detection_score,min_paranoia,block_paranoia)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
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
			res, err := stmt.Exec(ev.TS, ev.HostID, ev.Host, ev.Method, ev.Path, ev.IP, ev.Country, ev.Score, ev.Action, string(rules), ids,
				ev.DetectionScore, ev.MinParanoia, ev.BlockParanoia)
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

// --- Auswertung: IP-Sperre und Häufungen -------------------------------

type wafSpikeKey struct {
	kind string // "ip" oder "host"
	ip   string
	host int64
}

type wafStatsState struct {
	mu sync.Mutex
	// Zeitpunkte der Treffer je IP (nur Blocks) und je Host im Fenster.
	hits map[wafSpikeKey][]int64
	// Letzte Meldung je Schlüssel und die Meldungen der letzten Minute.
	sent   map[wafSpikeKey]time.Time
	recent []time.Time
}

func (a *App) wafObserve(ctx context.Context, evs []WafEvent) {
	if len(evs) == 0 {
		return
	}
	a.guardObserveWaf(ctx, evs)
	a.wafSpikes(evs, time.Now())
}

// wafSpikes meldet Häufungen als proxy.waf.spike: eine IP mit wafSpikeIP Blocks oder ein Host mit
// wafSpikeHost Treffern in wafSpikeWindow (im Modus detect zählen alle Treffer, im Modus block nur
// die Blocks). Höchstens einmal je IP oder Host pro Stunde und wafSpikePerMin pro Minute insgesamt.
func (a *App) wafSpikes(evs []WafEvent, now time.Time) {
	modes, err := a.db.loadWafConfigs(a.db.sql)
	if err != nil {
		return
	}
	st := &a.wafStats
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.hits == nil {
		st.hits, st.sent = map[wafSpikeKey][]int64{}, map[wafSpikeKey]time.Time{}
	}
	window := wafSpikeWindow.Milliseconds()
	type fired struct {
		key   wafSpikeKey
		ev    WafEvent
		count int
	}
	var out []fired
	add := func(k wafSpikeKey, ev WafEvent, threshold int) {
		list := append(st.hits[k], ev.TS)
		for len(list) > 0 && ev.TS-list[0] > window {
			list = list[1:]
		}
		if len(list) > threshold*2 {
			list = list[len(list)-threshold*2:]
		}
		st.hits[k] = list
		if len(list) >= threshold && now.Sub(st.sent[k]) >= wafSpikeCooldown {
			st.sent[k] = now
			out = append(out, fired{k, ev, len(list)})
		}
	}
	for _, ev := range evs {
		if ev.Action == wafActionBlocked && ev.IP != "" {
			add(wafSpikeKey{kind: "ip", ip: ev.IP}, ev, wafSpikeIP)
		}
		if ev.HostID != 0 && (modes[ev.HostID].Mode == wafModeDetect || ev.Action == wafActionBlocked) {
			add(wafSpikeKey{kind: "host", host: ev.HostID}, ev, wafSpikeHost)
		}
	}
	// Speicher begrenzen: alte Schlüssel fallen weg.
	if len(st.hits) > 10_000 {
		st.hits = map[wafSpikeKey][]int64{}
	}
	cut := now.Add(-time.Minute)
	for len(st.recent) > 0 && st.recent[0].Before(cut) {
		st.recent = st.recent[1:]
	}
	for _, f := range out {
		if len(st.recent) >= wafSpikePerMin {
			break
		}
		st.recent = append(st.recent, now)
		since := now.Add(-wafSpikeWindow).UnixMilli()
		data := map[string]any{"kind": f.key.kind, "count": f.count, "minutes": int(wafSpikeWindow.Minutes()), "action": f.ev.Action}
		var subject, text string
		if f.key.kind == "ip" {
			data["ip"] = f.key.ip
			data["domain"] = f.ev.Host
			data["top_rules"] = a.wafTopRules("ip = ?", f.key.ip, since, 3)
			subject = "PK95 Proxy: viele WAF-Blocks von " + f.key.ip
			text = strconv.Itoa(f.count) + " geblockte Anfragen von " + f.key.ip + " in " + strconv.Itoa(int(wafSpikeWindow.Minutes())) + " Minuten, zuletzt auf " + f.ev.Host + "."
		} else {
			mode := modes[f.key.host].Mode
			data["host_id"] = f.key.host
			data["domain"] = f.ev.Host
			data["action"] = map[string]string{wafModeDetect: wafActionDetected, wafModeBlock: wafActionBlocked}[mode]
			data["top_rules"] = a.wafTopRules("host_id = ?", f.key.host, since, 3)
			subject = "PK95 Proxy: viele WAF-Treffer auf " + f.ev.Host
			text = strconv.Itoa(f.count) + " WAF-Treffer auf " + f.ev.Host + " in " + strconv.Itoa(int(wafSpikeWindow.Minutes())) + " Minuten."
			if mode == wafModeDetect {
				text += " Der Host steht auf „nur erkennen“: Ausnahmen prüfen oder auf „blockieren“ stellen."
			}
		}
		a.emitWafEvent(notifyMessage{Subject: subject, Type: "proxy.waf.spike", Severity: "warning", Text: text, Data: data})
	}
}

type wafRuleCount struct {
	RuleID int    `json:"rule_id"`
	Msg    string `json:"msg"`
	Count  int64  `json:"count"`
}

func (a *App) wafTopRules(cond string, arg any, since int64, n int) []wafRuleCount {
	out := []wafRuleCount{}
	rows, err := a.db.sql.Query(`SELECT json_extract(r.value,'$.id') AS rid, MAX(json_extract(r.value,'$.msg')), COUNT(*) AS c
		FROM waf_events, json_each(waf_events.rules) r WHERE `+cond+` AND ts>=? GROUP BY rid ORDER BY c DESC, rid LIMIT ?`, arg, since, n)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c wafRuleCount
		if rows.Scan(&c.RuleID, &c.Msg, &c.Count) == nil {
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
	if v := q.Get("domain"); v != "" {
		add("host = ?", strings.ToLower(v))
	}
	for _, k := range []string{"host", "rule", "before", "after"} {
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
		case "host":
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
		f["action"] = "detect oder block"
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
	query := `SELECT id,ts,host_id,host,method,path,ip,country,score,action,rules,detection_score,min_paranoia,block_paranoia FROM waf_events`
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
		if err := rows.Scan(&ev.ID, &ev.TS, &ev.HostID, &ev.Host, &ev.Method, &ev.Path, &ev.IP, &ev.Country, &ev.Score, &ev.Action, &rules,
			&ev.DetectionScore, &ev.MinParanoia, &ev.BlockParanoia); err != nil {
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

// --- API: Zahlen ---------------------------------------------------------

type wafHostCount struct {
	HostID int64  `json:"host_id"`
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

type wafBucket struct {
	TS     int64 `json:"ts"`
	Hits   int64 `json:"hits"`
	Blocks int64 `json:"blocks"`
}

type WafStats struct {
	From       int64          `json:"from"`
	To         int64          `json:"to"`
	ComputedAt int64          `json:"computed_at"`
	Hits       int64          `json:"hits"`
	Blocks     int64          `json:"blocks"`
	TopRules   []wafRuleCount `json:"top_rules"`
	TopHosts   []wafHostCount `json:"top_hosts"`
	BucketMS   int64          `json:"bucket_ms"`
	Series     []wafBucket    `json:"series"`
	// WAF2: Treffer nach niedrigster Stufe ihrer Regeln; "0" sind Treffer von vor 1.9.0.
	HitsByParanoia map[string]int64 `json:"hits_by_paranoia"`
}

// wafStatsBounds: stündlich bis 48 Stunden Spanne, darüber je lokalem Tag.
func wafStatsBounds(from, to int64, loc *time.Location) (bounds []int64, bucket int64) {
	if to-from <= 48*time.Hour.Milliseconds() {
		bucket = time.Hour.Milliseconds()
		for t := from / bucket * bucket; t < to; t += bucket {
			bounds = append(bounds, max(t, from))
		}
		return append(bounds, to), bucket
	}
	bucket = 24 * time.Hour.Milliseconds()
	bounds = []int64{from}
	y, m, d := time.UnixMilli(from).In(loc).Date()
	for i := 1; ; i++ {
		next := time.Date(y, m, d+i, 0, 0, 0, 0, loc).UnixMilli()
		if next >= to {
			break
		}
		bounds = append(bounds, next)
	}
	return append(bounds, to), bucket
}

func (a *App) handleWafStats(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	from, to, err := parseTimeRange(q)
	if err != nil {
		writeWafErr(w, fieldErrors{"from": err.Error()})
		return
	}
	now := time.Now()
	if to == 0 {
		to = now.UnixMilli() + 1 // to ist exklusiv: Treffer dieser Millisekunde zählen mit
	}
	if from == 0 {
		from = to - 24*time.Hour.Milliseconds()
	}
	if to-from > 400*24*time.Hour.Milliseconds() {
		writeWafErr(w, fieldErrors{"from": "Höchstens 400 Tage"})
		return
	}
	var hostID int64
	if v := q.Get("host"); v != "" {
		if hostID, err = strconv.ParseInt(v, 10, 64); err != nil || hostID <= 0 {
			writeWafErr(w, fieldErrors{"host": "Eine positive Zahl"})
			return
		}
	}
	key := cacheKey{"waf\x00" + strconv.FormatInt(from, 10) + "\x00" + strconv.FormatInt(to, 10) + "\x00" + strconv.FormatInt(hostID, 10), StatsFilter{}}
	rep, err := cached(r.Context(), a.cache, key, ranges["24h"].TTL, func(now time.Time) (*WafStats, error) {
		return a.buildWafStats(r.Context(), from, to, hostID, now, time.Local)
	})
	if err != nil {
		writeWafErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *App) buildWafStats(ctx context.Context, from, to, hostID int64, now time.Time, loc *time.Location) (*WafStats, error) {
	db := a.db.sql
	bounds, bucket := wafStatsBounds(from, to, loc)
	n := len(bounds) - 1
	rep := &WafStats{From: from, To: to, ComputedAt: now.UnixMilli(), BucketMS: bucket, TopRules: []wafRuleCount{}, TopHosts: []wafHostCount{}, Series: make([]wafBucket, n),
		HitsByParanoia: map[string]int64{"0": 0, "1": 0, "2": 0, "3": 0, "4": 0}}
	for i := range rep.Series {
		rep.Series[i].TS = bounds[i]
	}
	where := ` WHERE ts >= ? AND ts < ?`
	args := []any{from, to}
	if hostID > 0 {
		where += ` AND host_id = ?`
		args = append(args, hostID)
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
	slot := "0" // Ein einzelner Abschnitt braucht kein CASE.
	if n > 1 {
		slot = dayCaseSQL(bounds)
	}
	if err := scan(`SELECT `+slot+` AS d, COUNT(*), COALESCE(SUM(action='block'),0) FROM waf_events`+where+` GROUP BY d`, func(rows *sql.Rows) error {
		var d int
		var b wafBucket
		if err := rows.Scan(&d, &b.Hits, &b.Blocks); err != nil {
			return err
		}
		rep.Hits += b.Hits
		rep.Blocks += b.Blocks
		if d >= 0 && d < n {
			rep.Series[d].Hits, rep.Series[d].Blocks = b.Hits, b.Blocks
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scan(`SELECT json_extract(r.value,'$.id') AS rid, MAX(json_extract(r.value,'$.msg')), COUNT(*) AS c
		FROM waf_events, json_each(waf_events.rules) r`+where+` GROUP BY rid ORDER BY c DESC, rid LIMIT 10`, func(rows *sql.Rows) error {
		var c wafRuleCount
		if err := rows.Scan(&c.RuleID, &c.Msg, &c.Count); err != nil {
			return err
		}
		rep.TopRules = append(rep.TopRules, c)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scan(`SELECT min_paranoia, COUNT(*) FROM waf_events`+where+` GROUP BY min_paranoia`, func(rows *sql.Rows) error {
		var level int
		var c int64
		if err := rows.Scan(&level, &c); err != nil {
			return err
		}
		if level >= 0 && level <= 4 {
			rep.HitsByParanoia[strconv.Itoa(level)] += c
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := scan(`SELECT host_id, MAX(host), COUNT(*) AS c FROM waf_events`+where+` GROUP BY host_id ORDER BY c DESC, host_id LIMIT 10`, func(rows *sql.Rows) error {
		var c wafHostCount
		if err := rows.Scan(&c.HostID, &c.Domain, &c.Count); err != nil {
			return err
		}
		rep.TopHosts = append(rep.TopHosts, c)
		return nil
	}); err != nil {
		return nil, err
	}
	return rep, nil
}
