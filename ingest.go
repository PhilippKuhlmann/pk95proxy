package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang"
)

const (
	maxPathLen  = 512
	maxUALen    = 300
	maxRefLen   = 300
	maxHostLen  = 253
	ingestBatch = 2000
	// Schutz gegen Log-Fluten, die die Platte füllen würden.
	maxStoredRows = 30_000_000
)

type RequestRow struct {
	ID         int64   `json:"id"`
	TS         int64   `json:"ts"`
	Host       string  `json:"host"`
	Method     string  `json:"method"`
	Path       string  `json:"path"`
	Proto      string  `json:"proto"`
	Status     int     `json:"status"`
	Bytes      int64   `json:"bytes"`
	BytesIn    int64   `json:"bytes_in"`
	DurationMS float64 `json:"duration_ms"`
	IP         string  `json:"ip"`
	Country    string  `json:"country"`
	Client     string  `json:"client"`
	IsBot      bool    `json:"is_bot"`
	UA         string  `json:"ua"`
	Referer    string  `json:"referer"`
	// Echter Seitenaufruf: GET mit 2xx/304 und HTML-Antwort (siehe isPageView).
	IsPage bool `json:"is_page"`
}

type caddyLogLine struct {
	TS       float64 `json:"ts"`
	Logger   string  `json:"logger"`
	Duration float64 `json:"duration"`
	Size     int64   `json:"size"`
	// Vom Client empfangene Bytes, also dessen Upload.
	BytesRead int64 `json:"bytes_read"`
	Status    int   `json:"status"`
	Request   struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Proto    string              `json:"proto"`
		Method   string              `json:"method"`
		Host     string              `json:"host"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
	RespHeaders map[string][]string `json:"resp_headers"`
}

func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '�'
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func firstHeader(h map[string][]string, name string) string {
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// parseLogLine wandelt eine Zeile des Caddy-Access-Logs in eine Datenbankzeile um.
// Felder wie Host, Pfad und User-Agent stammen vom Client und sind nicht vertrauenswürdig.
func parseLogLine(line []byte, geo *Geo) (RequestRow, bool) {
	var l caddyLogLine
	if err := json.Unmarshal(line, &l); err != nil || l.TS == 0 || l.Request.Method == "" {
		return RequestRow{}, false
	}
	ip := l.Request.ClientIP
	if ip == "" {
		ip = l.Request.RemoteIP
	}
	ua := firstHeader(l.Request.Headers, "User-Agent")
	client, bot := classifyUA(ua)
	return RequestRow{
		TS:         int64(l.TS * 1000),
		Host:       truncate(strings.ToLower(hostnameOf(l.Request.Host)), maxHostLen),
		Method:     truncate(l.Request.Method, 16),
		Path:       truncate(stripQuery(l.Request.URI), maxPathLen),
		Proto:      truncate(l.Request.Proto, 16),
		Status:     l.Status,
		Bytes:      l.Size,
		BytesIn:    l.BytesRead,
		DurationMS: l.Duration * 1000,
		IP:         truncate(ip, 64),
		Country:    geo.Country(ip),
		Client:     truncate(client, 40),
		IsBot:      bot,
		UA:         truncate(ua, maxUALen),
		Referer:    truncate(firstHeader(l.Request.Headers, "Referer"), maxRefLen),
		IsPage:     isPageView(l.Request.Method, l.Status, firstHeader(l.RespHeaders, "Content-Type"), stripQuery(l.Request.URI)),
	}, true
}

// isPageView erkennt echte Seitenaufrufe: GET, Status 2xx oder 304 und eine HTML-Antwort.
// Livewire- und XHR-Antworten (JSON) und Assets zählen damit nicht. Eine 304-Antwort trägt
// meist keinen Content-Type; dann entscheidet der Pfad wie bei der Schätzung älterer Tage.
func isPageView(method string, status int, contentType, path string) bool {
	if method != "GET" || !(status >= 200 && status <= 299 || status == 304) {
		return false
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" && status == 304 {
		return pageByPath(path)
	}
	return mediaType == "text/html"
}

// pagePathPrefixes sind Pfade, unter denen keine Seiten liegen (Schnittstellen, Assets).
var pagePathPrefixes = []string{"/api/", "/livewire", "/build/", "/assets/", "/static/", "/_next/", "/favicon"}

// pageByPath schätzt am Pfad, ob eine Seite gemeint ist: keine Dateiendung im letzten Abschnitt
// und nicht unter den Pfaden für Schnittstellen und Assets. pagePathSQL ist dieselbe Regel in SQL.
func pageByPath(path string) bool {
	lower := strings.ToLower(path)
	if lower == "/api" {
		return false
	}
	for _, p := range pagePathPrefixes {
		if strings.HasPrefix(lower, p) {
			return false
		}
	}
	return !strings.Contains(path[strings.LastIndex(path, "/")+1:], ".")
}

var knownClients = []struct {
	needle, name string
	bot          bool
}{
	{"googlebot", "Googlebot", true},
	{"bingbot", "Bingbot", true},
	{"applebot", "Applebot", true},
	{"gptbot", "GPTBot", true},
	{"claudebot", "ClaudeBot", true},
	{"ahrefsbot", "AhrefsBot", true},
	{"semrushbot", "SemrushBot", true},
	{"yandexbot", "YandexBot", true},
	{"censys", "Censys", true},
	{"zgrab", "zgrab", true},
	{"masscan", "masscan", true},
	{"nuclei", "Nuclei", true},
	{"nmap", "Nmap", true},
	{"curl/", "curl", false},
	{"wget/", "Wget", false},
	{"python", "Python", true},
	{"go-http-client", "Go-HTTP-Client", true},
	{"edg/", "Edge", false},
	{"edga/", "Edge", false},
	{"edgios/", "Edge", false},
	{"opr/", "Opera", false},
	{"vivaldi/", "Vivaldi", false},
	{"samsungbrowser/", "Samsung Internet", false},
	{"firefox/", "Firefox", false},
	{"fxios/", "Firefox", false},
	{"crios/", "Chrome", false},
	{"chrome/", "Chrome", false},
	{"safari/", "Safari", false},
}

var botRe = regexp.MustCompile(`bot\b|bot/|crawl|spider|slurp|scan|probe|headless|fetch`)

func classifyUA(ua string) (string, bool) {
	if strings.TrimSpace(ua) == "" {
		return "Unbekannt", false
	}
	lower := strings.ToLower(ua)
	bot := botRe.MatchString(lower)
	for _, k := range knownClients {
		if strings.Contains(lower, k.needle) {
			return k.name, k.bot || bot
		}
	}
	// App-Clients melden sich meist als "Name/Version".
	name := ua
	if i := strings.IndexAny(name, "/ ("); i > 0 {
		name = name[:i]
	}
	return name, bot
}

// --- Tail ----------------------------------------------------------------

func fileInode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// runIngest liest das Access-Log fortlaufend. Der Leseversatz wird in derselben
// Transaktion wie die Zeilen gespeichert, ein Neustart zählt also nichts doppelt.
func (a *App) runIngest(ctx context.Context) {
	for ctx.Err() == nil {
		err := a.tailOnce(ctx)
		if errors.Is(err, errLogRotated) {
			continue // Neue Datei sofort öffnen, damit kein Abschnitt verloren geht.
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("Log-Einlesen: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (a *App) loadTailState() (uint64, int64) {
	iStr, _ := getSetting(a.db.sql, "tail_inode")
	oStr, _ := getSetting(a.db.sql, "tail_offset")
	inode, _ := strconv.ParseUint(iStr, 10, 64)
	offset, _ := strconv.ParseInt(oStr, 10, 64)
	return inode, offset
}

var errLogRotated = errors.New("Log-Datei rotiert")

// tailOnce folgt einer Log-Datei, bis sie rotiert wurde, und kehrt dann zurück.
func (a *App) tailOnce(ctx context.Context) error {
	f, err := os.Open(a.cfg.AccessLog)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Caddy hat noch nichts geschrieben.
		}
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	inode := fileInode(fi)
	savedInode, offset := a.loadTailState()
	if savedInode != inode || offset > fi.Size() {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(f, 256*1024)
	batch := make([]RequestRow, 0, ingestBatch)
	var pending bytes.Buffer
	flush := func() error {
		if err := a.db.insertRequests(ctx, batch, inode, offset); err != nil {
			return err
		}
		a.guardObserve(ctx, batch)
		batch = batch[:0]
		return nil
	}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if err == nil { // vollständige Zeile
				pending.Write(line)
				offset += int64(pending.Len())
				if row, ok := parseLogLine(bytes.TrimSpace(pending.Bytes()), a.geo); ok {
					batch = append(batch, row)
				}
				pending.Reset()
				if len(batch) >= ingestBatch {
					if err := flush(); err != nil {
						return err
					}
				}
				continue
			}
			pending.Write(line) // Zeile noch nicht fertig geschrieben
		}
		if err != nil && err != io.EOF {
			return err
		}
		if len(batch) > 0 {
			if err := flush(); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		cur, statErr := os.Stat(a.cfg.AccessLog)
		if statErr == nil && fileInode(cur) != inode {
			// Rotiert: Was noch in der alten Datei steht, ist oben bereits gelesen,
			// sofern der nächste Lesevorgang nichts mehr liefert.
			if n, _ := reader.Peek(1); len(n) == 0 {
				return errLogRotated
			}
		}
		if statErr == nil && fileInode(cur) == inode && cur.Size() < offset {
			return errLogRotated // abgeschnitten
		}
	}
}

func (d *DB) insertRequests(ctx context.Context, rows []RequestRow, inode uint64, offset int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO requests(ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer,is_page) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.TS, r.Host, r.Method, r.Path, r.Proto, r.Status, r.Bytes, r.BytesIn, r.DurationMS, r.IP, r.Country, r.Client, r.IsBot, r.UA, r.Referer, r.IsPage); err != nil {
			return fmt.Errorf("Einfügen: %w", err)
		}
	}
	if err := setSetting(tx, "tail_inode", strconv.FormatUint(inode, 10)); err != nil {
		return err
	}
	if err := setSetting(tx, "tail_offset", strconv.FormatInt(offset, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Wartung -------------------------------------------------------------

func (a *App) runMaintenance(ctx context.Context) {
	last := time.Time{}
	for {
		if time.Since(last) >= time.Hour {
			a.prune(ctx)
			last = time.Now()
		}
		// More often than the rest: a flood of requests must not fill the disk within the hour.
		a.enforceDBLimit(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(dbLimitCheckEvery):
		}
	}
}

const (
	// defaultDBMaxBytes: upper limit for the database (PK95PROXY_DB_MAX_GB). A stored request takes
	// about 400 bytes with its indexes, so this holds around 10 million requests.
	defaultDBMaxBytes = 4 << 30
	dbLimitCheckEvery = 10 * time.Minute
)

// dbMaxBytes: the configured limit in bytes; 0 switches it off.
func dbMaxBytes() int64 {
	v := strings.TrimSpace(envValue("DB_MAX_GB"))
	if v == "" {
		return defaultDBMaxBytes
	}
	gb, err := strconv.ParseFloat(v, 64)
	if err != nil || gb < 0 {
		log.Printf("PK95PROXY_DB_MAX_GB: %q ist keine Zahl, es gilt der Standard", v)
		return defaultDBMaxBytes
	}
	return int64(gb * (1 << 30))
}

// usedBytes: pages in use. Deleted rows free pages for new ones, the file itself does not shrink.
func (d *DB) usedBytes() (int64, error) {
	var pages, free, size int64
	if err := d.sql.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := d.sql.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		return 0, err
	}
	if err := d.sql.QueryRow(`PRAGMA page_size`).Scan(&size); err != nil {
		return 0, err
	}
	return (pages - free) * size, nil
}

// enforceDBLimit deletes the oldest requests and WAF events, one hour at a time, until the database
// is back below its limit (with 5 % room, so it does not run again right away). Only when the limit
// is exceeded; the retention days stay as they are.
func (a *App) enforceDBLimit(ctx context.Context) {
	limit := a.dbMaxBytes
	if limit <= 0 {
		return
	}
	used, err := a.db.usedBytes()
	if err != nil || used <= limit {
		return
	}
	target := limit / 20 * 19
	log.Printf("Wartung: Die Datenbank belegt %d MB, Obergrenze %d MB. Die ältesten Zugriffe werden gelöscht.", used>>20, limit>>20)
	deleted := int64(0)
	for used > target && ctx.Err() == nil {
		var oldest sql.NullInt64
		if err := a.db.sql.QueryRow(`SELECT MIN(ts) FROM (SELECT MIN(ts) AS ts FROM requests UNION ALL SELECT MIN(ts) FROM waf_events)`).Scan(&oldest); err != nil || !oldest.Valid {
			break
		}
		cutoff := oldest.Int64 + time.Hour.Milliseconds()
		for _, q := range []string{
			`DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE ts < ? LIMIT 10000)`,
			`DELETE FROM waf_events WHERE id IN (SELECT id FROM waf_events WHERE ts < ? LIMIT 10000)`,
		} {
			for ctx.Err() == nil {
				res, err := a.db.sql.Exec(q, cutoff)
				if err != nil {
					log.Printf("Wartung: %v", err)
					return
				}
				n, _ := res.RowsAffected()
				deleted += n
				if n == 0 {
					break
				}
			}
		}
		if used, err = a.db.usedBytes(); err != nil {
			return
		}
	}
	log.Printf("Wartung: %d ältere Einträge gelöscht, die Datenbank belegt jetzt %d MB.", deleted, used>>20)
}

// prune löscht in kleinen Stücken, damit das Einlesen nicht lange blockiert.
func (a *App) prune(ctx context.Context) {
	settings, err := a.db.GetSettings(a.db.sql)
	if err != nil {
		log.Printf("Wartung: %v", err)
		return
	}
	cutoff := time.Now().Add(-time.Duration(settings.RetentionDays) * 24 * time.Hour).UnixMilli()
	a.deleteBatches(ctx, `DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE ts < ? LIMIT 10000)`, cutoff)
	a.deleteBatches(ctx, `DELETE FROM waf_events WHERE id IN (SELECT id FROM waf_events WHERE ts < ? LIMIT 10000)`, cutoff)

	healthCutoff := time.Now().Add(-healthKeepDays * 24 * time.Hour).UnixMilli()
	a.deleteBatches(ctx, `DELETE FROM health_checks WHERE id IN (SELECT id FROM health_checks WHERE ts < ? LIMIT 10000)`, healthCutoff)
	a.deleteBatches(ctx, `DELETE FROM health_events WHERE id IN (SELECT id FROM health_events WHERE ts < ? LIMIT 10000)`, healthCutoff)
	// Abgelaufene Sperren bleiben eine Weile, damit Wiederholungstäter länger gesperrt werden.
	banCutoff := time.Now().Add(-banKeepExpired).UnixMilli()
	if _, err := a.db.sql.Exec(`DELETE FROM ip_bans WHERE expires_at<>0 AND expires_at<?`, banCutoff); err != nil {
		log.Printf("Wartung: %v", err)
	}

	var minID, maxID sql.NullInt64
	if err := a.db.sql.QueryRow(`SELECT MIN(id), MAX(id) FROM requests`).Scan(&minID, &maxID); err == nil && maxID.Valid {
		if over := maxID.Int64 - minID.Int64 - maxStoredRows; over > 0 {
			a.deleteBatches(ctx, `DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE id < ? ORDER BY id LIMIT 10000)`, minID.Int64+over)
		}
	}
	// Verdichtete Stunden ohne Rohdaten fallen mit weg.
	a.pruneRollups(ctx)
	if _, err := a.db.sql.Exec(`DELETE FROM sessions WHERE expires < ?`, time.Now().Unix()); err != nil {
		log.Printf("Wartung: %v", err)
	}
	if _, err := a.db.sql.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		log.Printf("Wartung: %v", err)
	}
}

func (a *App) deleteBatches(ctx context.Context, query string, arg int64) {
	for ctx.Err() == nil {
		res, err := a.db.sql.Exec(query, arg)
		if err != nil {
			log.Printf("Wartung: %v", err)
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// --- GeoIP ---------------------------------------------------------------

// Geo liefert den Ländercode einer IP. Fehlt die Datenbank, ist alles unbekannt;
// private Adressen werden immer als LAN geführt.
type Geo struct {
	reader *maxminddb.Reader
	// Zugriffe, WAF-Protokoll und Sperren fragen gleichzeitig nach.
	mu    sync.Mutex
	cache map[string]string
	// fixed: feste Zuordnung ohne Datenbank, nur im Demo-Modus (Adressen des Generators).
	fixed map[string]string
}

func OpenGeo(path string) *Geo {
	g := &Geo{cache: map[string]string{}}
	r, err := maxminddb.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("GeoIP-Datenbank nicht lesbar: %v", err)
		}
		return g
	}
	g.reader = r
	return g
}

func (g *Geo) Country(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil {
		return ""
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "LAN"
	}
	if g == nil {
		return ""
	}
	if c, ok := g.fixed[raw]; ok {
		return c
	}
	if g.reader == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if c, ok := g.cache[raw]; ok {
		return c
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	code := ""
	if err := g.reader.Lookup(ip, &rec); err == nil {
		code = rec.Country.ISOCode
	}
	if len(g.cache) > 100_000 {
		g.cache = map[string]string{}
	}
	g.cache[raw] = code
	return code
}
