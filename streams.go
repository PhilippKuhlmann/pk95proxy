package main

// Streams leiten TCP und UDP an einen anderen Rechner weiter, etwa für Spiele oder SSH. Caddy kann
// das ohne Fremd-Plugin nicht. Ein eigener Dienst übernimmt es: Er darf als einziger niedrige Ports
// öffnen und läuft weiter, wenn das Panel neu startet.
//
// Das Panel legt die Regeln in einer Datei ab, der Dienst legt daneben seinen Zustand ab. IP-Sperren
// und Länderregeln gelten auch hier und werden bei jeder neuen Verbindung geprüft.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	protoTCP  = "tcp"
	protoUDP  = "udp"
	protoBoth = "both"

	streamDirName     = "streams"
	streamConfigName  = "config.json"
	streamStatusName  = "status.json"
	streamTick        = 2 * time.Second
	streamDialTimeout = 5 * time.Second
	streamMaxConns    = 1024
	streamMaxPerIP    = 64
	udpIdleTimeout    = 60 * time.Second
	udpMaxSessions    = 1024
	udpBufferSize     = 16 << 10
	streamRecentKeep  = 100
)

// Diese Ports gehören dem System oder dem Panel selbst.
var streamReservedPorts = map[int]string{22: "SSH", 25: "den Mailserver", 80: "Caddy", 443: "Caddy", 2019: "die Caddy-Verwaltung", 8080: "dieses Panel bzw. PK95 Core", 8081: "den Anmeldedienst", 8090: "dieses Panel unter PK95 Core"}

type Stream struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Protocol   string   `json:"protocol"`
	ListenPort int      `json:"listen_port"`
	TargetHost string   `json:"target_host"`
	TargetPort int      `json:"target_port"`
	AccessMode string   `json:"access_mode"`
	IPAllow    []string `json:"ip_allow"`
	Enabled    bool     `json:"enabled"`
	Notes      string   `json:"notes"`
}

func protoOverlap(a, b string) bool { return a == protoBoth || b == protoBoth || a == b }

func (s *Stream) Validate(others []Stream, localIPs map[string]bool) error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || len(s.Name) > 60 {
		return invalid("Bitte einen Namen mit höchstens 60 Zeichen angeben")
	}
	if s.Protocol != protoTCP && s.Protocol != protoUDP && s.Protocol != protoBoth {
		return invalid("Das Protokoll muss TCP, UDP oder beides sein")
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return invalid("Der Port muss zwischen 1 und 65535 liegen")
	}
	if owner, reserved := streamReservedPorts[s.ListenPort]; reserved {
		return invalid("Port %d ist für %s reserviert", s.ListenPort, owner)
	}
	s.TargetHost = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s.TargetHost), "["), "]")
	if net.ParseIP(s.TargetHost) == nil && !upstreamHostRe.MatchString(s.TargetHost) {
		return invalid("%q ist kein gültiges Ziel (Hostname oder IP, ohne Port)", s.TargetHost)
	}
	if s.TargetPort < 1 || s.TargetPort > 65535 {
		return invalid("Der Ziel-Port muss zwischen 1 und 65535 liegen")
	}
	// Sonst ließen sich SSH oder das Panel versehentlich ins Internet stellen.
	if isLoopbackHost(s.TargetHost) || localIPs[s.TargetHost] {
		return invalid("Das Ziel darf nicht dieser Server selbst sein")
	}
	cidrs, err := normalizeCIDRs(s.IPAllow)
	if err != nil {
		return err
	}
	switch s.AccessMode {
	case accessPublic, accessInternal:
		s.IPAllow = []string{}
	case accessCustom:
		if len(cidrs) == 0 {
			return invalid("Bitte mindestens einen IP-Bereich angeben")
		}
		s.IPAllow = cidrs
	default:
		return invalid("Unbekannte Einstellung für die Erreichbarkeit")
	}
	if len(s.Notes) > 500 {
		return invalid("Die Notiz darf höchstens 500 Zeichen lang sein")
	}
	for _, o := range others {
		if o.ID != s.ID && o.ListenPort == s.ListenPort && protoOverlap(o.Protocol, s.Protocol) {
			return invalid("Port %d wird schon von %s verwendet", s.ListenPort, o.Name)
		}
	}
	return nil
}

func localAddresses() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out[n.IP.String()] = true
		}
	}
	return out
}

func (d *DB) listStreams(q querier) ([]Stream, error) {
	rows, err := q.Query(`SELECT id,name,protocol,listen_port,target_host,target_port,access_mode,ip_allow,enabled,notes FROM streams ORDER BY listen_port, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Stream{}
	for rows.Next() {
		var s Stream
		var allow string
		if err := rows.Scan(&s.ID, &s.Name, &s.Protocol, &s.ListenPort, &s.TargetHost, &s.TargetPort, &s.AccessMode, &allow, &s.Enabled, &s.Notes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(allow), &s.IPAllow); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// --- Übergabe an den Dienst ---------------------------------------------

type streamRule struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Protocol   string   `json:"protocol"`
	ListenPort int      `json:"listen_port"`
	Target     string   `json:"target"`
	Allow      []string `json:"allow,omitempty"` // Leer bedeutet öffentlich.
}

type streamConfig struct {
	Rules []streamRule `json:"rules"`
}

func buildStreamConfig(streams []Stream, internal []string) streamConfig {
	cfg := streamConfig{Rules: []streamRule{}}
	for _, s := range streams {
		if !s.Enabled {
			continue
		}
		rule := streamRule{ID: s.ID, Name: s.Name, Protocol: s.Protocol, ListenPort: s.ListenPort, Target: net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))}
		switch s.AccessMode {
		case accessInternal:
			rule.Allow = internal
		case accessCustom:
			rule.Allow = s.IPAllow
		}
		cfg.Rules = append(cfg.Rules, rule)
	}
	return cfg
}

func (a *App) streamDir() string { return filepath.Join(a.cfg.DataDir, streamDirName) }

// publishStreams legt die Regeln ab. Die Datei hängt auch an den internen Netzen, darum läuft das
// zusätzlich regelmäßig. Atomar geschrieben, der Dienst sieht nie eine halbe Datei.
func (a *App) publishStreams() error {
	streams, err := a.db.listStreams(a.db.sql)
	if err != nil {
		return err
	}
	settings, err := a.db.GetSettings(a.db.sql)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(buildStreamConfig(streams, settings.InternalRanges))
	if err != nil {
		return err
	}
	path := filepath.Join(a.streamDir(), streamConfigName)
	if old, err := os.ReadFile(path); err == nil && string(old) == string(raw) {
		return nil
	}
	return writeFileAtomic(path, raw, 0o600)
}

func (a *App) runStreamPublisher(ctx context.Context) {
	for {
		if err := a.publishStreams(); err != nil && ctx.Err() == nil {
			log.Printf("Streams: %v", err)
		}
		a.logPublishAuth()
		if err := a.publishAcmeWanted(); err != nil && ctx.Err() == nil {
			log.Printf("Zertifikats-Export: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// --- API -----------------------------------------------------------------

type streamView struct {
	Stream
	Status *streamStatus `json:"status,omitempty"`
}

func (a *App) handleListStreams(w http.ResponseWriter, _ *http.Request, _ string) {
	streams, err := a.db.listStreams(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	var report streamReport
	serviceOK := false
	if raw, err := os.ReadFile(filepath.Join(a.streamDir(), streamStatusName)); err == nil && json.Unmarshal(raw, &report) == nil {
		serviceOK = time.Since(time.UnixMilli(report.UpdatedAt)) < 30*time.Second
	}
	views := make([]streamView, len(streams))
	for i, s := range streams {
		views[i].Stream = s
		if st, ok := report.Streams[strconv.FormatInt(s.ID, 10)]; ok && serviceOK {
			st := st
			views[i].Status = &st
		}
	}
	if report.Recent == nil || !serviceOK {
		report.Recent = []streamEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"streams": views, "recent": report.Recent, "service_ok": serviceOK})
}

func (a *App) saveStream(w http.ResponseWriter, r *http.Request, id int64, code int) {
	var in Stream
	if !readJSON(w, r, &in) {
		return
	}
	in.ID = id
	others, err := a.db.listStreams(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := in.Validate(others, localAddresses()); err != nil {
		writeErr(w, err)
		return
	}
	allow, _ := json.Marshal(in.IPAllow)
	now := time.Now().Unix()
	if id == 0 {
		res, err := a.db.sql.Exec(`INSERT INTO streams(name,protocol,listen_port,target_host,target_port,access_mode,ip_allow,enabled,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			in.Name, in.Protocol, in.ListenPort, in.TargetHost, in.TargetPort, in.AccessMode, string(allow), in.Enabled, in.Notes, now, now)
		if err != nil {
			writeErr(w, err)
			return
		}
		in.ID, _ = res.LastInsertId()
	} else {
		res, err := a.db.sql.Exec(`UPDATE streams SET name=?,protocol=?,listen_port=?,target_host=?,target_port=?,access_mode=?,ip_allow=?,enabled=?,notes=?,updated_at=? WHERE id=?`,
			in.Name, in.Protocol, in.ListenPort, in.TargetHost, in.TargetPort, in.AccessMode, string(allow), in.Enabled, in.Notes, now, id)
		if err != nil {
			writeErr(w, err)
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeErr(w, sql.ErrNoRows)
			return
		}
	}
	if err := a.publishStreams(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, code, in)
}

func (a *App) handleCreateStream(w http.ResponseWriter, r *http.Request, _ string) {
	a.saveStream(w, r, 0, http.StatusCreated)
}

func (a *App) handleUpdateStream(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	a.saveStream(w, r, id, http.StatusOK)
}

func (a *App) handleDeleteStream(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	if _, err := a.db.sql.Exec(`DELETE FROM streams WHERE id=?`, id); err != nil {
		writeErr(w, err)
		return
	}
	if err := a.publishStreams(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Dienst: Zugangsprüfung ---------------------------------------------

// rangeSet prüft schnell, ob eine Adresse in sortierten, zusammengefassten Bereichen liegt.
type rangeSet []addrRange

func (s rangeSet) contains(a netip.Addr) bool {
	i := sort.Search(len(s), func(i int) bool { return a.Less(s[i].from) })
	return i > 0 && !s[i-1].to.Less(a)
}

// accessGate ist unveränderlich und wird bei Änderungen als Ganzes ausgetauscht.
type accessGate struct {
	bans4, bans6 rangeSet
	geoMode      string
	geoList      map[string]bool
	geo          *maxminddb.Reader
}

func (g *accessGate) country(a netip.Addr) string {
	if g.geo == nil {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := g.geo.Lookup(a.AsSlice(), &rec); err != nil {
		return ""
	}
	return rec.Country.ISOCode
}

// check liefert den Grund einer Ablehnung, leer bedeutet zugelassen.
func (g *accessGate) check(a netip.Addr, allow []netip.Prefix) string {
	a = a.Unmap().WithZone("")
	if len(allow) > 0 {
		ok := false
		for _, p := range allow {
			if p.Contains(a) {
				ok = true
				break
			}
		}
		if !ok {
			return "nicht freigegeben"
		}
	}
	// Private Netze sind wie überall von Sperren ausgenommen.
	if !blockable(netip.PrefixFrom(a, a.BitLen())) {
		return ""
	}
	if a.Is4() && g.bans4.contains(a) || a.Is6() && g.bans6.contains(a) {
		return "IP gesperrt"
	}
	if len(g.geoList) > 0 {
		in := g.geoList[g.country(a)]
		if (g.geoMode == geoModeAllow && !in) || (g.geoMode != geoModeAllow && in) {
			return "Land gesperrt"
		}
	}
	return ""
}

// --- Dienst: Weiterleitung ----------------------------------------------

type streamStatus struct {
	TCPError string `json:"tcp_error,omitempty"`
	UDPError string `json:"udp_error,omitempty"`
	Active   int64  `json:"active"`
	Total    int64  `json:"total"`
	Denied   int64  `json:"denied"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

type streamEvent struct {
	TS       int64  `json:"ts"`
	StreamID int64  `json:"stream_id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	IP       string `json:"ip"`
	Country  string `json:"country"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
	Seconds  int64  `json:"seconds"`
	Denied   string `json:"denied,omitempty"`
}

type streamReport struct {
	UpdatedAt int64                   `json:"updated_at"`
	Streams   map[string]streamStatus `json:"streams"`
	Recent    []streamEvent           `json:"recent"`
}

type runningStream struct {
	rule  streamRule
	key   string
	allow []netip.Prefix
	sr    *streamRunner

	mu       sync.Mutex
	tcpErr   string
	udpErr   string
	listener net.Listener
	packet   *net.UDPConn
	conns    map[io.Closer]netip.Addr
	perIP    map[netip.Addr]int
	stopped  bool

	active, total, denied, bytesIn, bytesOut atomic.Int64
}

type streamRunner struct {
	dir     string
	gate    atomic.Pointer[accessGate]
	mu      sync.Mutex
	running map[int64]*runningStream
	recent  []streamEvent
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func newStreamRunner(dir string) *streamRunner {
	r := &streamRunner{dir: dir, running: map[int64]*runningStream{}, recent: []streamEvent{}}
	r.gate.Store(&accessGate{})
	d := &net.Dialer{Timeout: streamDialTimeout}
	r.dial = d.DialContext
	return r
}

func (r *streamRunner) record(e streamEvent) {
	e.TS = time.Now().UnixMilli()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recent = append(r.recent, e)
	if len(r.recent) > streamRecentKeep {
		r.recent = append([]streamEvent(nil), r.recent[len(r.recent)-streamRecentKeep:]...)
	}
}

func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort().Addr().Unmap().WithZone("")
	}
	if u, ok := a.(*net.UDPAddr); ok {
		return u.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// sync gleicht die laufenden Weiterleitungen mit der Konfiguration ab.
func (r *streamRunner) sync(cfg streamConfig) {
	wanted := map[int64]streamRule{}
	for _, rule := range cfg.Rules {
		wanted[rule.ID] = rule
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, rs := range r.running {
		raw, _ := json.Marshal(wanted[id])
		if rule, ok := wanted[id]; !ok || string(raw) != rs.key || rule.ID == 0 {
			rs.stop()
			delete(r.running, id)
		}
	}
	for id, rule := range wanted {
		rs := r.running[id]
		if rs == nil {
			raw, _ := json.Marshal(rule)
			rs = &runningStream{rule: rule, key: string(raw), allow: parsePrefixes(rule.Allow), sr: r, conns: map[io.Closer]netip.Addr{}, perIP: map[netip.Addr]int{}}
			r.running[id] = rs
		}
		// Ein belegter Port wird beim nächsten Durchlauf erneut versucht.
		rs.open()
	}
}

func (rs *runningStream) open() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.stopped {
		return
	}
	addr := ":" + strconv.Itoa(rs.rule.ListenPort)
	if rs.rule.Protocol != protoUDP && rs.listener == nil {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			rs.tcpErr = describeBindError(err)
		} else {
			rs.tcpErr, rs.listener = "", ln
			go rs.serveTCP(ln)
		}
	}
	if rs.rule.Protocol != protoTCP && rs.packet == nil {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err == nil {
			var pc *net.UDPConn
			if pc, err = net.ListenUDP("udp", udpAddr); err == nil {
				rs.udpErr, rs.packet = "", pc
				go rs.serveUDP(pc)
			}
		}
		if err != nil {
			rs.udpErr = describeBindError(err)
		}
	}
}

func describeBindError(err error) string {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return "Port ist schon belegt"
	case errors.Is(err, syscall.EACCES):
		return "Keine Berechtigung für diesen Port"
	}
	return "Port konnte nicht geöffnet werden"
}

func (rs *runningStream) stop() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.stopped = true
	if rs.listener != nil {
		rs.listener.Close()
	}
	if rs.packet != nil {
		rs.packet.Close()
	}
	for c := range rs.conns {
		c.Close()
	}
}

// track meldet eine Verbindung an. Gelingt das nicht, ist das Limit erreicht oder der Dienst beendet.
func (rs *runningStream) track(c io.Closer, ip netip.Addr, limit int) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.stopped || len(rs.conns) >= limit || rs.perIP[ip] >= streamMaxPerIP {
		return false
	}
	rs.conns[c] = ip
	rs.perIP[ip]++
	rs.active.Add(1)
	rs.total.Add(1)
	return true
}

func (rs *runningStream) untrack(c io.Closer) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	ip, ok := rs.conns[c]
	if !ok {
		return
	}
	delete(rs.conns, c)
	if rs.perIP[ip]--; rs.perIP[ip] <= 0 {
		delete(rs.perIP, ip)
	}
	rs.active.Add(-1)
}

// enforce trennt bestehende Verbindungen, deren Adresse inzwischen gesperrt ist.
func (rs *runningStream) enforce(g *accessGate) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for c, ip := range rs.conns {
		if g.check(ip, rs.allow) != "" {
			c.Close()
		}
	}
}

func (rs *runningStream) deny(ip netip.Addr, proto, reason string) {
	rs.denied.Add(1)
	g := rs.sr.gate.Load()
	rs.sr.record(streamEvent{StreamID: rs.rule.ID, Name: rs.rule.Name, Protocol: proto, IP: ip.String(), Country: g.country(ip), Denied: reason})
}

func (rs *runningStream) serveTCP(ln net.Listener) {
	delay := 10 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Etwa zu viele offene Dateien: kurz warten, statt den Prozessor auszulasten.
			time.Sleep(delay)
			if delay < time.Second {
				delay *= 2
			}
			continue
		}
		delay = 10 * time.Millisecond
		ip := addrOf(conn.RemoteAddr())
		if reason := rs.sr.gate.Load().check(ip, rs.allow); reason != "" {
			conn.Close()
			rs.deny(ip, protoTCP, reason)
			continue
		}
		if !rs.track(conn, ip, streamMaxConns) {
			conn.Close()
			rs.deny(ip, protoTCP, "zu viele Verbindungen")
			continue
		}
		go rs.handleTCP(conn, ip)
	}
}

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
	s *atomic.Int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	c.s.Add(int64(n))
	return n, err
}

func (rs *runningStream) handleTCP(client net.Conn, ip netip.Addr) {
	start := time.Now()
	defer rs.untrack(client)
	defer client.Close()
	var in, out atomic.Int64
	defer func() {
		g := rs.sr.gate.Load()
		rs.sr.record(streamEvent{StreamID: rs.rule.ID, Name: rs.rule.Name, Protocol: protoTCP, IP: ip.String(), Country: g.country(ip),
			BytesIn: in.Load(), BytesOut: out.Load(), Seconds: int64(time.Since(start).Seconds())})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), streamDialTimeout)
	upstream, err := rs.sr.dial(ctx, "tcp", rs.rule.Target)
	cancel()
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, w countingWriter) {
		_, _ = io.Copy(w, src)
		// Halbes Schließen: Die Gegenseite darf noch zu Ende senden.
		if t, ok := dst.(*net.TCPConn); ok {
			_ = t.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(upstream, client, countingWriter{w: upstream, n: &in, s: &rs.bytesIn})
	go pipe(client, upstream, countingWriter{w: client, n: &out, s: &rs.bytesOut})
	<-done
	<-done
}

type udpSession struct {
	upstream *net.UDPConn
	last     atomic.Int64
	in, out  atomic.Int64
	start    time.Time
}

func (s *udpSession) Close() error { return s.upstream.Close() }

func (rs *runningStream) serveUDP(pc *net.UDPConn) {
	var mu sync.Mutex
	sessions := map[netip.AddrPort]*udpSession{}
	buf := make([]byte, 64<<10)
	for {
		n, client, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ip := client.Addr().Unmap().WithZone("")
		mu.Lock()
		s := sessions[client]
		mu.Unlock()
		if s == nil {
			if reason := rs.sr.gate.Load().check(ip, rs.allow); reason != "" {
				// Bei UDP kommen abgewiesene Adressen paketweise, nur zählen spart das Protokoll.
				rs.denied.Add(1)
				continue
			}
			target, err := net.ResolveUDPAddr("udp", rs.rule.Target)
			if err != nil {
				continue
			}
			upstream, err := net.DialUDP("udp", nil, target)
			if err != nil {
				continue
			}
			s = &udpSession{upstream: upstream, start: time.Now()}
			if !rs.track(s, ip, udpMaxSessions) {
				upstream.Close()
				rs.denied.Add(1)
				continue
			}
			mu.Lock()
			sessions[client] = s
			mu.Unlock()
			go func(client netip.AddrPort, s *udpSession) {
				rs.pumpUDP(pc, client, s)
				mu.Lock()
				delete(sessions, client)
				mu.Unlock()
				rs.untrack(s)
				g := rs.sr.gate.Load()
				rs.sr.record(streamEvent{StreamID: rs.rule.ID, Name: rs.rule.Name, Protocol: protoUDP, IP: ip.String(), Country: g.country(ip),
					BytesIn: s.in.Load(), BytesOut: s.out.Load(), Seconds: int64(time.Since(s.start).Seconds())})
			}(client, s)
		}
		s.last.Store(time.Now().UnixNano())
		if w, err := s.upstream.Write(buf[:n]); err == nil {
			s.in.Add(int64(w))
			rs.bytesIn.Add(int64(w))
		}
	}
}

// pumpUDP leitet Antworten zurück, bis die Sitzung eine Minute still war.
func (rs *runningStream) pumpUDP(pc *net.UDPConn, client netip.AddrPort, s *udpSession) {
	defer s.upstream.Close()
	buf := make([]byte, udpBufferSize)
	for {
		_ = s.upstream.SetReadDeadline(time.Now().Add(udpIdleTimeout / 4))
		n, err := s.upstream.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, s.last.Load())) >= udpIdleTimeout {
					return
				}
				continue
			}
			// ICMP "Port nicht erreichbar" ist bei UDP kein Grund aufzugeben.
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return
		}
		s.last.Store(time.Now().UnixNano())
		if w, err := pc.WriteToUDPAddrPort(buf[:n], client); err == nil {
			s.out.Add(int64(w))
			rs.bytesOut.Add(int64(w))
		}
	}
}

// report schreibt den Zustand für das Panel.
func (r *streamRunner) report() streamReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := streamReport{UpdatedAt: time.Now().UnixMilli(), Streams: map[string]streamStatus{}, Recent: make([]streamEvent, 0, len(r.recent))}
	for id, rs := range r.running {
		rs.mu.Lock()
		rep.Streams[strconv.FormatInt(id, 10)] = streamStatus{TCPError: rs.tcpErr, UDPError: rs.udpErr, Active: rs.active.Load(), Total: rs.total.Load(),
			Denied: rs.denied.Load(), BytesIn: rs.bytesIn.Load(), BytesOut: rs.bytesOut.Load()}
		rs.mu.Unlock()
	}
	for i := len(r.recent) - 1; i >= 0; i-- {
		rep.Recent = append(rep.Recent, r.recent[i])
	}
	return rep
}

// fileWatch lädt eine Datei nur neu, wenn sie sich geändert hat.
type fileWatch struct {
	path string
	stat string
}

func (f *fileWatch) changed() bool {
	key := "fehlt"
	if fi, err := os.Stat(f.path); err == nil {
		key = fmt.Sprintf("%d:%d", fi.ModTime().UnixNano(), fi.Size())
	}
	if key == f.stat {
		return false
	}
	f.stat = key
	return true
}

func loadGate(bansPath, geoPolicyPath, mmdbPath string, oldGeo *maxminddb.Reader, reopenGeo bool, now time.Time) *accessGate {
	g := &accessGate{geo: oldGeo}
	if raw, err := readUntrusted(bansPath, maxBanFileSize); err == nil {
		if v4, v6, _, err := parseBanFile(raw, now); err == nil {
			g.bans4, g.bans6 = v4, v6
		}
	}
	if raw, err := readUntrusted(geoPolicyPath, 16<<10); err == nil {
		var in struct {
			Mode      string   `json:"mode"`
			Countries []string `json:"countries"`
		}
		if json.Unmarshal(raw, &in) == nil {
			if list, err := normalizeCountries(in.Countries); err == nil && len(list) > 0 {
				g.geoMode, g.geoList = in.Mode, map[string]bool{}
				for _, c := range list {
					g.geoList[c] = true
				}
			}
		}
	}
	if reopenGeo {
		if reader, err := maxminddb.Open(mmdbPath); err == nil {
			g.geo = reader
		} else {
			g.geo = nil
		}
	}
	return g
}

// runStreams ist der Einstieg für "proxypanel streams".
func runStreams(args []string) {
	dataDir := "/var/lib/proxypanel"
	agentDir := defaultAgentDir
	if len(args) == 2 {
		dataDir, agentDir = args[0], args[1]
	}
	dir := filepath.Join(dataDir, streamDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("Streams: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := newStreamRunner(dir)
	config := &fileWatch{path: filepath.Join(dir, streamConfigName)}
	bans := &fileWatch{path: filepath.Join(agentDir, "request", banDataName)}
	policy := &fileWatch{path: filepath.Join(agentDir, "request", "geoblock.json")}
	mmdbPath := filepath.Join(dataDir, "geoip.mmdb")
	mmdb := &fileWatch{path: mmdbPath}
	var cfg streamConfig
	lastGate := time.Time{}
	for ctx.Err() == nil {
		now := time.Now()
		if config.changed() {
			cfg = streamConfig{}
			if raw, err := readUntrusted(config.path, 1<<20); err == nil {
				if err := json.Unmarshal(raw, &cfg); err != nil {
					log.Printf("Streams: Konfiguration ungültig: %v", err)
				}
			}
		}
		geoChanged := mmdb.changed()
		// Sperren laufen ab, darum auch ohne Dateiänderung gelegentlich neu laden.
		if bans.changed() || policy.changed() || geoChanged || now.Sub(lastGate) > time.Minute {
			old := r.gate.Load()
			next := loadGate(bans.path, policy.path, mmdbPath, old.geo, geoChanged, now)
			r.gate.Store(next)
			lastGate = now
			r.mu.Lock()
			for _, rs := range r.running {
				rs.enforce(next)
			}
			r.mu.Unlock()
		}
		r.sync(cfg)
		raw, err := json.Marshal(r.report())
		if err == nil {
			err = writeFileAtomic(filepath.Join(dir, streamStatusName), raw, 0o600)
		}
		if err != nil {
			log.Printf("Streams: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(streamTick):
		}
	}
	r.mu.Lock()
	for _, rs := range r.running {
		rs.stop()
	}
	r.mu.Unlock()
}
