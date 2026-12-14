package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	notifyTick = 5 * time.Second
	// Wartezeit vor dem Versand, damit gleichzeitige Ausfälle in eine Nachricht passen.
	notifyDebounce   = 20 * time.Second
	notifyBatch      = 40
	notifyBackoffMin = 30 * time.Second
	notifyBackoffMax = 15 * time.Minute
	notifyTimeout    = 30 * time.Second
	telegramMaxText  = 4000

	channelTelegram = "telegram"
	channelEmail    = "email"
	// Im Core-Modus der einzige Kanal: Ereignisse gehen an PK95 Core.
	channelCore = "core"
)

// --- Konfiguration -------------------------------------------------------

type TelegramConfig struct {
	Enabled    bool   `json:"enabled"`
	ChatID     string `json:"chat_id"`
	Token      string `json:"token,omitempty"`
	ClearToken bool   `json:"clear_token,omitempty"`
	TokenSet   bool   `json:"token_set"`
}

type EmailConfig struct {
	Enabled       bool   `json:"enabled"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Security      string `json:"security"` // "starttls", "tls" oder "none"
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	ClearPassword bool   `json:"clear_password,omitempty"`
	PasswordSet   bool   `json:"password_set"`
	From          string `json:"from"`
	To            string `json:"to"`
}

type NotifyConfig struct {
	Telegram TelegramConfig `json:"telegram"`
	Email    EmailConfig    `json:"email"`
}

var (
	telegramTokenRe = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{20,}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?[0-9]+|@[A-Za-z0-9_]{4,})$`)
	smtpUserRe      = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,254}$`)
)

// Public liefert eine Kopie ohne Geheimnisse für die API.
func (c NotifyConfig) Public() NotifyConfig {
	c.Telegram.TokenSet = c.Telegram.Token != ""
	c.Telegram.Token, c.Telegram.ClearToken = "", false
	c.Email.PasswordSet = c.Email.Password != ""
	c.Email.Password, c.Email.ClearPassword = "", false
	return c
}

// mergeNotifyConfig übernimmt die Eingabe. Leere Geheimnisse behalten den alten
// Wert, gelöscht wird nur auf ausdrücklichen Wunsch.
func mergeNotifyConfig(old, in NotifyConfig) NotifyConfig {
	in.Telegram.ChatID = strings.TrimSpace(in.Telegram.ChatID)
	in.Telegram.Token = strings.TrimSpace(in.Telegram.Token)
	if in.Telegram.ClearToken {
		in.Telegram.Token = ""
	} else if in.Telegram.Token == "" {
		in.Telegram.Token = old.Telegram.Token
	}
	in.Email.Host = strings.TrimSpace(in.Email.Host)
	in.Email.Username = strings.TrimSpace(in.Email.Username)
	in.Email.From = strings.TrimSpace(in.Email.From)
	in.Email.To = strings.TrimSpace(in.Email.To)
	if in.Email.ClearPassword {
		in.Email.Password = ""
	} else if in.Email.Password == "" {
		in.Email.Password = old.Email.Password
	}
	if in.Email.Username == "" {
		in.Email.Password = ""
	}
	in.Telegram.ClearToken, in.Telegram.TokenSet = false, false
	in.Email.ClearPassword, in.Email.PasswordSet = false, false
	return in
}

func (c TelegramConfig) validate(required bool) error {
	if c.Token != "" && !telegramTokenRe.MatchString(c.Token) {
		return invalid("Der Bot-Token hat nicht das erwartete Format (Zahlen:Zeichenfolge von BotFather)")
	}
	if c.ChatID != "" && !telegramChatRe.MatchString(c.ChatID) {
		return invalid("Die Chat-ID muss eine Zahl sein")
	}
	if required && c.Token == "" {
		return invalid("Für Telegram fehlt der Bot-Token")
	}
	if required && c.ChatID == "" {
		return invalid("Für Telegram fehlt die Chat-ID")
	}
	return nil
}

func (c EmailConfig) validate(required bool) error {
	if c.Security != "starttls" && c.Security != "tls" && c.Security != "none" {
		return invalid("Unbekannte Verschlüsselung für den Mailserver")
	}
	if c.Port < 1 || c.Port > 65535 {
		return invalid("Der Port des Mailservers muss zwischen 1 und 65535 liegen")
	}
	if c.Host != "" && net.ParseIP(c.Host) == nil && !upstreamHostRe.MatchString(c.Host) {
		return invalid("Der Mailserver ist kein gültiger Hostname")
	}
	if c.Username != "" && !smtpUserRe.MatchString(c.Username) {
		return invalid("Der Benutzername für den Mailserver enthält ungültige Zeichen")
	}
	if c.Security == "none" && c.Username != "" {
		return invalid("Zugangsdaten werden nicht unverschlüsselt übertragen, bitte STARTTLS oder TLS wählen")
	}
	if c.From != "" {
		if _, err := mail.ParseAddress(c.From); err != nil {
			return invalid("Die Absenderadresse ist ungültig")
		}
	}
	if c.To != "" {
		if _, err := mail.ParseAddressList(c.To); err != nil {
			return invalid("Die Empfängeradresse ist ungültig")
		}
	}
	if required && (c.Host == "" || c.From == "" || c.To == "") {
		return invalid("Für E-Mail fehlen Mailserver, Absender oder Empfänger")
	}
	return nil
}

func (c NotifyConfig) validate() error {
	if err := c.Telegram.validate(c.Telegram.Enabled); err != nil {
		return err
	}
	return c.Email.validate(c.Email.Enabled)
}

func (d *DB) loadNotifyConfig(q querier) (NotifyConfig, error) {
	cfg := NotifyConfig{Email: EmailConfig{Port: 587, Security: "starttls"}}
	raw, err := getSetting(q, "notify_config")
	if err != nil || raw == "" {
		return cfg, err
	}
	return cfg, json.Unmarshal([]byte(raw), &cfg)
}

func cursorKey(channel string) string { return "notify_cursor_" + channel }

// saveNotifyConfig setzt beim Einschalten eines Kanals den Lesezeiger ans Ende, damit
// keine alten Ereignisse nachträglich verschickt werden.
func (a *App) saveNotifyConfig(ctx context.Context, cfg NotifyConfig) error {
	tx, err := a.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	old, err := a.db.loadNotifyConfig(tx)
	if err != nil {
		return err
	}
	var last sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(id) FROM health_events`).Scan(&last); err != nil {
		return err
	}
	for ch, turnedOn := range map[string]bool{
		channelTelegram: cfg.Telegram.Enabled && !old.Telegram.Enabled,
		channelEmail:    cfg.Email.Enabled && !old.Email.Enabled,
	} {
		if turnedOn {
			if err := setSetting(tx, cursorKey(ch), strconv.FormatInt(last.Int64, 10)); err != nil {
				return err
			}
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := setSetting(tx, "notify_config", string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Nachrichten ---------------------------------------------------------

type notifyEvent struct {
	ID     int64
	HostID int64
	Domain string
	TS     int64
	Up     bool
	Detail string
	Lasted time.Duration
}

type notifyMessage struct {
	Subject string
	Text    string
	// Nur für PK95 Core: Ereignistyp und Schweregrad (info, warning, critical).
	Type     string
	Severity string
	// Nur für PK95 Core: strukturierte Angaben zum Ereignis.
	Data map[string]any
}

func germanDuration(d time.Duration) string {
	minutes := int(d.Round(time.Minute).Minutes())
	if minutes < 1 {
		return "unter 1 Min."
	}
	if minutes < 60 {
		return fmt.Sprintf("%d Min.", minutes)
	}
	hours := minutes / 60
	if hours < 48 {
		return fmt.Sprintf("%d Std. %d Min.", hours, minutes%60)
	}
	return fmt.Sprintf("%d Tage %d Std.", hours/24, hours%24)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// composeMessage fasst Ereignisse zusammen. stillDown nennt alle gerade ausgefallenen
// Hosts, damit auch eine Erholungsmeldung das Gesamtbild zeigt.
func composeMessage(events []notifyEvent, stillDown []string) notifyMessage {
	var down, up int
	var b strings.Builder
	for _, e := range events {
		when := time.UnixMilli(e.TS).Format("02.01. 15:04:05")
		name := e.Domain
		if name == "" {
			name = "gelöschter Host"
		}
		if e.Up {
			up++
			fmt.Fprintf(&b, "🟢 %s ist wieder erreichbar", name)
			if e.Lasted > 0 {
				fmt.Fprintf(&b, " (Ausfall: %s)", germanDuration(e.Lasted))
			}
		} else {
			down++
			fmt.Fprintf(&b, "🔴 %s ist ausgefallen", name)
			if e.Detail != "" {
				fmt.Fprintf(&b, ": %s", e.Detail)
			}
		}
		fmt.Fprintf(&b, "\n    %s\n", when)
	}
	if len(stillDown) > 0 {
		fmt.Fprintf(&b, "\nAktuell ausgefallen: %s\n", strings.Join(stillDown, ", "))
	} else {
		b.WriteString("\nAktuell sind alle Hosts erreichbar.\n")
	}
	var parts []string
	if down > 0 {
		parts = append(parts, plural(down, "Ausfall", "Ausfälle"))
	}
	if up > 0 {
		parts = append(parts, plural(up, "Host wieder erreichbar", "Hosts wieder erreichbar"))
	}
	subject := "PK95 Proxy: " + strings.Join(parts, ", ")
	if len(events) == 1 && events[0].Domain != "" {
		state := "ausgefallen"
		if events[0].Up {
			state = "wieder erreichbar"
		}
		subject = "PK95 Proxy: " + events[0].Domain + " " + state
	}
	return notifyMessage{Subject: subject, Text: b.String()}
}

func (a *App) currentlyDown() ([]string, int, error) {
	rows, err := a.db.sql.Query(`SELECT h.domains, s.up FROM hosts h JOIN health_state s ON s.host_id=h.id WHERE h.enabled=1`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	down := []string{}
	total := 0
	for rows.Next() {
		var raw string
		var isUp bool
		if err := rows.Scan(&raw, &isUp); err != nil {
			return nil, 0, err
		}
		total++
		if isUp {
			continue
		}
		var domains []string
		if json.Unmarshal([]byte(raw), &domains) == nil && len(domains) > 0 {
			down = append(down, domains[0])
		}
	}
	return down, total, rows.Err()
}

func (a *App) pendingEvents(cursor int64) ([]notifyEvent, error) {
	rows, err := a.db.sql.Query(`SELECT e.id, e.host_id, COALESCE(h.domains,'[]'), e.ts, e.up, e.detail
		FROM health_events e LEFT JOIN hosts h ON h.id=e.host_id WHERE e.id>? ORDER BY e.id LIMIT ?`, cursor, notifyBatch)
	if err != nil {
		return nil, err
	}
	events := []notifyEvent{}
	for rows.Next() {
		var e notifyEvent
		var raw string
		if err := rows.Scan(&e.ID, &e.HostID, &raw, &e.TS, &e.Up, &e.Detail); err != nil {
			rows.Close()
			return nil, err
		}
		var domains []string
		if json.Unmarshal([]byte(raw), &domains) == nil && len(domains) > 0 {
			e.Domain = domains[0]
		}
		events = append(events, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range events {
		if !events[i].Up {
			continue
		}
		events[i].Lasted = a.outageLength(events[i])
	}
	return events, nil
}

func (a *App) outageLength(e notifyEvent) time.Duration {
	var start int64
	err := a.db.sql.QueryRow(`SELECT ts FROM health_events WHERE host_id=? AND up=0 AND id<? ORDER BY id DESC LIMIT 1`, e.HostID, e.ID).Scan(&start)
	if err != nil {
		return 0
	}
	return time.Duration(e.TS-start) * time.Millisecond
}

// --- Versand -------------------------------------------------------------

// sanitizeNetError entfernt die URL aus Fehlern des HTTP-Clients: In der
// Telegram-URL steht der Bot-Token.
func sanitizeNetError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

type telegramResponse struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
}

func (a *App) telegramCall(ctx context.Context, token, method string, payload any) (*telegramResponse, int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.telegramAPI+"/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return nil, 0, errors.New("Ungültige Telegram-Adresse")
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: notifyTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("Telegram ist nicht erreichbar: %v", sanitizeNetError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("Telegram ist nicht erreichbar: %v", sanitizeNetError(err))
	}
	var out telegramResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("Unerwartete Antwort von Telegram (HTTP %d)", resp.StatusCode)
	}
	return &out, resp.StatusCode, nil
}

func (a *App) sendTelegram(ctx context.Context, cfg TelegramConfig, msg notifyMessage) error {
	text := msg.Text
	if len(text) > telegramMaxText {
		text = truncate(text, telegramMaxText) + "\n…"
	}
	out, status, err := a.telegramCall(ctx, cfg.Token, "sendMessage", map[string]any{
		"chat_id": cfg.ChatID, "text": text, "disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	if out.OK {
		return nil
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusNotFound:
		return errors.New("Der Bot-Token ist ungültig")
	case strings.Contains(out.Description, "chat not found"), status == http.StatusForbidden:
		return errors.New("Der Chat wurde nicht gefunden. Schreibe dem Bot zuerst eine Nachricht und prüfe die Chat-ID")
	}
	return fmt.Errorf("Telegram meldet: %s", truncate(out.Description, 200))
}

type TelegramChat struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
}

// telegramChats liest die letzten Absender an den Bot, um die Chat-ID zu finden.
func (a *App) telegramChats(ctx context.Context, token string) ([]TelegramChat, error) {
	out, status, err := a.telegramCall(ctx, token, "getUpdates", map[string]any{"limit": 50})
	if err != nil {
		return nil, err
	}
	if !out.OK {
		if status == http.StatusUnauthorized || status == http.StatusNotFound {
			return nil, errors.New("Der Bot-Token ist ungültig")
		}
		return nil, fmt.Errorf("Telegram meldet: %s", truncate(out.Description, 200))
	}
	var updates []struct {
		Message *struct {
			Chat struct {
				ID        int64  `json:"id"`
				Title     string `json:"title"`
				FirstName string `json:"first_name"`
				Username  string `json:"username"`
			} `json:"chat"`
		} `json:"message"`
	}
	if err := json.Unmarshal(out.Result, &updates); err != nil {
		return nil, errors.New("Unerwartete Antwort von Telegram")
	}
	seen := map[int64]bool{}
	chats := []TelegramChat{}
	for _, u := range updates {
		if u.Message == nil || seen[u.Message.Chat.ID] {
			continue
		}
		seen[u.Message.Chat.ID] = true
		c := u.Message.Chat
		title := c.Title
		if title == "" {
			title = strings.TrimSpace(c.FirstName + " " + c.Username)
		}
		chats = append(chats, TelegramChat{ID: c.ID, Title: truncate(title, 100)})
	}
	return chats, nil
}

// loginAuth deckt Mailserver ab, die AUTH PLAIN nicht anbieten.
type loginAuth struct{ username, password string }

func (l loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("Zugangsdaten werden nicht unverschlüsselt übertragen")
	}
	return "LOGIN", nil, nil
}

func (l loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimRight(string(fromServer), ":\r\n ")) {
	case "username":
		return []byte(l.username), nil
	case "password":
		return []byte(l.password), nil
	}
	return nil, errors.New("Unerwartete Anfrage des Mailservers")
}

func buildEmail(cfg EmailConfig, msg notifyMessage, now time.Time) ([]byte, string, []string, error) {
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, "", nil, errors.New("Die Absenderadresse ist ungültig")
	}
	to, err := mail.ParseAddressList(cfg.To)
	if err != nil {
		return nil, "", nil, errors.New("Die Empfängeradresse ist ungültig")
	}
	recipients := make([]string, len(to))
	toHeader := make([]string, len(to))
	for i, t := range to {
		recipients[i] = t.Address
		toHeader[i] = t.String()
	}
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return nil, "", nil, err
	}
	domain := from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(toHeader, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", msg.Subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(msg.Text, "\n", "\r\n"))); err != nil {
		return nil, "", nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, "", nil, err
	}
	return b.Bytes(), from.Address, recipients, nil
}

func (a *App) sendEmail(ctx context.Context, cfg EmailConfig, msg notifyMessage) error {
	data, from, recipients, err := buildEmail(cfg, msg, time.Now())
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if err := guardCheck(addr); err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsConfig := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	if cfg.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("Mailserver nicht erreichbar: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(notifyTimeout))
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("Mailserver antwortet nicht wie erwartet: %v", err)
	}
	defer client.Close()
	if err := client.Hello("pk95proxy"); err != nil {
		return fmt.Errorf("Mailserver lehnt die Verbindung ab: %v", err)
	}
	if cfg.Security == "starttls" {
		// Niemals ohne Verschlüsselung weitermachen, wenn sie verlangt wurde.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("Der Mailserver bietet kein STARTTLS an")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("STARTTLS fehlgeschlagen: %v", err)
		}
	}
	if cfg.Username != "" {
		ok, mechanisms := client.Extension("AUTH")
		if !ok {
			return errors.New("Der Mailserver bietet keine Anmeldung an")
		}
		var auth smtp.Auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if !strings.Contains(strings.ToUpper(mechanisms), "PLAIN") {
			auth = loginAuth{cfg.Username, cfg.Password}
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("Anmeldung am Mailserver fehlgeschlagen: %v", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("Der Mailserver lehnt den Absender ab: %v", err)
	}
	for _, r := range recipients {
		if err := client.Rcpt(r); err != nil {
			return fmt.Errorf("Der Mailserver lehnt den Empfänger ab: %v", err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("Versand fehlgeschlagen: %v", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("Versand fehlgeschlagen: %v", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("Der Mailserver hat die Nachricht abgelehnt: %v", err)
	}
	return client.Quit()
}

func (a *App) deliver(ctx context.Context, channel string, cfg NotifyConfig, msg notifyMessage) error {
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	if channel == channelCore {
		return a.sendCoreEvent(ctx, messageEvent(msg, time.Now()))
	}
	if channel == channelTelegram {
		return a.sendTelegram(ctx, cfg.Telegram, msg)
	}
	return a.sendEmail(ctx, cfg.Email, msg)
}

// --- Hintergrunddienst ---------------------------------------------------

type channelStatus struct {
	LastOK    int64  `json:"last_ok"`
	LastError string `json:"last_error"`
	LastTry   int64  `json:"last_try"`
	nextTry   time.Time
	backoff   time.Duration
}

func (a *App) channelStatus(channel string) channelStatus {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	if s := a.notifyStatus[channel]; s != nil {
		return *s
	}
	return channelStatus{}
}

func (a *App) recordDelivery(channel string, err error, now time.Time) {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	if a.notifyStatus == nil {
		a.notifyStatus = map[string]*channelStatus{}
	}
	s := a.notifyStatus[channel]
	if s == nil {
		s = &channelStatus{}
		a.notifyStatus[channel] = s
	}
	s.LastTry = now.UnixMilli()
	if err == nil {
		s.LastOK, s.LastError, s.backoff, s.nextTry = now.UnixMilli(), "", 0, time.Time{}
		return
	}
	s.LastError = err.Error()
	if s.backoff == 0 {
		s.backoff = notifyBackoffMin
	} else if s.backoff *= 2; s.backoff > notifyBackoffMax {
		s.backoff = notifyBackoffMax
	}
	s.nextTry = now.Add(s.backoff)
}

// notifyOnce verschickt ausstehende Ereignisse je Kanal. Der Lesezeiger rückt erst nach
// erfolgreichem Versand vor, Nachrichten überstehen so Ausfälle und Neustarts.
func (a *App) notifyOnce(ctx context.Context, now time.Time) {
	cfg, err := a.db.loadNotifyConfig(a.db.sql)
	if err != nil {
		log.Printf("Benachrichtigung: %v", err)
		return
	}
	for channel, enabled := range a.notifyChannels(cfg) {
		if !enabled || ctx.Err() != nil {
			continue
		}
		if st := a.channelStatus(channel); now.Before(st.nextTry) {
			continue
		}
		raw, err := getSetting(a.db.sql, cursorKey(channel))
		if err != nil {
			log.Printf("Benachrichtigung: %v", err)
			continue
		}
		if raw == "" && channel == channelCore {
			// Erster Start unter Core (etwa nach dem Umzug): alte Ereignisse nicht nachliefern.
			var last sql.NullInt64
			if err := a.db.sql.QueryRow(`SELECT MAX(id) FROM health_events`).Scan(&last); err == nil {
				if err := setSetting(a.db.sql, cursorKey(channel), strconv.FormatInt(last.Int64, 10)); err != nil {
					log.Printf("Benachrichtigung: %v", err)
				}
			}
			continue
		}
		cursor, _ := strconv.ParseInt(raw, 10, 64)
		events, err := a.pendingEvents(cursor)
		if err != nil {
			log.Printf("Benachrichtigung: %v", err)
			continue
		}
		if len(events) == 0 || now.Sub(time.UnixMilli(events[0].TS)) < notifyDebounce {
			continue
		}
		down, _, err := a.currentlyDown()
		if err != nil {
			log.Printf("Benachrichtigung: %v", err)
			continue
		}
		if channel == channelCore {
			// Core bekommt jedes Ereignis einzeln und fasst selbst zusammen.
			sent := 0
			for _, e := range events {
				if err = a.sendCoreEvent(ctx, hostEvent(e)); err != nil {
					break
				}
				sent++
			}
			if sent > 0 {
				if err := setSetting(a.db.sql, cursorKey(channel), strconv.FormatInt(events[sent-1].ID, 10)); err != nil {
					log.Printf("Benachrichtigung: %v", err)
				}
			}
			a.recordDelivery(channel, err, now)
			if err != nil && ctx.Err() == nil {
				log.Printf("Ereignis an PK95 Core fehlgeschlagen: %v", err)
			}
			continue
		}
		err = a.deliver(ctx, channel, cfg, composeMessage(events, down))
		a.recordDelivery(channel, err, now)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("Benachrichtigung über %s fehlgeschlagen: %v", channel, err)
			}
			continue
		}
		last := strconv.FormatInt(events[len(events)-1].ID, 10)
		if err := setSetting(a.db.sql, cursorKey(channel), last); err != nil {
			log.Printf("Benachrichtigung: %v", err)
		}
	}
}

// notifyChannels: im Core-Modus nur Core, sonst Telegram und E-Mail nach Einstellung.
func (a *App) notifyChannels(cfg NotifyConfig) map[string]bool {
	if a.core.Enabled {
		return map[string]bool{channelCore: true}
	}
	return map[string]bool{channelTelegram: cfg.Telegram.Enabled, channelEmail: cfg.Email.Enabled}
}

func (a *App) runNotifier(ctx context.Context) {
	ticker := time.NewTicker(notifyTick)
	defer ticker.Stop()
	var lastUpdates time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.notifyOnce(ctx, now)
			if now.Sub(lastUpdates) >= time.Minute {
				lastUpdates = now
				a.notifyUpdates(ctx)
			}
		}
	}
}

// --- API -----------------------------------------------------------------

type notifyView struct {
	NotifyConfig
	TelegramStatus channelStatus `json:"telegram_status"`
	EmailStatus    channelStatus `json:"email_status"`
}

func (a *App) notifyResponse(cfg NotifyConfig) notifyView {
	return notifyView{cfg.Public(), a.channelStatus(channelTelegram), a.channelStatus(channelEmail)}
}

func (a *App) handleGetNotify(w http.ResponseWriter, _ *http.Request, _ string) {
	cfg, err := a.db.loadNotifyConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.notifyResponse(cfg))
}

func (a *App) handlePutNotify(w http.ResponseWriter, r *http.Request, _ string) {
	var in NotifyConfig
	if !readJSON(w, r, &in) {
		return
	}
	old, err := a.db.loadNotifyConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	cfg := mergeNotifyConfig(old, in)
	if err := cfg.validate(); err != nil {
		writeErr(w, err)
		return
	}
	if err := a.saveNotifyConfig(r.Context(), cfg); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.notifyResponse(cfg))
}

func (a *App) handleNotifyTest(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Channel string `json:"channel"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	cfg, err := a.db.loadNotifyConfig(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	switch in.Channel {
	case channelTelegram:
		err = cfg.Telegram.validate(true)
	case channelEmail:
		err = cfg.Email.validate(true)
	default:
		err = invalid("Unbekannter Kanal")
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	down, total, err := a.currentlyDown()
	if err != nil {
		writeErr(w, err)
		return
	}
	text := fmt.Sprintf("✅ Testnachricht von PK95 Proxy\n\n%d von %d Hosts sind erreichbar.\n", total-len(down), total)
	if len(down) > 0 {
		text += "Aktuell ausgefallen: " + strings.Join(down, ", ") + "\n"
	}
	err = a.deliver(r.Context(), in.Channel, cfg, notifyMessage{Subject: "PK95 Proxy: Testnachricht", Text: text})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTelegramChats(w http.ResponseWriter, r *http.Request, _ string) {
	var in struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	token := strings.TrimSpace(in.Token)
	if token == "" {
		cfg, err := a.db.loadNotifyConfig(a.db.sql)
		if err != nil {
			writeErr(w, err)
			return
		}
		token = cfg.Telegram.Token
	}
	if !telegramTokenRe.MatchString(token) {
		writeError(w, http.StatusBadRequest, "Bitte zuerst einen gültigen Bot-Token eintragen")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), notifyTimeout)
	defer cancel()
	chats, err := a.telegramChats(ctx, token)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, chats)
}
