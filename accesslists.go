package main

// Verwaltung der Zugriffslisten im Panel. Eine Liste lässt sich mehreren Hosts zuweisen.

import (
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxListUsers      = 200
	minListPassword   = 8
	defaultListHours  = 12
	internalListName  = "Intern"
	maxListRuleLength = 500
)

var listUserRe = regexp.MustCompile(`^[a-zA-Z0-9._@-]{1,64}$`)

type AccessUser struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"` // Nur beim Speichern, leer behält das bisherige.
}

// AccessList ist die Form für die Oberfläche. Hashes verlassen das Panel nur Richtung Anmeldedienst.
type AccessList struct {
	ID           int64        `json:"id"`
	Name         string       `json:"name"`
	Title        string       `json:"title"`
	Mode         string       `json:"mode"`
	Allow        []string     `json:"allow"`
	Deny         []string     `json:"deny"`
	SessionHours int          `json:"session_hours"`
	Users        []AccessUser `json:"users"`
	IsInternal   bool         `json:"is_internal"`
	UsedBy       []string     `json:"used_by"`
}

func (l *AccessList) Validate(existing map[string]bool) error {
	// "Intern" legt fest, welche Netze überall als intern gelten: bei Streams, bei der Wartungs-Ausnahme
	// und bei der automatischen IP-Sperre. Darum bleibt sie eine reine Liste von Netzen.
	if l.IsInternal {
		l.Name, l.Title, l.Mode, l.Deny = internalListName, "", authModeAll, []string{}
		if len(l.Users) > 0 {
			return invalid("Die Liste „Intern“ kann keine Benutzer haben. Lege dafür bitte eine eigene Liste an")
		}
		if allow, err := normalizeCIDRs(l.Allow); err != nil {
			return err
		} else if len(allow) == 0 {
			return invalid("Bitte mindestens ein internes Netz angeben")
		}
	}
	l.Name = strings.TrimSpace(l.Name)
	l.Title = strings.TrimSpace(l.Title)
	if l.Name == "" || len(l.Name) > 60 {
		return invalid("Bitte einen Namen mit höchstens 60 Zeichen angeben")
	}
	if len(l.Title) > maxStatusTitle {
		return invalid("Der Titel darf höchstens %d Zeichen lang sein", maxStatusTitle)
	}
	if l.Mode != authModeAll && l.Mode != authModeAny {
		return invalid("Unbekannte Art der Zugriffsliste")
	}
	if l.SessionHours == 0 {
		l.SessionHours = defaultListHours
	}
	if l.SessionHours < 1 || l.SessionHours > 24*30 {
		return invalid("Die Anmeldung muss zwischen 1 Stunde und 30 Tagen gelten")
	}
	var err error
	if l.Allow, err = normalizeCIDRs(l.Allow); err != nil {
		return err
	}
	if l.Deny, err = normalizeCIDRs(l.Deny); err != nil {
		return err
	}
	if len(l.Allow)+len(l.Deny) > maxListRuleLength {
		return invalid("Es sind höchstens %d IP-Regeln möglich", maxListRuleLength)
	}
	if len(l.Users) > maxListUsers {
		return invalid("Es sind höchstens %d Benutzer möglich", maxListUsers)
	}
	seen := map[string]bool{}
	for i := range l.Users {
		u := &l.Users[i]
		u.Username = strings.TrimSpace(u.Username)
		if !listUserRe.MatchString(u.Username) {
			return invalid("Der Benutzername %q enthält ungültige Zeichen", u.Username)
		}
		if seen[u.Username] {
			return invalid("Der Benutzer %s steht doppelt in der Liste", u.Username)
		}
		seen[u.Username] = true
		if u.Password == "" && !existing[u.Username] {
			return invalid("Für %s fehlt das Passwort", u.Username)
		}
		if u.Password != "" && (len(u.Password) < minListPassword || len(u.Password) > 72) {
			return invalid("Das Passwort von %s muss %d bis 72 Zeichen lang sein", u.Username, minListPassword)
		}
	}
	// Ohne jede Bedingung käme entweder jeder oder niemand durch.
	if len(l.Users) == 0 && len(l.Allow) == 0 {
		return invalid("Bitte mindestens einen Benutzer oder eine erlaubte IP-Adresse angeben")
	}
	if l.Allow == nil {
		l.Allow = []string{}
	}
	if l.Deny == nil {
		l.Deny = []string{}
	}
	return nil
}

func (d *DB) loadAccessRows(q querier) ([]authList, map[int64]string, error) {
	rows, err := q.Query(`SELECT id,name,title,mode,allow,deny,session_hours,users,is_internal FROM access_lists ORDER BY is_internal DESC, name, id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []authList{}
	names := map[int64]string{}
	for rows.Next() {
		var l authList
		var name, allow, deny, users string
		if err := rows.Scan(&l.ID, &name, &l.Title, &l.Mode, &allow, &deny, &l.SessionHours, &users, &l.IsInternal); err != nil {
			return nil, nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(allow), &l.Allow), json.Unmarshal([]byte(deny), &l.Deny), json.Unmarshal([]byte(users), &l.Users)); err != nil {
			return nil, nil, err
		}
		names[l.ID] = name
		out = append(out, l)
	}
	return out, names, rows.Err()
}

func (a *App) handleListAccess(w http.ResponseWriter, _ *http.Request, _ string) {
	rows, names, err := a.db.loadAccessRows(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := make([]AccessList, len(rows))
	for i, l := range rows {
		v := AccessList{ID: l.ID, Name: names[l.ID], Title: l.Title, Mode: l.Mode, Allow: l.Allow, Deny: l.Deny, SessionHours: l.SessionHours, IsInternal: l.IsInternal, Users: []AccessUser{}, UsedBy: []string{}}
		for _, u := range l.Users {
			v.Users = append(v.Users, AccessUser{Username: u.Username})
		}
		for _, h := range hosts {
			if h.AccessListID == l.ID {
				v.UsedBy = append(v.UsedBy, h.Domains[0])
			}
		}
		out[i] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) saveAccessList(w http.ResponseWriter, r *http.Request, id int64, code int) {
	var in AccessList
	if !readJSON(w, r, &in) {
		return
	}
	in.ID = id
	in.IsInternal = false // Das entscheidet der Server, nicht der Client.
	rows, _, err := a.db.loadAccessRows(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	old := map[string]authUser{}
	found := false
	for _, l := range rows {
		if l.ID == id {
			found = true
			in.IsInternal = l.IsInternal
			for _, u := range l.Users {
				old[u.Username] = u
			}
		}
	}
	if id != 0 && !found {
		writeErr(w, sql.ErrNoRows)
		return
	}
	existing := map[string]bool{}
	for name := range old {
		existing[name] = true
	}
	if err := in.Validate(existing); err != nil {
		writeErr(w, err)
		return
	}
	// Eine Anmeldung darf nicht über unverschlüsseltes HTTP laufen.
	if len(in.Users) > 0 && id != 0 {
		hosts, err := a.db.ListHosts(a.db.sql)
		if err != nil {
			writeErr(w, err)
			return
		}
		settings, err := a.caddySettings(a.db.sql)
		if err != nil {
			writeErr(w, err)
			return
		}
		for _, h := range hosts {
			if h.AccessListID == id && h.AllowHTTP {
				writeErr(w, invalid("Benutzer gehen hier nicht: %s erlaubt HTTP, das Passwort ginge unverschlüsselt durchs Netz", h.Domains[0]))
				return
			}
			if d := httpOnlyDomain(h.Domains, settings.CertFiles); h.AccessListID == id && d != "" {
				writeErr(w, invalid("Benutzer gehen hier nicht: %s hat kein Zertifikat, das Passwort ginge unverschlüsselt durchs Netz", d))
				return
			}
		}
	}
	users := make([]authUser, 0, len(in.Users))
	for _, u := range in.Users {
		next := old[u.Username]
		next.Username = u.Username
		if u.Password != "" {
			hash, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
			if err != nil {
				writeErr(w, err)
				return
			}
			next.Hash = string(hash)
			// Ends existing sessions of this user. Random, not counted up: a user deleted and created
			// again under the same name (or a reused list ID) must not revive old sessions.
			next.Version = newSessionVersion()
		}
		users = append(users, next)
	}
	allow, _ := json.Marshal(in.Allow)
	deny, _ := json.Marshal(in.Deny)
	usersJSON, _ := json.Marshal(users)
	now := time.Now().Unix()
	// Reine IP-Listen stehen in der Caddy-Konfiguration, Caddy muss die Änderung also übernehmen.
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		if id == 0 {
			res, err := tx.Exec(`INSERT INTO access_lists(name,title,mode,allow,deny,session_hours,users,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
				in.Name, in.Title, in.Mode, string(allow), string(deny), in.SessionHours, string(usersJSON), now, now)
			if err != nil {
				return err
			}
			in.ID, err = res.LastInsertId()
			return err
		}
		_, err := tx.Exec(`UPDATE access_lists SET name=?,title=?,mode=?,allow=?,deny=?,session_hours=?,users=?,updated_at=? WHERE id=?`,
			in.Name, in.Title, in.Mode, string(allow), string(deny), in.SessionHours, string(usersJSON), now, id)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.publishAuth(); err != nil {
		writeErr(w, err)
		return
	}
	for i := range in.Users {
		in.Users[i].Password = ""
	}
	// Die internen Netze gelten auch für Streams und die automatische IP-Sperre.
	if in.IsInternal {
		a.resetGuard()
		if err := a.publishStreams(); err != nil {
			log.Printf("Zugriffslisten: %v", err)
		}
	}
	writeJSON(w, code, in)
}

func (a *App) handleCreateAccess(w http.ResponseWriter, r *http.Request, _ string) {
	a.saveAccessList(w, r, 0, http.StatusCreated)
}

func (a *App) handleUpdateAccess(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	a.saveAccessList(w, r, id, http.StatusOK)
}

func (a *App) handleDeleteAccess(w http.ResponseWriter, r *http.Request, _ string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Ungültige ID")
		return
	}
	var isInternal bool
	if err := a.db.sql.QueryRow(`SELECT is_internal FROM access_lists WHERE id=?`, id).Scan(&isInternal); err != nil {
		writeErr(w, err)
		return
	}
	if isInternal {
		writeError(w, http.StatusBadRequest, "Die Liste „Intern“ legt deine internen Netze fest und kann nicht gelöscht werden")
		return
	}
	hosts, err := a.db.ListHosts(a.db.sql)
	if err != nil {
		writeErr(w, err)
		return
	}
	used := []string{}
	for _, h := range hosts {
		if h.AccessListID == id {
			used = append(used, h.Domains[0])
		}
	}
	if len(used) > 0 {
		writeError(w, http.StatusBadRequest, "Die Liste wird noch verwendet von: "+strings.Join(used, ", "))
		return
	}
	err = a.applyChange(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM access_lists WHERE id=?`, id)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.publishAuth(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// publishAuth legt die Listen für den Anmeldedienst ab. Atomar, er sieht nie eine halbe Datei.
func (a *App) publishAuth() error {
	lists, _, err := a.db.loadAccessRows(a.db.sql)
	if err != nil {
		return err
	}
	pages, err := a.db.loadErrorPages(a.db.sql)
	if err != nil {
		return err
	}
	forbidden := ""
	if pages.Enabled {
		forbidden = strings.ReplaceAll(renderErrorPage(pages.Pages[errGroupForbidden], false, "Fehler "+errorCodeToken), errorCodeToken, "403")
	}
	raw, err := json.Marshal(authConfig{Lists: lists, ForbiddenHTML: forbidden})
	if err != nil {
		return err
	}
	path := filepath.Join(a.cfg.DataDir, authDirName, authConfigName)
	if old, err := os.ReadFile(path); err == nil && string(old) == string(raw) {
		return nil
	}
	return writeFileAtomic(path, raw, 0o600)
}

// migrateHostAccess ersetzt einmalig die alte Einstellung "Erreichbarkeit" durch Zugriffslisten und legt
// die Liste "Intern" an. Die alten Spalten bleiben unberührt, damit ein Rückfall auf die Vorversion geht.
// Wer vorher eingeschränkt war, bleibt es: Hatte ein Host schon eine Liste, gelten beide Bedingungen.
func migrateHostAccess(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	done, err := getSetting(tx, "host_access_migrated")
	if err != nil || done != "" {
		return err
	}
	now := time.Now().Unix()
	create := func(name, mode, allow, deny, users string, hours int, useInternal bool) (int64, error) {
		res, err := tx.Exec(`INSERT INTO access_lists(name,title,mode,allow,deny,session_hours,users,use_internal,created_at,updated_at) VALUES(?,'',?,?,?,?,?,?,?,?)`,
			name, mode, allow, deny, hours, users, useInternal, now, now)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	internalID, err := create("Intern", authModeAll, "[]", "[]", "[]", defaultListHours, true)
	if err != nil {
		return err
	}
	type oldHost struct {
		id, list    int64
		domains     string
		mode, allow string
	}
	rows, err := tx.Query(`SELECT id,access_list_id,domains,access_mode,ip_allow FROM hosts WHERE access_mode<>'public'`)
	if err != nil {
		return err
	}
	var hosts []oldHost
	for rows.Next() {
		var h oldHost
		if err := rows.Scan(&h.id, &h.list, &h.domains, &h.mode, &h.allow); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range hosts {
		var domains []string
		if err := json.Unmarshal([]byte(h.domains), &domains); err != nil || len(domains) == 0 {
			return errors.New("Host ohne Domain")
		}
		allow, useInternal, target := h.allow, false, int64(0)
		if h.mode == accessInternal {
			allow, useInternal, target = "[]", true, internalID
		}
		if h.list != 0 {
			var name, deny, users string
			var hours int
			if err := tx.QueryRow(`SELECT name,deny,users,session_hours FROM access_lists WHERE id=?`, h.list).Scan(&name, &deny, &users, &hours); err != nil {
				return err
			}
			if target, err = create(name+" und "+domains[0], authModeAll, allow, deny, users, hours, useInternal); err != nil {
				return err
			}
		} else if target == 0 {
			if target, err = create("IP-Regeln "+domains[0], authModeAll, allow, "[]", "[]", defaultListHours, false); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE hosts SET access_list_id=? WHERE id=?`, target, h.id); err != nil {
			return err
		}
	}
	if err := setSetting(tx, "host_access_migrated", "1"); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateHostPasswords ersetzt einmalig den einfachen Passwortschutz der Hosts durch Zugriffslisten.
// Beide nutzen bcrypt, das Passwort bleibt also gültig. Niemand wird dadurch ungeschützt.
func migrateHostPasswords(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	done, err := getSetting(tx, "host_passwords_migrated")
	if err != nil || done != "" {
		return err
	}
	type oldHost struct {
		id, list            int64
		domains, user, hash string
	}
	rows, err := tx.Query(`SELECT id,access_list_id,domains,basic_user,basic_hash FROM hosts WHERE basic_user<>'' AND basic_hash<>''`)
	if err != nil {
		return err
	}
	var hosts []oldHost
	for rows.Next() {
		var h oldHost
		if err := rows.Scan(&h.id, &h.list, &h.domains, &h.user, &h.hash); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, h := range hosts {
		var domains []string
		if err := json.Unmarshal([]byte(h.domains), &domains); err != nil || len(domains) == 0 {
			return errors.New("Host ohne Domain")
		}
		users, _ := json.Marshal([]authUser{{Username: h.user, Hash: h.hash, Version: 1}})
		allow, deny, useInternal := "[]", "[]", false
		// War der Host auch auf bestimmte Adressen beschränkt, gelten beide Bedingungen weiter.
		if h.list != 0 {
			if err := tx.QueryRow(`SELECT allow,deny,use_internal FROM access_lists WHERE id=?`, h.list).Scan(&allow, &deny, &useInternal); err != nil {
				return err
			}
		}
		res, err := tx.Exec(`INSERT INTO access_lists(name,title,mode,allow,deny,session_hours,users,use_internal,created_at,updated_at) VALUES(?,'',?,?,?,?,?,?,?,?)`,
			"Passwort "+domains[0], authModeAll, allow, deny, defaultListHours, string(users), useInternal, now, now)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		// Eine Anmeldung braucht HTTPS.
		if _, err := tx.Exec(`UPDATE hosts SET access_list_id=?, allow_http=0 WHERE id=?`, id, h.id); err != nil {
			return err
		}
	}
	if err := setSetting(tx, "host_passwords_migrated", "1"); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateInternalNetworks verschiebt die internen Netze aus den Einstellungen in die Liste "Intern".
// Listen, die sie bisher per Haken erlaubten, bekommen sie fest eingetragen, damit niemand ausgesperrt wird.
func migrateInternalNetworks(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	done, err := getSetting(tx, "internal_networks_migrated")
	if err != nil || done != "" {
		return err
	}
	ranges := defaultInternalRanges()
	if raw, err := getSetting(tx, "internal_ranges"); err != nil {
		return err
	} else if raw != "" {
		var saved []string
		if json.Unmarshal([]byte(raw), &saved) == nil && len(saved) > 0 {
			ranges = saved
		}
	}
	type row struct {
		id    int64
		allow string
	}
	rows, err := tx.Query(`SELECT id,allow FROM access_lists WHERE use_internal=1`)
	if err != nil {
		return err
	}
	var lists []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.allow); err != nil {
			rows.Close()
			return err
		}
		lists = append(lists, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range lists {
		var allow []string
		if err := json.Unmarshal([]byte(r.allow), &allow); err != nil {
			return err
		}
		merged, err := normalizeCIDRs(append(allow, ranges...))
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(merged)
		if _, err := tx.Exec(`UPDATE access_lists SET allow=?, use_internal=0 WHERE id=?`, string(raw), r.id); err != nil {
			return err
		}
	}
	var id int64
	err = tx.QueryRow(`SELECT id FROM access_lists WHERE name=? AND users='[]' ORDER BY id LIMIT 1`, internalListName).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		raw, _ := json.Marshal(ranges)
		now := time.Now().Unix()
		res, err := tx.Exec(`INSERT INTO access_lists(name,title,mode,allow,deny,session_hours,users,created_at,updated_at) VALUES(?,'',?,?,'[]',?,'[]',?,?)`,
			internalListName, authModeAll, string(raw), defaultListHours, now, now)
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if _, err := tx.Exec(`UPDATE access_lists SET is_internal=1, mode=?, deny='[]' WHERE id=?`, authModeAll, id); err != nil {
		return err
	}
	if err := setSetting(tx, "internal_networks_migrated", "1"); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *App) logPublishAuth() {
	if err := a.publishAuth(); err != nil {
		log.Printf("Zugriffslisten: %v", err)
	}
}

// newSessionVersion: random version for a user's sessions, below 2^53 so it stays exact in JSON.
func newSessionVersion() int {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return int(binary.BigEndian.Uint64(b[:])>>12) + 1
}
