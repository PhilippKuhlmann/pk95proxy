package main

import (
	"fmt"
	"strconv"
	"time"
)

func init() { demoSeeders = append(demoSeeders, seedDemoViews) }

// seedDemoViews: Was die Seiten Aufrufe und Übersicht zusätzlich zeigen können: Zugriffe direkt auf
// die IP, ohne Host-Header und auf einen Namen ohne Host (eigene Gruppe in den Aufrufen, "unbekannt"
// in der Rangliste der Hosts) und eine Seitenzählung, die vor 12 Tagen begann (frühere Tage
// geschätzt, kursiv in der 30-Tage-Ansicht).
func seedDemoViews(s *demoSeed) error {
	if v, err := getSetting(s.app.db.sql, "page_tracking_since"); err != nil {
		return err
	} else if v == "" {
		since := midnightOf(s.now.Add(-12 * 24 * time.Hour)).Add(10 * time.Hour).UnixMilli()
		if err := setSetting(s.app.db.sql, "page_tracking_since", strconv.FormatInt(since, 10)); err != nil {
			return err
		}
	}
	others := []struct {
		host  string
		paths []string
	}{
		{"192.0.2.1", []string{"/", "/.env", "/wp-login.php", "/admin.php"}},
		{"", []string{"/", "/robots.txt"}},
		{"shop.example.com", []string{"/", "/login", "/cart"}},
	}
	r := s.rnd
	for d := 0; d < 30; d++ {
		for _, o := range others {
			for i := 0; i < 2+r.Intn(4); i++ {
				ts := s.now.Add(-time.Duration(d)*24*time.Hour - time.Duration(r.Int63n(int64(20*time.Hour))))
				path := o.paths[r.Intn(len(o.paths))]
				status := 404
				if o.host == "192.0.2.1" && path == "/" {
					status = 200
				}
				if err := s.exec(`INSERT INTO requests(ts,host,method,path,proto,status,bytes,bytes_in,duration_ms,ip,country,client,is_bot,ua,referer,is_page)
					VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
					ts.UnixMilli(), o.host, "GET", path, "HTTP/1.1", status, 300+r.Intn(900), 150, 1+r.Float64()*5,
					fmt.Sprintf("203.0.113.%d", 150+r.Intn(20)), []string{"US", "CN", "NL"}[r.Intn(3)], "Chrome",
					false, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36", "",
					status == 200 && path == "/"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
