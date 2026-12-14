package main

import (
	"strconv"
	"time"
)

func init() { demoSeeders = append(demoSeeders, seedDemoViews) }

// seedDemoViews: Die Seitenzählung begann vor 12 Tagen (frühere Tage geschätzt, kursiv in der
// 30-Tage-Ansicht). Die Zugriffe selbst, auch die direkt auf die IP oder ohne Host-Header, liefert
// der Generator der Zugriffe.
func seedDemoViews(s *demoSeed) error {
	v, err := getSetting(s.app.db.sql, "page_tracking_since")
	if err != nil || v != "" {
		return err
	}
	since := midnightOf(s.now.Add(-12 * 24 * time.Hour)).Add(10 * time.Hour).UnixMilli()
	return setSetting(s.app.db.sql, "page_tracking_since", strconv.FormatInt(since, 10))
}
