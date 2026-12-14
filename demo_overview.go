package main

import "time"

func init() { demoLateSeeders = append(demoLateSeeders, seedDemoOverview) }

// seedDemoOverview füllte früher, was auf der Übersicht sonst leer blieb (WAF-Modi, Treffer, Sperren).
// Das liefern jetzt seedDemoWaf, seedDemoSecurity und der Generator der Zugriffe; der Schritt bleibt
// vorerst als leerer Schritt in der Liste.
func seedDemoOverview(*demoSeed) error { return nil }

func midnightOf(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}
