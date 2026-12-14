package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func init() {
	demoSeeders = append(demoSeeders, seedDemoWaf)
}

// demoWafCentral: die zentralen Einstellungen der Web-Firewall wie im Demo von PK95 Core (central()).
func demoWafCentral() WafTuning {
	return WafTuning{Paranoia: 1, DetectionParanoia: intp(2), AnomalyThreshold: 5, BodyLimitKB: 2048,
		DisabledGroups: []string{"java", "ruby", "windows", "internet-explorer"}}
}

// demoWafExclusion: eine Ausnahme mit fester id; created ist ihr Alter.
type demoWafExclusion struct {
	id     int64
	hostID int64 // 0: zentral
	WafExclusion
	created time.Duration
}

// seedDemoWaf: Regelwerk im Demo-Verzeichnis, zentrale Einstellungen samt Ausnahmen, und je Reverse
// Proxy Modus, Übernahme der zentralen Einstellungen, Profile, Ausnahmen und eigene Umgehung, wie
// hostWaf() in PK95 Core. Treffer liefert der Generator der Zugriffe.
func seedDemoWaf(s *demoSeed) error {
	dir := s.app.wafDir()
	// Versionen wie im Demo von PK95 Core (Coraza v2.6.2, CRS 4.25.0).
	if err := os.WriteFile(filepath.Join(dir, "versions.json"), []byte(`{"caddy":"v2.11.4","coraza":"v2.6.2","crs":"4.25.0"}`+"\n"), 0o640); err != nil {
		return err
	}
	// Ohne die Dateien der Profile meldet der Status „Im Regelwerk fehlt“.
	for _, p := range wafProfiles {
		file := wafPluginFile(dir, p.ID, "config")
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte("# Demo\n"), 0o640); err != nil {
			return err
		}
	}

	if _, err := s.call("PUT", "/api/waf/settings", map[string]any{
		"use_internal_networks": true, "bypass_cidrs": []string{"10.8.0.0/24"}, "new_host_mode": wafModeDetect,
		"central": demoWafCentral(),
	}); err != nil {
		return err
	}

	day := 24 * time.Hour
	for _, h := range demoHosts {
		if h.kind != kindProxy {
			continue
		}
		cfg := WafConfig{Mode: h.waf, WafTuning: demoWafCentral(), Profiles: []string{}, BypassCIDRs: []string{}, Inherit: h.wafInherit}
		switch h.id {
		case 1:
			cfg.Profiles = []string{"nextcloud"}
		case 3:
			// Gitea behält eigene Werte: Methoden für die API, größere Bodies für Pushes.
			cfg.WafTuning = WafTuning{Paranoia: 1, DetectionParanoia: intp(1), AnomalyThreshold: 7, BodyLimitKB: 8192,
				DisabledGroups: []string{"java", "ruby", "windows", "internet-explorer", "php"},
				Limits:         WafLimits{AllowedMethods: []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}}}
		case 7:
			cfg.BypassCIDRs = []string{"192.168.10.60/32"}
		}
		body := map[string]any{"mode": cfg.Mode, "inherit": cfg.Inherit, "profiles": cfg.Profiles, "bypass_cidrs": cfg.BypassCIDRs,
			"paranoia": cfg.Paranoia, "detection_paranoia": cfg.DetectionParanoia, "anomaly_threshold": cfg.AnomalyThreshold,
			"body_limit_kb": cfg.BodyLimitKB, "disabled_groups": cfg.DisabledGroups, "limits": cfg.Limits}
		if _, err := s.call("PUT", "/api/hosts/"+strconv.FormatInt(s.hostIDs[h.domain], 10)+"/waf", body); err != nil {
			return err
		}
	}

	// Ausnahmen über die API (prüft sie), danach ids und Alter wie in PK95 Core. Die Reihenfolge hält
	// die vergebenen ids frei von Überschneidungen.
	created := func(hostID int64) time.Duration { return time.Duration(demoHosts[hostID-1].createdDays-2) * day }
	for _, e := range []demoWafExclusion{
		{1, 0, WafExclusion{RuleID: 920350, Comment: "Monitoring ruft per IP-Adresse auf"}, 26 * day},
		{2, 0, WafExclusion{RuleID: 942100, PathPrefix: "/api/documents/", Comment: "Volltextsuche in Paperless", Target: "ARGS:query"}, 23 * day},
		{31, 1, WafExclusion{RuleID: 920420, PathPrefix: "/apps/richdocuments/", Comment: "Collabora sendet eigenen Content-Type"}, created(1)},
		{11, 3, WafExclusion{RuleID: 941160, PathPrefix: "/muster/", Comment: "Markdown-Editor sendet HTML", Target: "ARGS_POST:content"}, created(3)},
		{21, 4, WafExclusion{RuleID: 941100, PathPrefix: "/ajax/page/", Comment: "BookStack-Editor speichert HTML", Target: "ARGS:html"}, created(4)},
	} {
		path := "/api/waf/settings/exceptions"
		if e.hostID != 0 {
			path = fmt.Sprintf("/api/hosts/%d/waf/exceptions", s.hostIDs[demoHosts[e.hostID-1].domain])
		}
		id, err := s.post(path, e.WafExclusion)
		if err != nil {
			return err
		}
		if err := s.exec(`UPDATE waf_exclusions SET id=?, created_at=? WHERE id=?`, e.id, s.ms(e.created), id); err != nil {
			return err
		}
	}
	return nil
}
