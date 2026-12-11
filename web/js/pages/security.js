/*
 * Seite Sicherheit wie in Core (app/Modules/Proxy/Security.php): Länderregeln, Blocklisten,
 * automatische IP-Sperre und Server-Kennung. Neu geladen wird alle 30 s, solange etwas
 * eingerichtet wird alle 2 s. Die Eingaben (Länderauswahl, Regeln) behalten ihren Stand dabei.
 */
document.addEventListener('alpine:init', () => {
    const REASONS = {
        scan: 'Scan', auth: 'Anmeldefehler', not_found: 'Nicht gefunden', unknown_hosts: 'Unbekannte Hosts',
        repeat: 'Wiederholung', waf: 'Web-Firewall', manual: 'Von Hand',
    };
    const THRESHOLDS = [
        { key: 'scan_hits', label: 'Scan-Pfade', hint: 'Etwa /.env oder /.git/config, auch bei Weiterleitungen auf das Login. Kein normaler Besucher ruft das auf.', min: 0, max: 100 },
        { key: 'auth_fails', label: 'Anmeldefehler', hint: 'Status 401 und 403, bei mindestens zwei Dritteln der Anfragen.', min: 0, max: 1000 },
        { key: 'not_found', label: 'Nicht gefundene Seiten', hint: 'Verschiedene Pfade mit 404, bei mindestens zwei Dritteln der Anfragen.', min: 0, max: 1000 },
        { key: 'repeat_hits', label: 'Wiederholungen', hint: 'Dieselbe Seite oder Anmeldung immer wieder, bei mindestens zwei Dritteln der Seitenaufrufe.', min: 0, max: 1000 },
        { key: 'unknown_hosts', label: 'Unbekannte Hostnamen', hint: 'Durchprobieren von Subdomains, die hier nicht eingerichtet sind.', min: 0, max: 100 },
        { key: 'waf_blocks', label: 'Von der Web-Firewall blockiert', hint: 'Anfragen, die die Web-Firewall eines Hosts im Modus „Blockieren“ abgewiesen hat. 0 = aus.', min: 0, max: 1000 },
        { key: 'window_minutes', label: 'Zeitfenster (Minuten)', hint: 'In dieser Zeit müssen die Werte erreicht werden.', min: 1, max: 120 },
        { key: 'ban_hours', label: 'Sperrdauer (Stunden)', hint: 'Für die erste Sperre einer Adresse.', min: 1, max: 8760 },
    ];
    const lines = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');
    const pad = (n) => String(n).padStart(2, '0');
    /** 08.11., 14:03 Uhr (Stand einer Blockliste) */
    const blStamp = (ts) => { const d = new Date(ts); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '., ' + pf.time(ts) + ' Uhr'; };
    const sameSet = (a, b) => a.length === b.length && a.every((c) => b.includes(c));

    Alpine.data('security', () => ({
        thresholds: THRESHOLDS,
        sec: null,
        loadError: '',
        // Länder: Auswahl je Modus und der übernommene Stand
        mode: 'block',
        picked: { block: [], allow: [] },
        saved: { mode: 'block', block: [], allow: [] },
        rows: [],
        traffic: {},
        hasTraffic: false,
        q: '',
        // Blocklisten
        lists: [],
        blData: null,
        blLoaded: false,
        blName: '',
        blUrl: '',
        // IP-Sperre
        guard: null,
        banIp: '',
        banHours: '24',
        scanMatches: null,
        scanning: false,
        hideServer: false,
        busyAction: false,
        timer: null,
        stopped: false,

        init() {
            this.loadCountries();
            this.load(true);
        },
        destroy() {
            this.stopped = true;
            clearTimeout(this.timer);
        },

        async load(first = false) {
            clearTimeout(this.timer);
            try {
                const [d, bl] = await Promise.all([pk95.api('/api/security'), pk95.api('/api/blocklists').catch((err) => {
                    if (err.status === 401) throw err;
                    return { lists: [], status: null, error: err.message };
                })]);
                this.sec = d;
                this.blData = bl;
                this.lists = (bl && bl.lists) || [];
                this.blLoaded = true;
                if (first) this.fill(d);
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            if (this.stopped) return;
            const fast = this.busy() || this.lists.some((l) => l.pending);
            this.timer = setTimeout(() => this.load(), fast ? 2000 : 30000);
        },

        /** Formularstand aus der ersten Antwort, wie mount() in Core. */
        fill(d) {
            this.saved = { mode: d.mode, block: d.blocked || [], allow: d.allowed || [] };
            this.mode = d.mode === 'allow' ? 'allow' : 'block';
            this.picked = { block: [...(d.blocked || [])], allow: [...(d.allowed || [])] };
            this.fillGuard(d.guard);
            this.hideServer = !!d.hide_server;
        },
        fillGuard(g) {
            const out = { enabled: !!g.enabled, notify: !!g.notify, exempt: (g.exempt || []).join('\n') };
            THRESHOLDS.forEach((t) => { out[t.key] = String(g[t.key] ?? 0); });
            this.guard = out;
        },

        // --- Länder ---------------------------------------------------

        /** Alle Länder der Weltkarte; mit Zugriffen in 7 Tagen zuerst, sie sind die wahrscheinlichsten Kandidaten. */
        async loadCountries() {
            let codes = [];
            try {
                const res = await fetch('/world.json', { credentials: 'same-origin' });
                const world = await res.json();
                codes = Object.keys(world.countries || {});
            } catch (err) {
                codes = [];
            }
            let traffic = {};
            try {
                const stats = await pk95.api('/api/stats' + pf.query({ range: '7d' }));
                (stats.countries || []).forEach((c) => { traffic[c.key] = Number(c.count) || 0; });
            } catch (err) {
                traffic = {};
            }
            this.traffic = traffic;
            this.hasTraffic = Object.keys(traffic).length > 0;
            const name = (c) => pf.country(c);
            codes.sort((a, b) => (traffic[b] || 0) - (traffic[a] || 0) || name(a).localeCompare(name(b), 'de'));
            this.rows = codes.map((c) => ({ c, n: name(c), f: pf.flag(c), t: traffic[c] ? pf.num(traffic[c]) : '' }));
        },
        match(r) {
            const q = this.q.trim().toLowerCase();
            return !q || r.n.toLowerCase().includes(q) || q.toUpperCase() === r.c;
        },
        current() {
            return this.picked[this.mode] || [];
        },
        sortedCurrent() {
            return [...this.current()].sort((a, b) => pf.country(a).localeCompare(pf.country(b), 'de'));
        },
        selected(code) {
            return this.current().includes(code);
        },
        pick(code, on) {
            const list = this.current().filter((c) => c !== code);
            if (on) list.push(code);
            this.picked[this.mode] = list;
        },
        unselect(code) {
            this.pick(code, false);
        },
        same() {
            return this.mode === this.saved.mode && sameSet(this.saved[this.mode] || [], this.current());
        },
        busy() {
            return !!(this.sec && (this.sec.queued || this.sec.running));
        },
        fw() {
            return this.sec && this.sec.firewall;
        },
        firewallText() {
            const f = this.fw();
            return 'Aktiv: ' + pf.plural(f.countries.length, 'Land', 'Länder') + ' ' + (f.mode === 'allow' ? 'freigegeben' : 'gesperrt')
                + ', ' + pf.num(f.networks) + ' Netzbereiche, seit ' + pf.stamp(f.applied_at);
        },
        /** Text der Rückfrage vor dem Übernehmen (Security::confirmText). */
        confirmText() {
            const next = this.current();
            const n = next.length;
            if (this.mode === 'allow') {
                let text = 'Nur noch ' + (n === 1 ? '1 Land erreicht' : n + ' Länder erreichen') + ' deine Dienste von außen.';
                text += next.includes('DE')
                    ? ' Im Urlaub oder über einen VPN-Dienst im Ausland kommst du dann nicht mehr an deine Dienste.'
                    : ' Deutschland ist nicht dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.';
                const excluded = Object.entries(this.traffic).reduce((sum, [code, count]) => (code !== 'LAN' && !next.includes(code) ? sum + count : sum), 0);
                if (excluded) text += ' In den letzten 7 Tagen kamen ' + pf.num(excluded) + ' Zugriffe aus anderen Ländern.';
                return text;
            }
            let text = n ? pf.plural(n, 'Land wird', 'Länder werden') + ' gesperrt.' : 'Die Sperre wird aufgehoben.';
            if (next.includes('DE')) text += ' Deutschland ist dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.';
            return text;
        },
        askCountries() {
            this.$store.confirm.ask({
                title: this.mode === 'allow' ? 'Freigabe übernehmen?' : 'Ländersperre übernehmen?',
                tone: 'blue',
                button: 'Übernehmen',
                text: this.confirmText(),
                ok: () => this.saveCountries(),
            });
        },
        async saveCountries() {
            const mode = this.mode;
            const countries = [...this.current()];
            try {
                await pk95.api('/api/security/countries', { method: 'PUT', body: { mode, countries } });
                this.saved = { ...this.saved, mode, [mode]: countries };
                pk95.notice('success', 'Regel wird geladen …');
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },

        // --- Blocklisten ----------------------------------------------

        blStatus() {
            return (this.blData && this.blData.status) || {};
        },
        blProblem() {
            return (this.blData && this.blData.error) || this.blStatus().error || '';
        },
        blAnyOn() {
            return this.lists.some((l) => l.enabled);
        },
        blOn(l) {
            return !!(l.enabled || l.included_by);
        },
        blLine(l) {
            if (l.error) {
                return l.fetched_at
                    ? 'Abruf gescheitert, die Fassung vom ' + blStamp(l.fetched_at) + ' bleibt aktiv: ' + l.error
                    : 'Abruf gescheitert: ' + l.error + '. Das Panel versucht es alle 30 Minuten erneut.';
            }
            if (l.pending) return 'Wird geladen …';
            if (l.fetched_at) return pf.num(l.count || 0) + ' Einträge, Stand ' + blStamp(l.fetched_at);
            return '';
        },
        toggleBlocklist(l) {
            const on = this.blOn(l);
            if (!on && l.warning) {
                this.$store.confirm.ask({
                    title: l.name + ' einschalten?', tone: 'blue', button: 'Einschalten', text: l.warning,
                    ok: () => this.setBlocklist(l, true),
                });
                return;
            }
            this.setBlocklist(l, !on);
        },
        async setBlocklist(l, enabled) {
            try {
                await pk95.api('/api/blocklists/' + encodeURIComponent(l.id), { method: 'PUT', body: { enabled } });
                pk95.notice('success', enabled ? 'Liste eingeschaltet.' : 'Liste ausgeschaltet.');
            } catch (err) {
                pf.fail(err);
            }
            await this.load();
        },
        async addBlocklist() {
            this.busyAction = true;
            try {
                const item = await pk95.api('/api/blocklists', { method: 'POST', body: { name: String(this.blName), url: String(this.blUrl).trim() } });
                pk95.notice('success', item.name + ' hinzugefügt.');
                this.blName = '';
                this.blUrl = '';
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busyAction = false;
            }
        },
        removeBlocklist(l) {
            this.$store.confirm.ask({
                title: 'Liste löschen?',
                button: 'Löschen',
                text: l.name + ' wird entfernt, die Adressen daraus sind danach nicht mehr gesperrt.',
                ok: async () => {
                    try {
                        await pk95.api('/api/blocklists/' + encodeURIComponent(l.id), { method: 'DELETE' });
                        pk95.notice('success', 'Gelöscht.');
                        await this.load();
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        // --- IP-Sperre ------------------------------------------------

        reasonText(r) {
            return REASONS[r] || r;
        },
        banStatus() {
            return (this.sec && this.sec.ban_status) || {};
        },
        guardText() {
            const d = this.sec;
            return d.guard.enabled
                ? 'Automatik aktiv, ' + pf.plural(d.bans_total, 'Adresse', 'Adressen') + ' gesperrt'
                : 'Automatik ausgeschaltet, ' + pf.plural(d.bans_total, 'Sperre', 'Sperren') + ' aktiv';
        },
        async addBan() {
            this.busyAction = true;
            try {
                const res = await pk95.api('/api/security/bans', { method: 'POST', body: { ip: String(this.banIp).trim(), hours: parseInt(this.banHours, 10) || 0 } });
                pk95.notice('success', res.ip + ' gesperrt.');
                this.banIp = '';
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busyAction = false;
            }
        },
        askUnban(b, exempt) {
            this.$store.confirm.ask(exempt
                ? { title: 'Nie mehr sperren?', tone: 'blue', button: 'Nie mehr sperren', text: b.ip + ' wird entsperrt und kommt auf die Liste „Nie sperren“.', ok: () => this.removeBan(b.ip, true) }
                : { title: 'Sperre aufheben?', tone: 'blue', button: 'Aufheben', text: b.ip + ' wird entsperrt. Macht die Adresse weiter, wird sie erneut gesperrt.', ok: () => this.removeBan(b.ip, false) });
        },
        async removeBan(ip, exempt) {
            try {
                await pk95.api('/api/security/bans' + pf.query({ ip, exempt: exempt ? '1' : '' }), { method: 'DELETE' });
                pk95.notice('success', ip + ' entsperrt.');
                if (exempt && this.guard) this.guard.exempt = (this.guard.exempt + '\n' + ip).trim();
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },
        async saveGuard() {
            const g = this.guard;
            const body = { enabled: !!g.enabled, notify: !!g.notify, exempt: lines(g.exempt) };
            THRESHOLDS.forEach((t) => { body[t.key] = parseInt(g[t.key], 10) || 0; });
            this.busyAction = true;
            try {
                const saved = await pk95.api('/api/security/guard', { method: 'PUT', body });
                this.fillGuard(saved);
                pk95.notice('success', 'Gespeichert.');
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busyAction = false;
            }
        },
        /** Probelauf mit den gespeicherten Regeln; mit apply werden die Treffer gleich gesperrt. */
        async scan(apply) {
            this.scanning = true;
            try {
                const res = await pk95.api('/api/security/guard/scan', { method: 'POST', body: { apply } });
                if (apply) {
                    pk95.notice('success', pf.plural(Number(res.added) || 0, 'Adresse', 'Adressen') + ' gesperrt.');
                    this.scanMatches = null;
                    await this.load();
                } else {
                    this.scanMatches = res.matches || [];
                }
            } catch (err) {
                pf.fail(err);
            } finally {
                this.scanning = false;
            }
        },

        // --- Server-Kennung -------------------------------------------

        async saveHideServer() {
            try {
                await pk95.api('/api/security/hide-server', { method: 'PUT', body: { enabled: !!this.hideServer } });
                pk95.notice('success', 'In Caddy übernommen.');
            } catch (err) {
                this.hideServer = !this.hideServer;
                pf.fail(err);
            }
        },
    }));
});
