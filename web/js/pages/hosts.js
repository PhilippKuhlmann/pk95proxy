/*
 * Seite Hosts wie in Core (app/Modules/Proxy/Hosts.php, Waf.php, Daily.php): Liste mit Zertifikat,
 * Ziel-Zustand und Aufrufen der letzten 7 Tage, alle 20 s neu; Reiter nach Art und Suche (in der
 * Adresse als ?kind= und ?q=); Formular-Dialog mit Web-Firewall; Schalter, Wartung und Löschen.
 */
document.addEventListener('alpine:init', () => {
    const KINDS = { proxy: 'Reverse Proxy', redirect: 'Weiterleitung', dead: '404-Host', status: 'Statusseite' };
    const KIND_HINTS = {
        proxy: 'Leitet die Domain an einen Dienst in deinem Netz weiter.',
        redirect: 'Schickt Besucher der Domain zu einer anderen Adresse.',
        dead: 'Belegt die Domain mit gültigem Zertifikat und antwortet immer mit 404.',
        status: 'Zeigt öffentlich, welche deiner Dienste laufen.',
    };
    const EMPTY = {
        '': ['Noch keine Hosts', 'Ein Host leitet eine Domain an einen Dienst in deinem Netz weiter. Lege ihn zunächst deaktiviert an und schalte ihn ein, wenn Port 80 und 443 auf diesen Server zeigen.'],
        proxy: ['Noch keine Reverse Proxys', 'Ein Reverse Proxy leitet eine Domain an einen Dienst in deinem Netz weiter.'],
        redirect: ['Noch keine Weiterleitungen', 'Eine Weiterleitung schickt Besucher einer Domain zu einer anderen Adresse, zum Beispiel von einer alten auf eine neue Domain.'],
        dead: ['Noch keine 404-Hosts', 'Ein 404-Host belegt eine Domain mit gültigem Zertifikat und antwortet immer mit „Nicht gefunden“. Das hilft bei Domains, die du besitzt, aber nicht nutzt.'],
        status: ['Noch keine Statusseiten', 'Eine Statusseite zeigt Besuchern öffentlich, welche deiner Dienste laufen. Sie enthält nur Domains und Zustände, keine internen Adressen.'],
    };
    const REDIRECT_CODES = [['302', '302: vorübergehend'], ['301', '301: dauerhaft'], ['307', '307: vorübergehend, Methode bleibt'], ['308', '308: dauerhaft, Methode bleibt']];
    const SEC_HEADERS = [['off', 'Aus'], ['basic', 'Standard: sicher für fast alle Anwendungen'], ['strict', 'Streng: auch gegen Einbetten, ohne Kamera und Standort']];
    // Felder von HostInput (das Panel weist unbekannte Felder ab).
    const FIELDS = ['access_list_id', 'tls_min', 'tls_bsi', 'allow_http', 'block_exploits', 'maintenance', 'maintenance_bypass',
        'maintenance_text', 'kind', 'redirect_url', 'redirect_code', 'redirect_keep_path', 'status_title', 'status_hosts',
        'domains', 'scheme', 'upstream_host', 'upstream_port', 'skip_verify', 'upstream_host_header', 'hsts',
        'security_headers', 'enabled', 'notes'];

    // Web-Firewall wie Waf.php
    const WAF_MODES = { off: 'Aus', detect: 'Nur erkennen', block: 'Blockieren' };
    const WAF_MODE_HINTS = {
        off: 'Keine Prüfung.',
        detect: 'Prüft jede Anfrage und protokolliert Treffer, lässt aber alles durch. Gut zum Einstieg.',
        block: 'Weist Anfragen ab, deren Punktzahl die Schwelle erreicht (403).',
    };
    const PARANOIA = [['1', 'Stufe 1: Standard, kaum Fehlalarme'], ['2', 'Stufe 2: streng, gelegentlich Fehlalarme'],
        ['3', 'Stufe 3: sehr streng, Ausnahmen nötig'], ['4', 'Stufe 4: maximal, viele Fehlalarme']];
    const { tuningForm, tuningPayload } = pf.waf;
    const fieldErrors = pf.fieldErrors;
    const METHODS = pf.waf.METHODS;
    const LIMIT_NUMBERS = pf.waf.LIMIT_NUMBERS;
    const WAF_DEFAULTS = { mode: 'detect', paranoia: 1, anomaly_threshold: 5, body_limit_kb: 1024, profiles: [] };

    const splitDomains = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');
    // Wie qualifiesForPublicCert in caddy.go: Für diese Namen gibt es kein Zertifikat von Let's Encrypt.
    const INTERNAL_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];
    const isInternal = (d) => INTERNAL_SUFFIXES.some((s) => d.toLowerCase().endsWith(s));
    const lines = pf.lines;
    const strs = (a) => (Array.isArray(a) ? a.map(String) : []);
    const dayLabel = (day) => day.slice(8, 10) + '.' + day.slice(5, 7) + '.';

    /** Host → Formular (Texte für die Felder), wie Hosts::toForm. */
    function toForm(h, kind) {
        h = h || {
            kind: kind, redirect_url: '', redirect_code: 302, redirect_keep_path: true, status_title: '', status_hosts: [],
            maintenance: false, maintenance_bypass: false, maintenance_text: '', tls_min: '1.2', tls_bsi: false, allow_http: false,
            access_list_id: 0, domains: [], scheme: 'http', upstream_host: '', upstream_port: '', skip_verify: false,
            upstream_host_header: false, hsts: false, security_headers: 'basic', block_exploits: false, enabled: false, notes: '',
        };
        return {
            kind: h.kind, domains: (h.domains || []).join('\n'), scheme: h.scheme || 'http',
            upstream_host: String(h.upstream_host || ''), upstream_port: h.upstream_port ? String(h.upstream_port) : '',
            skip_verify: !!h.skip_verify, upstream_host_header: !!h.upstream_host_header, force_https: !h.allow_http,
            hsts: !!h.hsts, tls_min: h.tls_min || '1.2', tls_bsi: !!h.tls_bsi, security_headers: h.security_headers || 'basic',
            access_list_id: String(h.access_list_id || 0), block_exploits: !!h.block_exploits,
            redirect_url: String(h.redirect_url || ''), redirect_code: String(h.redirect_code || 302), redirect_keep_path: !!h.redirect_keep_path,
            status_title: String(h.status_title || ''), status_hosts: strs(h.status_hosts),
            maintenance: !!h.maintenance, maintenance_bypass: !!h.maintenance_bypass, maintenance_text: String(h.maintenance_text || ''),
            enabled: !!h.enabled, notes: String(h.notes || ''),
        };
    }

    /** Formular → HostInput, mit denselben Regeln wie Hosts::payload. */
    function payload(f) {
        const https = f.scheme === 'https';
        const force = !!f.force_https;
        return {
            domains: splitDomains(f.domains), scheme: https ? 'https' : 'http',
            upstream_host: String(f.upstream_host || '').trim(), upstream_port: parseInt(f.upstream_port, 10) || 0,
            skip_verify: https && !!f.skip_verify, upstream_host_header: !!f.upstream_host_header,
            hsts: force && !!f.hsts, tls_min: f.tls_min === '1.3' ? '1.3' : '1.2', tls_bsi: !!f.tls_bsi, allow_http: !force,
            block_exploits: !!f.block_exploits,
            security_headers: ['off', 'basic', 'strict'].includes(f.security_headers) ? f.security_headers : 'basic',
            enabled: !!f.enabled, notes: String(f.notes || ''),
            access_list_id: f.kind === 'redirect' || f.kind === 'dead' ? 0 : (parseInt(f.access_list_id, 10) || 0),
            kind: f.kind, redirect_url: String(f.redirect_url || '').trim(), redirect_code: parseInt(f.redirect_code, 10) || 302,
            redirect_keep_path: !!f.redirect_keep_path, status_title: String(f.status_title || ''),
            status_hosts: (f.status_hosts || []).map((v) => parseInt(v, 10)).filter((v) => v > 0),
            maintenance: !!f.maintenance, maintenance_bypass: !!f.maintenance_bypass, maintenance_text: String(f.maintenance_text || ''),
        };
    }


    function wafToForm(w) {
        w = Object.assign({}, WAF_DEFAULTS, w || {});
        return Object.assign({
            mode: WAF_MODES[w.mode] ? w.mode : 'detect',
            profiles: strs(w.profiles),
            bypass_cidrs: (w.bypass_cidrs || []).join('\n'),
        }, tuningForm(w, w.defaults || {}));
    }



    /** Körper für PUT /api/hosts/{id}/waf (Teil-Update, nie exceptions), wie Waf::payload mit v19. */
    function wafPayload(f, defaults, inherit) {
        const body = { mode: f.mode || 'detect', profiles: strs(f.profiles), bypass_cidrs: lines(f.bypass_cidrs), inherit };
        return inherit ? body : Object.assign(body, tuningPayload(f, defaults));
    }


    Alpine.data('hosts', () => ({
        kinds: KINDS,
        kindHints: KIND_HINTS,
        kindTabs: [['', 'Alle'], ...Object.entries(KINDS)],
        empty: EMPTY,
        redirectCodes: REDIRECT_CODES,
        secHeaders: SEC_HEADERS,
        wafModes: WAF_MODES,
        wafModeHints: WAF_MODE_HINTS,
        paranoia: PARANOIA,
        methods: METHODS,
        limitNumbers: LIMIT_NUMBERS,
        groupKinds: [['technology', 'Technik'], ['attack', 'Angriffsart']],
        dailyNote: 'Seitenaufrufe ohne Bots',

        hosts: [],
        lists: [],
        checks: {},
        cells: {},
        wafErrors: {},
        wafStatus: null,
        loaded: false,
        loadError: '',
        kindFilter: '',
        q: '',
        timer: null,

        open: false,
        editing: null,
        busy: false,
        form: {},
        wafOn: false,
        waf: {},
        wafExceptions: [],
        wafError: '',
        wafProfiles: [],
        wafGroups: [],
        wafDefaults: null,
        wafSuggested: {},
        wafInherit: true,
        wafEffective: {},
        wafCentralDefaults: null,
        wafAdvanced: false,
        wafFieldErrors: {},

        init() {
            const params = new URLSearchParams(location.search);
            this.kindFilter = KINDS[params.get('kind')] ? params.get('kind') : '';
            this.q = params.get('q') || '';
            this.$watch('kindFilter', () => this.syncUrl());
            this.$watch('q', () => this.syncUrl());
            this.load();
            this.timer = setInterval(() => this.load(), 20000);
        },
        destroy() {
            clearInterval(this.timer);
        },

        syncUrl() {
            const url = new URL(location.href);
            ['kind', 'q'].forEach((k) => url.searchParams.delete(k));
            if (this.kindFilter) url.searchParams.set('kind', this.kindFilter);
            if (this.q.trim() !== '') url.searchParams.set('q', this.q);
            history.replaceState(null, '', url.pathname + url.search);
        },

        async load() {
            try {
                const [hosts, lists, checks, daily, status] = await Promise.all([
                    pk95.api('/api/hosts'),
                    pk95.api('/api/access-lists').catch(() => []),
                    pk95.api('/api/hosts/checks').catch(() => []),
                    pk95.api('/api/hosts/daily' + pf.query({ days: 7, hide_bots: 1 })).catch(() => null),
                    pk95.api('/api/waf/status').catch(() => null),
                ]);
                this.hosts = Array.isArray(hosts) ? hosts : [];
                this.lists = Array.isArray(lists) ? lists : [];
                this.checks = {};
                (Array.isArray(checks) ? checks : []).forEach((c) => { this.checks[c.host_id] = c; });
                // Ein Caddy ohne WAF-Modul: keine Web-Firewall, wie Waf::status.
                this.wafStatus = status && status.module !== false ? status : null;
                this.wafErrors = {};
                ((this.wafStatus && this.wafStatus.hosts) || []).forEach((h) => {
                    const e = String(h.error || '').trim();
                    if (e) this.wafErrors[h.host_id] = e;
                });
                this.cells = this.dailyCells(daily);
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            this.loaded = true;
        },

        /** Interne Domains im Formular: Sie laufen ohne eigenes Zertifikat nur über HTTP. */
        internalDomains() {
            return splitDomains(this.form && this.form.domains).filter(isInternal);
        },

        // --- Liste -----------------------------------------------------------------------

        listNames() {
            const out = {};
            this.lists.forEach((l) => { out[l.id] = l.name; });
            return out;
        },
        searching() {
            return this.q.trim() !== '';
        },
        /** Passt der Host zur Suche (jedes Wort irgendwo)? Wie Hosts::matches. */
        matches(h, names) {
            const words = this.q.trim().toLowerCase().split(/\s+/).filter((w) => w !== '');
            if (!words.length) return true;
            let target = String(h.upstream_host || '');
            if (target !== '' && h.upstream_port) target += ':' + h.upstream_port;
            const hay = [
                (h.domains || []).join('\n'), target, target !== '' ? (h.scheme || 'http') + '://' + target : '',
                h.redirect_url || '', h.status_title || '', h.notes || '', names[h.access_list_id || 0] || '',
            ].filter((v) => v).join('\n').toLowerCase();
            return words.every((w) => hay.includes(w));
        },
        found() {
            const names = this.listNames();
            return this.searching() ? this.hosts.filter((h) => this.matches(h, names)) : this.hosts;
        },
        shown() {
            const found = this.found();
            return this.kindFilter === '' ? found : found.filter((h) => h.kind === this.kindFilter);
        },
        count(kind) {
            const found = this.found();
            return kind === '' ? found.length : found.filter((h) => h.kind === kind).length;
        },
        filter(kind) {
            this.kindFilter = KINDS[kind] ? kind : '';
        },
        /** Domain in Teile, die Suchwörter markiert (Hosts::highlight). */
        highlight(text) {
            const words = this.q.trim().split(/\s+/).filter((w) => w !== '');
            if (!words.length) return [{ t: text, m: false }];
            const re = new RegExp('(' + words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'iu');
            return text.split(re).map((t, i) => ({ t, m: i % 2 === 1 })).filter((p) => p.t !== '');
        },
        /** Adresse zum Öffnen, keine für Wildcards (Hosts::openUrl). */
        openUrl(domain) {
            domain = String(domain || '').trim();
            return domain === '' || domain.includes('*') ? null : 'https://' + domain;
        },
        target(x) {
            const host = String(x.upstream_host).includes(':') ? '[' + x.upstream_host + ']' : x.upstream_host;
            return x.scheme + '://' + host + ':' + x.upstream_port;
        },
        check(x) {
            return this.checks[x.id] || {};
        },
        known(x) {
            return !!(x.enabled && this.checks[x.id] && this.checks[x.id].upstream_known);
        },
        daysLeft(notAfter) {
            return Math.floor((notAfter - Date.now() / 1000) / 86400);
        },
        certPrefix(x, d) {
            return (this.checks[x.id].domains || []).length > 1 ? d.domain + ': ' : '';
        },
        protect(x) {
            const out = [];
            if (x.access_list_id) out.push(this.listNames()[x.access_list_id] || 'Zugriffsliste');
            if (x.block_exploits && x.kind === 'proxy') out.push('Angriffsfilter');
            if (x.hsts) out.push('HSTS');
            if (x.tls_min === '1.3') out.push('TLS 1.3');
            if (x.tls_bsi) out.push('BSI');
            if (x.allow_http) out.push('HTTP erlaubt');
            return out.join(', ');
        },
        proxies() {
            return this.hosts.filter((h) => h.kind === 'proxy');
        },
        listHasUsers(id) {
            return this.lists.some((l) => String(l.id) === String(id) && (l.users || []).length > 0);
        },

        /** Aufrufe pro Tag je Host (Daily::forDomains, partials/daily-cell), summiert über die Domains. */
        dailyCells(daily) {
            const out = {};
            if (!daily || !Array.isArray(daily.days) || !daily.days.length) return out;
            const byHost = {};
            (daily.hosts || []).forEach((h) => {
                const series = {};
                (h.series || []).forEach((p) => { series[p.date] = p; });
                byHost[String(h.host || '').trim()] = series;
            });
            const days = [...daily.days].sort();
            this.hosts.forEach((x) => {
                const series = days.map((day) => {
                    const p = { pages: 0, visitors: 0, requests: 0, estimated: false };
                    (x.domains || []).forEach((d) => {
                        const v = (byHost[d] || {})[day];
                        if (!v) return;
                        p.pages += v.pages || 0;
                        p.visitors += v.visitors || 0;
                        p.requests += v.requests || 0;
                        p.estimated = p.estimated || !!v.estimated;
                    });
                    return { day, p };
                });
                const max = Math.max(1, ...series.map((s) => s.p.pages));
                out[x.id] = {
                    today: series[series.length - 1].p,
                    total: { pages: series.reduce((n, s) => n + s.p.pages, 0) },
                    spoken: series.map((s) => dayLabel(s.day) + ' ' + pf.num(s.p.pages)).join(', '),
                    bars: series.map((s) => ({
                        day: s.day,
                        tip: dayLabel(s.day) + ': ' + pf.num(s.p.pages) + ' Seitenaufrufe, ' + pf.num(s.p.visitors) + ' Besucher, '
                            + pf.num(s.p.requests) + ' Zugriffe' + (s.p.estimated ? '\nGeschätzt, vor Einführung der Seitenzählung' : ''),
                        cls: (s.p.pages > 0 ? 'bg-cerulean-500' : 'bg-gray-200 dark:bg-gray-700') + (s.p.estimated ? ' opacity-50' : ''),
                        height: (s.p.pages > 0 ? Math.max(12, Math.round(100 * s.p.pages / max)) : 8) + '%',
                    })),
                };
            });
            return out;
        },

        // --- Aktionen in der Liste ---------------------------------------------------------

        /** PUT eines Hosts mit einzelnen geänderten Feldern (das Panel erwartet den ganzen Host). */
        async put(x, changes) {
            const body = {};
            FIELDS.forEach((k) => { body[k] = x[k]; });
            Object.assign(body, changes);
            await pk95.api('/api/hosts/' + x.id, { method: 'PUT', body });
        },
        async toggle(x) {
            const enabled = !x.enabled;
            try {
                await this.put(x, { enabled });
                pk95.notice('success', x.domains[0] + (enabled ? ' ist aktiv.' : ' ist deaktiviert.'));
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },
        async maintenance(x) {
            const on = !x.maintenance;
            try {
                await this.put(x, { maintenance: on });
                pk95.notice('success', on ? x.domains[0] + ' zeigt jetzt die Wartungsseite.' : 'Wartung von ' + x.domains[0] + ' beendet.');
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },
        remove(x) {
            this.$store.confirm.ask({
                title: x.domains[0] + ' löschen?',
                text: 'Die Domain ist danach sofort nicht mehr erreichbar. Bisherige Zugriffsdaten bleiben erhalten.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/hosts/' + x.id, { method: 'DELETE' });
                        pk95.notice('success', (x.domains[0] || 'Host') + ' wurde gelöscht.');
                        if (this.editing === x.id) {
                            this.open = false;
                            this.editing = null;
                        }
                        await this.load();
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        // --- Formular -------------------------------------------------------------------

        async create() {
            this.form = toForm(null, this.kindFilter || 'proxy');
            await this.loadWaf(null);
            this.editing = 'new';
            this.open = true;
        },
        async edit(x) {
            this.form = toForm(x);
            await this.loadWaf(x);
            this.editing = x.id;
            this.open = true;
        },

        /** Zustand der Web-Firewall fürs Formular, wie Hosts::loadWaf (Proxy ab 1.9.0). */
        async loadWaf(host) {
            this.waf = wafToForm({});
            this.wafExceptions = [];
            this.wafError = '';
            this.wafProfiles = [];
            this.wafGroups = [];
            this.wafDefaults = null;
            this.wafSuggested = {};
            this.wafInherit = true;
            this.wafEffective = tuningForm({}, {});
            this.wafCentralDefaults = null;
            this.wafAdvanced = false;
            this.wafFieldErrors = {};
            this.wafOn = this.wafStatus !== null && (host === null || 'waf_mode' in host);
            if (!this.wafOn) return;
            try {
                const [profiles, groups, settings] = await Promise.all([
                    pk95.api('/api/waf/profiles').catch(() => []),
                    pk95.api('/api/waf/groups').catch(() => []),
                    pk95.api('/api/waf/settings').catch(() => null),
                ]);
                this.wafProfiles = Array.isArray(profiles) ? profiles : [];
                this.wafGroups = Array.isArray(groups) ? groups : [];
                if (settings) {
                    this.wafCentralDefaults = settings.defaults || {};
                    this.wafSuggested = settings.suggested || {};
                    this.wafEffective = tuningForm(settings.central || {}, this.wafCentralDefaults);
                    // Ein neuer Host beginnt im Modus der zentralen Einstellungen.
                    if (host === null && WAF_MODES[settings.new_host_mode]) this.waf.mode = settings.new_host_mode;
                }
                if (host === null || host.kind !== 'proxy') return;
                const w = await pk95.api('/api/hosts/' + host.id + '/waf');
                this.waf = wafToForm(w);
                if ('limits' in w) {
                    this.wafDefaults = w.defaults || {};
                    this.wafSuggested = w.suggested || {};
                    this.wafInherit = !!w.inherit;
                    if (w.effective) this.wafEffective = tuningForm(w.effective, this.wafDefaults);
                }
                this.wafExceptions = Array.isArray(w.exceptions) ? w.exceptions : [];
                this.wafError = String(w.error || '').trim() || this.wafErrors[host.id] || '';
            } catch (err) {
                this.wafOn = false;
            }
        },

        /** Das Formular der sechs Einstellungen: erbt der Host, zeigt es die zentralen Werte. */
        tune() {
            return this.wafInherit ? this.wafEffective : this.waf;
        },
        tuneDefaults() {
            return this.wafInherit ? (this.wafDefaults ?? this.wafCentralDefaults) : this.wafDefaults;
        },
        /** Eine höhere Blockstufe nimmt die Erkennungsstufe mit (sie darf nicht darunter liegen). */
        raiseDetection() {
            const t = this.tune();
            if ((parseInt(t.detection_paranoia, 10) || 0) < (parseInt(t.paranoia, 10) || 0)) t.detection_paranoia = String(t.paranoia);
        },
        detectionLevels() {
            const level = parseInt(this.tune().paranoia, 10) || 1;
            return PARANOIA.filter(([v]) => parseInt(v, 10) >= level)
                .map(([v]) => [v, parseInt(v, 10) === level ? 'Stufe ' + v + ' (wie Blockieren)' : 'Stufe ' + v]);
        },
        groupsOf(kind) {
            return this.wafGroups.filter((g) => g.kind === kind);
        },
        /** Wie viele erweiterte Einstellungen vom Standard abweichen (Waf::adjusted). */
        adjusted() {
            const t = tuningPayload(this.tune(), this.tuneDefaults());
            let n = Number(String(t.detection_paranoia) !== String(t.paranoia)) + Number(t.disabled_groups.length > 0)
                + Number(String(t.anomaly_threshold) !== String(WAF_DEFAULTS.anomaly_threshold))
                + Number(String(t.body_limit_kb) !== String(WAF_DEFAULTS.body_limit_kb));
            if (t.limits) n += Object.values(t.limits).filter((v) => v !== null).length;
            return n;
        },
        limitHint(k, unit) {
            const s = this.wafSuggested[k];
            return unit + '. Leer = kein Limit (Standard)' + (s !== undefined && s !== null ? ', Vorschlag: ' + pf.num(s) : '') + '.';
        },
        wafErr(key) {
            return this.wafFieldErrors[key] || '';
        },

        deleteException(e) {
            const where = e.path_prefix ? 'unter ' + e.path_prefix : 'überall';
            this.$store.confirm.ask({
                title: 'Ausnahme löschen?',
                text: 'Regel ' + e.rule_id + ' prüft dann wieder ' + where + '.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/hosts/' + this.editing + '/waf/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
                        this.wafExceptions = this.wafExceptions.filter((x) => String(x.id) !== String(e.id));
                        pk95.notice('success', 'Ausnahme gelöscht.');
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        async save() {
            const body = payload(this.form);
            const isNew = this.editing === 'new';
            this.busy = true;
            this.wafFieldErrors = {};
            try {
                let saved;
                try {
                    saved = isNew
                        ? await pk95.api('/api/hosts', { method: 'POST', body })
                        : await pk95.api('/api/hosts/' + this.editing, { method: 'PUT', body });
                } catch (err) {
                    pf.fail(err);
                    return;
                }
                const id = isNew ? (saved && saved.id) : this.editing;
                if (id && this.wafOn && body.kind === 'proxy') {
                    // Der Host gibt es jetzt: Nochmal Speichern ändert ihn, statt einen zweiten anzulegen.
                    this.editing = id;
                    try {
                        const w = await pk95.api('/api/hosts/' + id + '/waf', {
                            method: 'PUT', body: wafPayload(this.waf, this.wafDefaults, this.wafInherit),
                        });
                        this.wafExceptions = Array.isArray(w && w.exceptions) ? w.exceptions : this.wafExceptions;
                    } catch (err) {
                        this.wafFieldErrors = fieldErrors(err.data && err.data.fields);
                        if (Object.keys(this.wafFieldErrors).some((k) => k !== 'mode' && k !== 'profiles' && k !== 'bypass_cidrs' && k !== 'paranoia')) this.wafAdvanced = true;
                        pf.fail(err);
                        await this.load();
                        return;
                    }
                }
                pk95.notice('success', 'Gespeichert und in Caddy übernommen.');
                this.open = false;
                this.editing = null;
                await this.load();
            } finally {
                this.busy = false;
            }
        },
    }));
});
