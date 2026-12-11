/*
 * Seite Web-Firewall wie in Core (app/Modules/Proxy/WebFirewall.php, Waf.php): vier Reiter
 * Übersicht (Zahlen, häufigste Regeln und Hosts), Protokoll (Treffer mit Filtern, „Ausnahme anlegen“),
 * Ausnahmen (zentral und pro Host) und Einstellungen (zentrale Einstellungen). Nur der offene Reiter
 * lädt seine Daten; Übersicht und Protokoll alle 15 s neu. Reiter, Zeitraum und Filter stehen in der URL.
 */
document.addEventListener('alpine:init', () => {
    const TABS = { uebersicht: 'Übersicht', protokoll: 'Protokoll', ausnahmen: 'Ausnahmen', einstellungen: 'Einstellungen' };
    const DAYS = { 1: '24 Stunden', 7: '7 Tage', 30: '30 Tage' };
    const MODES = { off: 'Aus', detect: 'Nur erkennen', block: 'Blockieren' };
    const ACTIONS = { detect: 'Erkannt', block: 'Blockiert' };
    const PARANOIA = {
        1: 'Stufe 1: Standard, kaum Fehlalarme',
        2: 'Stufe 2: streng, gelegentlich Fehlalarme',
        3: 'Stufe 3: sehr streng, Ausnahmen nötig',
        4: 'Stufe 4: maximal, viele Fehlalarme',
    };
    const METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE',
        'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH', 'MKCALENDAR', 'ACL'];
    const LIMIT_NUMBERS = [
        ['max_args', 'Parameter je Anfrage', 'Anzahl'],
        ['arg_name_length', 'Länge eines Parameternamens', 'Zeichen'],
        ['arg_length', 'Länge eines Parameterwerts', 'Zeichen'],
        ['total_arg_length', 'Länge aller Parameter zusammen', 'Zeichen'],
        ['max_file_size_kb', 'Größe einer hochgeladenen Datei', 'KB'],
        ['combined_file_sizes_kb', 'Größe aller Dateien einer Anfrage', 'KB'],
    ];
    const DEFAULTS = { paranoia: 1, anomaly_threshold: 5, body_limit_kb: 1024 };
    const FILTERS = ['host', 'rule', 'action', 'ip', 'country', 'q'];
    // Ab so vielen Hosts mit WAF listet der Reiter Ausnahmen nur Links, statt jeden Host zu laden.
    const HOST_EXCEPTIONS_MAX = 25;
    const TARGET_NAME = /^[A-Za-z0-9_.\-[\]]+$/;
    // Felder in „Erweitert“: Ein Fehler darin klappt den Bereich auf.
    const ADVANCED = ['detection_paranoia', 'anomaly_threshold', 'body_limit_kb', 'disabled_groups', 'limits'];

    const lines = (text) => String(text || '').split(/\r\n|\r|\n/).map((l) => l.trim()).filter((l) => l !== '');
    const strs = (list) => (Array.isArray(list) ? list.map(String) : []);
    const int = (v) => (/^\d+$/.test(String(v ?? '').trim()) ? parseInt(String(v).trim(), 10) : String(v ?? '').trim());
    const sameSet = (a, b) => Array.isArray(b) && a.every((x) => b.includes(x)) && b.every((x) => a.includes(x));
    const unique = (list) => [...new Set(list)];

    /** Regeln, die die Punktzahl auswerten (949, 959, 980), bekommen keine Ausnahme. */
    function excludable(id) {
        if (!/^\d+$/.test(String(id ?? ''))) return false;
        return ![949, 959, 980].includes(Math.floor(Number(id) / 1000));
    }

    /** Pfad eines Treffers ohne Query als Anfang einer Ausnahme. */
    function pathPrefix(path) {
        const p = String(path || '').split('?')[0];
        return p === '' ? '/' : p;
    }

    /** "COLLECTION:name", wenn der Proxy die Collection für Ausnahmen kennt, sonst null. */
    function exceptionTarget(target, collections) {
        target = String(target || '').trim();
        if (target.length > 100 || !target.includes(':')) return null;
        const i = target.indexOf(':');
        const coll = target.slice(0, i);
        const name = target.slice(i + 1);
        return collections.includes(coll) && TARGET_NAME.test(name) ? target : null;
    }

    /** 422-Felder → Formularschlüssel; ein Index wird zu „Zeile N: …“. */
    function fieldErrors(fields) {
        const out = {};
        for (const [field, message] of Object.entries(fields || {})) {
            let key = String(field);
            let msg = String(message);
            const m = key.match(/^(.+)\.(\d+)$/);
            if (m) {
                key = m[1];
                msg = 'Zeile ' + (Number(m[2]) + 1) + ': ' + msg;
            }
            out[key] = out[key] ? out[key] + ' ' + msg : msg;
        }
        return out;
    }

    /** Die sechs Einstellungen, die ein Host von der Zentrale erbt, als Formularzustand. */
    function tuningForm(w, defaults) {
        w = Object.assign({}, DEFAULTS, w || {});
        const limits = w.limits || {};
        const list = (k) => strs(limits[k] ?? defaults[k] ?? []);
        const form = {
            paranoia: String(w.paranoia),
            anomaly_threshold: String(w.anomaly_threshold),
            body_limit_kb: String(w.body_limit_kb),
            detection_paranoia: String(w.detection_paranoia ?? w.paranoia),
            disabled_groups: strs(w.disabled_groups),
            limits: {
                allowed_methods: list('allowed_methods'),
                allowed_content_types: list('allowed_content_types').join('\n'),
                restricted_extensions: list('restricted_extensions').join('\n'),
            },
        };
        LIMIT_NUMBERS.forEach(([k]) => { form.limits[k] = limits[k] !== null && limits[k] !== undefined ? String(limits[k]) : ''; });
        return form;
    }

    /** Grenzwerte → API: was dem CRS-Standard entspricht, bleibt null. */
    function limitsPayload(l, defaults) {
        const methods = METHODS.filter((m) => (l.allowed_methods || []).map((x) => String(x).toUpperCase()).includes(m));
        const types = unique(lines(l.allowed_content_types).map((t) => t.split(';')[0].trim().toLowerCase()));
        const ext = unique(lines(String(l.restricted_extensions || '').replace(/[, ]/g, '\n'))
            .map((e) => '.' + e.toLowerCase().replace(/^\.+/, '')));
        const out = {
            allowed_methods: sameSet(methods, defaults.allowed_methods) ? null : methods,
            allowed_content_types: !types.length || sameSet(types, defaults.allowed_content_types) ? null : types,
            restricted_extensions: sameSet(ext, defaults.restricted_extensions) ? null : ext,
        };
        LIMIT_NUMBERS.forEach(([k]) => {
            const v = String(l[k] ?? '').trim();
            out[k] = v === '' ? null : (/^\d+$/.test(v) ? parseInt(v, 10) : v);
        });
        return out;
    }

    function tuningPayload(f, defaults) {
        const body = {
            paranoia: int(f.paranoia),
            detection_paranoia: int(f.detection_paranoia ?? f.paranoia),
            anomaly_threshold: int(f.anomaly_threshold),
            body_limit_kb: int(f.body_limit_kb),
            disabled_groups: strs(f.disabled_groups),
        };
        if (defaults) body.limits = limitsPayload(f.limits || {}, defaults);
        return body;
    }

    Alpine.data('waf', () => ({
        tabs: TABS,
        periods: DAYS,
        modes: MODES,
        actions: ACTIONS,
        paranoia: PARANOIA,
        methods: METHODS,
        limitNumbers: LIMIT_NUMBERS,

        tab: 'uebersicht',
        days: '1',
        filter: { host: '', rule: '', action: '', ip: '', country: '', q: '' },
        limit: 100,

        status: null,
        unavailable: false,
        loadError: '',
        hostNames: [],
        wafHosts: [],
        stats: null,
        statsError: '',
        rows: [],
        rowsLoaded: false,
        logError: '',
        hostExceptions: [],
        hostExceptionsLoaded: false,

        settingsLoaded: false,
        settingsError: '',
        hasCentral: false,
        settings: { use_internal_networks: false, bypass_cidrs: '', new_host_mode: 'detect' },
        central: null,
        centralDefaults: null,
        centralSuggested: {},
        centralExceptions: [],
        groups: [],
        advOpen: false,

        exOpen: false,
        exception: {},
        errors: {},
        // dim: der Bereich dimmt, während eine Aktion des Nutzers lädt; busy: ein Formular speichert.
        dim: false,
        busy: false,
        seq: 0,
        timer: null,

        init() {
            this.readUrl();
            this.refresh(false);
            this.timer = setInterval(() => {
                if ((this.tab === 'uebersicht' || this.tab === 'protokoll') && !document.hidden && !this.exOpen) this.refresh(false);
            }, 15000);
        },
        destroy() {
            clearInterval(this.timer);
        },

        // --- URL ---------------------------------------------------------------

        readUrl() {
            const q = new URLSearchParams(location.search);
            this.tab = TABS[q.get('tab')] ? q.get('tab') : 'uebersicht';
            this.days = DAYS[q.get('days')] ? q.get('days') : '1';
            FILTERS.forEach((k) => { this.filter[k] = q.get(k) || ''; });
            if (!ACTIONS[this.filter.action]) this.filter.action = '';
        },
        writeUrl() {
            const params = {
                tab: this.tab === 'uebersicht' ? '' : this.tab,
                days: this.days === '1' ? '' : this.days,
            };
            FILTERS.forEach((k) => { params[k] = this.filter[k]; });
            history.replaceState(null, '', location.pathname + pf.query(params));
        },

        // --- Laden -------------------------------------------------------------

        /** Lädt Status und den offenen Reiter; user: von einer Aktion ausgelöst, der Bereich dimmt dann. */
        async refresh(user = true) {
            const seq = ++this.seq;
            const t = user ? setTimeout(() => { this.dim = true; }, 150) : null;
            try {
                if (!(await this.loadStatus(seq)) || seq !== this.seq) return;
                if (this.tab !== 'einstellungen' && (this.tab !== 'uebersicht' || this.filter.host !== '')) await this.loadHosts();
                if (seq !== this.seq) return;
                if (this.tab === 'protokoll') await this.loadLog(seq);
                else if (this.tab === 'ausnahmen') await this.loadExceptions(seq);
                else if (this.tab === 'einstellungen') await this.loadSettingsTab();
                else await this.loadOverview(seq);
            } finally {
                clearTimeout(t);
                if (seq === this.seq) this.dim = false;
            }
        },

        async loadStatus(seq) {
            try {
                const s = await pk95.api('/api/waf/status');
                if (seq !== this.seq) return false;
                const error = String(s.error || '').trim();
                const loaded = !!s.rules_loaded;
                const withoutModule = 'module' in s ? s.module === false : (!loaded && error.includes('ohne WAF-Modul'));
                this.loadError = '';
                if (withoutModule) {
                    this.status = null;
                    this.unavailable = true;
                    return false;
                }
                this.unavailable = false;
                this.status = {
                    crs: String(s.crs_version || ''), coraza: String(s.coraza_version || ''), rules_loaded: loaded, error,
                    hosts: (s.hosts || []).filter((h) => h && typeof h === 'object'),
                    v19: 'exception_targets' in s,
                    exception_targets: strs(s.exception_targets),
                    bypassed_today: Number(s.bypassed_today || 0),
                };
                return true;
            } catch (err) {
                if (err.status === 404) {
                    this.status = null;
                    this.unavailable = true;
                } else if (err.status !== 401) {
                    this.loadError = err.message;
                }
                return false;
            }
        },

        async loadHosts() {
            try {
                const hosts = (await pk95.api('/api/hosts')) || [];
                const proxies = hosts.filter((h) => h.kind === 'proxy');
                this.hostNames = proxies.map((h) => [String(h.id), this.domainOf(h)])
                    .sort((a, b) => a[1].localeCompare(b[1]));
                this.wafHosts = proxies.filter((h) => (h.waf_mode || 'off') !== 'off');
            } catch (err) {
                this.hostNames = [];
                this.wafHosts = [];
            }
        },

        async loadOverview(seq) {
            const now = Date.now();
            try {
                const d = await pk95.api('/api/waf/stats' + pf.query({ from: now - Number(this.days) * 86400000, to: now, host: this.filter.host }));
                if (seq !== this.seq) return;
                this.stats = d && typeof d === 'object' ? d : null;
                this.statsError = '';
            } catch (err) {
                if (seq !== this.seq || err.status === 401) return;
                this.stats = null;
                this.statsError = this.apiError(err);
            }
        },

        async loadLog(seq) {
            const f = this.filter;
            const query = pf.query({ host: f.host, rule: f.rule.trim(), action: f.action, ip: f.ip.trim(), country: f.country, q: f.q.trim(), limit: this.limit });
            try {
                const d = await pk95.api('/api/waf/events' + query);
                if (seq !== this.seq) return;
                const rows = Array.isArray(d) ? d : ((d && d.items) || []);
                this.rows = rows.filter((r) => r && typeof r === 'object');
                this.logError = '';
            } catch (err) {
                if (seq !== this.seq || err.status === 401) return;
                this.rows = [];
                this.logError = this.apiError(err);
            }
            this.rowsLoaded = true;
        },

        /** Zentrale Ausnahmen und die jedes Hosts mit WAF (ein GET je Host, über HOST_EXCEPTIONS_MAX nur Links). */
        async loadExceptions(seq) {
            await this.loadSettings();
            if (this.wafHosts.length > HOST_EXCEPTIONS_MAX) {
                this.hostExceptions = null;
                return;
            }
            const lists = await Promise.all(this.wafHosts.map(async (h) => {
                try {
                    const w = await pk95.api('/api/hosts/' + h.id + '/waf');
                    return (w.exceptions || []).filter((e) => e && typeof e === 'object')
                        .map((e) => Object.assign({}, e, { host_id: h.id, domain: this.domainOf(h) }));
                } catch (err) {
                    return [];
                }
            }));
            if (seq !== this.seq) return;
            this.hostExceptions = lists.flat().sort((a, b) => a.domain.localeCompare(b.domain) || a.rule_id - b.rule_id);
            this.hostExceptionsLoaded = true;
        },

        async loadSettingsTab() {
            await this.loadSettings();
            if (this.hasCentral && !this.groups.length) {
                try {
                    const g = await pk95.api('/api/waf/groups');
                    this.groups = (g || []).filter((x) => x && typeof x === 'object');
                } catch (err) {
                    this.groups = [];
                }
            }
        },

        /** Die zentralen Einstellungen, einmal: Neuladen und andere Reiter überschreiben nicht, was gerade getippt wird. */
        async loadSettings() {
            if (this.settingsLoaded || !this.status || !this.status.v19) return;
            try {
                this.fillSettings(await pk95.api('/api/waf/settings'));
                this.settingsError = '';
            } catch (err) {
                if (err.status !== 401) this.settingsError = err.message;
            }
        },

        fillSettings(s) {
            s = s || {};
            this.settings = {
                use_internal_networks: !!s.use_internal_networks,
                bypass_cidrs: strs(s.bypass_cidrs).join('\n'),
                new_host_mode: MODES[s.new_host_mode] ? s.new_host_mode : 'detect',
            };
            this.settingsLoaded = true;
            this.hasCentral = !!s.central && typeof s.central === 'object';
            if (this.hasCentral) {
                this.centralDefaults = s.defaults || {};
                this.centralSuggested = s.suggested || {};
                this.central = tuningForm(s.central, this.centralDefaults);
                this.centralExceptions = (s.exceptions || []).filter((e) => e && typeof e === 'object');
            }
        },

        apiError(err) {
            const fields = err.data && err.data.fields ? Object.values(err.data.fields) : [];
            return fields.length ? fields.join(' ') : err.message;
        },

        // --- Aktionen ----------------------------------------------------------

        show(tab) {
            this.tab = TABS[tab] ? tab : 'uebersicht';
            this.writeUrl();
            this.refresh();
        },
        setPeriod(days) {
            this.days = DAYS[days] ? days : '1';
            this.writeUrl();
            this.refresh();
        },
        /** Ein Filter aus einer Regel, einem Host oder einer Adresse: immer im Protokoll. */
        filterBy(key, value) {
            if (!FILTERS.includes(key)) return;
            this.filter[key] = value;
            this.limit = 100;
            this.tab = 'protokoll';
            this.writeUrl();
            this.refresh();
        },
        changed() {
            this.limit = 100;
            this.writeUrl();
            this.refresh();
        },
        clearFilters() {
            FILTERS.forEach((k) => { this.filter[k] = ''; });
            this.changed();
        },
        older() {
            this.limit = Math.min(500, this.limit + 100);
            this.refresh();
        },
        filtered() {
            return FILTERS.some((k) => this.filter[k] !== '');
        },

        /** Dialog für eine Ausnahme: diese Regel, auf diesem Host, unter dem Pfad des Treffers, wenn möglich nur für den Parameter. */
        async newException(hit, r) {
            this.errors = {};
            await this.loadSettings(); // „Für alle Hosts“ braucht hasCentral
            const target = String(r.target || '');
            const collections = target !== '' ? this.status.exception_targets : [];
            const usable = exceptionTarget(target, collections);
            this.exception = {
                host_id: hit.host_id, domain: String(hit.domain || ''), rule_id: String(r.id), path_prefix: pathPrefix(hit.path || '/'), note: '',
                scope: 'host', target: usable || '', use_target: usable !== null,
                target_hint: target !== '' && usable === null && collections.length ? target : '',
            };
            this.exOpen = true;
        },

        async saveException() {
            const e = this.exception;
            this.errors = {};
            const rule = String(e.rule_id).trim();
            if (!excludable(rule)) {
                this.errors = { 'exception.rule_id': 'Für diese Regel gibt es keine Ausnahme: Sie wertet die Punktzahl aus, eine Ausnahme schaltet den Schutz auf dem Pfad ganz ab.' };
                return;
            }
            const body = { rule_id: parseInt(rule, 10), path_prefix: String(e.path_prefix || '').trim(), note: String(e.note || '').trim() };
            if (e.use_target && String(e.target || '').trim() !== '') body.target = String(e.target).trim();
            const central = this.hasCentral && e.scope === 'all';
            this.busy = true;
            try {
                const saved = await pk95.api(central ? '/api/waf/settings/exceptions' : '/api/hosts/' + e.host_id + '/waf/exceptions', { method: 'POST', body });
                const where = (body.path_prefix !== '' ? ' unter ' + body.path_prefix : (central ? ' überall' : ' für den ganzen Host'))
                    + (body.target ? ', nur ' + body.target : '');
                pk95.notice('success', 'Ausnahme angelegt: Regel ' + body.rule_id + where + ' (' + (central ? 'alle Hosts' : e.domain) + ').');
                if (central && this.settingsLoaded && saved) this.centralExceptions.push(saved);
                this.exOpen = false;
            } catch (err) {
                if (err.status === 401) return;
                const fields = fieldErrors(err.data && err.data.fields);
                const errors = {};
                // "target" oder "exceptions.0.target": dasselbe Feld des Dialogs
                for (const [k, msg] of Object.entries(fields)) errors['exception.' + k.replace(/^exceptions\.\d+\./, '')] = msg;
                this.errors = errors;
                pk95.notice('error', err.message);
            } finally {
                this.busy = false;
            }
        },

        /** Zentrale Einstellungen (PUT ersetzt sie). */
        async saveSettings() {
            this.errors = {};
            const body = { use_internal_networks: !!this.settings.use_internal_networks, bypass_cidrs: lines(this.settings.bypass_cidrs) };
            if (this.hasCentral) {
                body.new_host_mode = String(this.settings.new_host_mode);
                body.central = tuningPayload(this.central, this.centralDefaults);
            }
            this.busy = true;
            try {
                this.fillSettings(await pk95.api('/api/waf/settings', { method: 'PUT', body }));
                pk95.notice('success', 'Einstellungen gespeichert.');
            } catch (err) {
                if (err.status === 401) return;
                const errors = {};
                // central.limits.max_args → zentrales Formular, der Rest → settings
                for (const [k, msg] of Object.entries(fieldErrors(err.data && err.data.fields))) {
                    errors[k.startsWith('central.') ? k : 'settings.' + k] = msg;
                }
                this.errors = errors;
                if (Object.keys(errors).some((k) => ADVANCED.includes(k.split('.')[1]) && k.startsWith('central.'))) this.advOpen = true;
                pk95.notice('error', err.message);
            } finally {
                this.busy = false;
            }
        },

        /** Eine höhere Blockstufe nimmt die Erkennungsstufe mit. */
        paranoiaChanged() {
            if (Number(this.central.detection_paranoia) < Number(this.central.paranoia)) this.central.detection_paranoia = this.central.paranoia;
        },

        deleteCentralException(e) {
            this.$store.confirm.ask({
                title: 'Ausnahme löschen?',
                text: 'Regel ' + e.rule_id + ' prüft dann auf allen Hosts wieder ' + this.where(e) + '.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/waf/settings/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
                        this.centralExceptions = this.centralExceptions.filter((x) => String(x.id) !== String(e.id));
                        pk95.notice('success', 'Ausnahme gelöscht.');
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        deleteHostException(e) {
            this.$store.confirm.ask({
                title: 'Ausnahme löschen?',
                text: 'Regel ' + e.rule_id + ' prüft auf ' + e.domain + ' dann wieder ' + this.where(e) + '.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/hosts/' + e.host_id + '/waf/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
                        pk95.notice('success', 'Ausnahme gelöscht.');
                        await this.refresh(false);
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        // --- Anzeige -----------------------------------------------------------

        subtitle() {
            const s = this.status;
            return 'Prüft Anfragen mit den OWASP-Regeln' + (s.crs ? ' (CRS ' + s.crs + ')' : '') + (s.coraza ? ', Coraza ' + s.coraza : '')
                + '. Den Modus stellst du pro Host unter Hosts ein.';
        },
        /** Hosts, deren Regeln nicht geladen sind (sie laufen ohne WAF). */
        hostErrors() {
            return (this.status ? this.status.hosts : []).filter((h) => String(h.error || '').trim() !== '')
                .map((h) => ({ host_id: h.host_id, domain: h.domain || this.hostName(String(h.host_id)), error: String(h.error).trim() }));
        },
        domainOf(h) {
            return String((h.domains || [])[0] || '#' + h.id);
        },
        hostName(id) {
            const hit = this.hostNames.find(([k]) => k === String(id));
            if (hit) return hit[1];
            const st = this.status && this.status.hosts.find((h) => String(h.host_id) === String(id));
            return st ? st.domain : 'Host ' + id;
        },
        hostLink(domain) {
            return '/hosts' + pf.query({ q: domain });
        },
        where(e) {
            return e.path_prefix ? 'unter ' + e.path_prefix : 'überall';
        },
        byLevel() {
            const by = (this.stats && this.stats.hits_by_paranoia) || {};
            return ['1', '2', '3', '4', '0'].filter((l) => Number(by[l] || 0) > 0).map((l) => [l, Number(by[l])]);
        },
        badge(action) {
            return action === 'block'
                ? 'bg-rose-100 text-rose-800 dark:bg-rose-900/60 dark:text-rose-100'
                : 'bg-amber-100 text-amber-900 dark:bg-amber-900/60 dark:text-amber-100';
        },
        onlyDetected(hit, r) {
            return (hit.block_paranoia || 0) > 0 && r.paranoia > hit.block_paranoia;
        },
        excludable,

        detectionLevels() {
            const level = Number(this.central.paranoia || 1);
            return Object.keys(PARANOIA).map(Number).filter((v) => v >= level)
                .map((v) => [String(v), v === level ? 'Stufe ' + v + ' (wie Blockieren)' : 'Stufe ' + v]);
        },
        groupKinds() {
            return [['technology', 'Technik'], ['attack', 'Angriffsart']].filter(([k]) => this.groups.some((g) => g.kind === k));
        },
        limitHint(k, unit) {
            const s = this.centralSuggested[k];
            return unit + '. Leer = kein Limit (Standard)' + (s ? ', Vorschlag: ' + pf.num(s) : '') + '.';
        },
        /** Wie viele erweiterte Einstellungen vom Standard abweichen („Erweitert · N angepasst“). */
        adjusted() {
            if (!this.central) return 0;
            const t = tuningPayload(this.central, this.centralDefaults);
            let n = Number(String(t.detection_paranoia) !== String(t.paranoia)) + Number(t.disabled_groups.length > 0)
                + Number(String(t.anomaly_threshold) !== String(DEFAULTS.anomaly_threshold))
                + Number(String(t.body_limit_kb) !== String(DEFAULTS.body_limit_kb));
            if (t.limits) n += Object.values(t.limits).filter((v) => v !== null).length;
            return n;
        },
    }));
});
