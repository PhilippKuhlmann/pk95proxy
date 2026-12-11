/*
 * Seite Zugriffe wie in Core (app/Modules/Proxy/AccessLog.php): Live-Liste der Anfragen (alle
 * 2 s neu), Filter (Zeitraum oder Tag, Host, Status, HTTP-Version, Land, IP, Client, Pfad als
 * Teilstring oder exakt, Verweis, Bots) in der Adresse und als entfernbare Chips, Clients
 * ausblenden, Spaltenauswahl, Details pro Zugriff und "Ältere laden" (bis 500).
 *
 * Vorschläge der Filterfelder kommen aus den Toplisten von /api/stats (höchstens einmal pro
 * Minute), die Client-Auswahl aus /api/requests/clients. Gefiltert wird immer im Panel, nie hier,
 * sonst stimmte das Nachladen nicht.
 *
 * Abweichend von Core: Spaltenauswahl und ausgeblendete Clients merkt sich der Browser
 * (localStorage), weil es ohne Core keine Benutzereinstellungen gibt.
 */
document.addEventListener('alpine:init', () => {
    const RANGES = { '1h': '1 Std.', '24h': '24 Std.', '7d': '7 Tage', '30d': '30 Tage' };
    const RANGE_MS = { '1h': 3600000, '24h': 86400000, '7d': 7 * 86400000, '30d': 30 * 86400000 };
    const STATUSES = { '2xx': '2xx Erfolg', '3xx': '3xx Weiterleitung', '4xx': '4xx Client-Fehler', '5xx': '5xx Server-Fehler' };
    const PROTOS = ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2.0', 'HTTP/3.0'];
    // key: [Titel, Standard, bleibt auf kleinen Schirmen in der ersten Zeile]
    const COLUMNS = [
        ['time', 'Zeit', true, true],
        ['status', 'Status', true, true],
        ['method', 'Methode', true, false],
        ['host', 'Host', true, false],
        ['path', 'Pfad', true, true],
        ['proto', 'HTTP-Version', false, false],
        ['ip', 'IP-Adresse', true, false],
        ['country', 'Land', false, false],
        ['client', 'Client', true, false],
        ['bot', 'Bot', false, false],
        ['ua', 'User-Agent', false, false],
        ['referer', 'Verweis', false, false],
        ['bytes', 'Größe', true, false],
        ['bytes_in', 'Upload', false, false],
        ['duration', 'Dauer', true, false],
        ['page', 'Seitenaufruf', false, false],
    ];
    const COLUMN = Object.fromEntries(COLUMNS.map(([k, label, def, primary]) => [k, { label, def, primary }]));
    const CELL = {
        time: 'whitespace-nowrap px-3 py-1.5 tabular-nums',
        status: 'whitespace-nowrap px-3 py-1.5 font-medium',
        method: 'px-3 py-1.5',
        host: 'max-w-48 truncate px-3 py-1.5',
        path: 'max-w-md truncate px-3 py-1.5 font-mono max-md:w-full max-md:max-w-0',
        proto: 'whitespace-nowrap px-3 py-1.5',
        ip: 'whitespace-nowrap px-3 py-1.5 font-mono',
        country: 'whitespace-nowrap px-3 py-1.5',
        client: 'group/client max-w-56 px-3 py-1.5',
        bot: 'whitespace-nowrap px-3 py-1.5',
        ua: 'max-w-xs truncate px-3 py-1.5',
        referer: 'max-w-xs truncate px-3 py-1.5',
        bytes: 'whitespace-nowrap px-3 py-1.5 text-right tabular-nums',
        bytes_in: 'whitespace-nowrap px-3 py-1.5 text-right tabular-nums',
        duration: 'whitespace-nowrap px-3 py-1.5 text-right tabular-nums',
        page: 'whitespace-nowrap px-3 py-1.5',
    };
    const RIGHT = ['bytes', 'bytes_in', 'duration'];
    /** Filter mit Chip; clearFilter() setzt sie zurück. */
    const CHIP_FILTERS = ['host', 'status', 'proto', 'country', 'ip', 'client', 'q', 'path', 'referer', 'hideBots', 'range', 'from', 'day'];
    const WATCHED = [...CHIP_FILTERS, 'hidden'];
    const HIDDEN_KEY = 'proxy_log_hidden_clients';
    const COLUMNS_KEY = 'proxy_log_columns';
    const MAX_HIDDEN = 20;
    const LIMIT = 100;
    const MAX_LIMIT = 500;

    const name = (n) => String(n ?? '').trim().slice(0, 200);
    /** Gültige, eindeutige Client-Namen, höchstens MAX_HIDDEN. */
    const clean = (names) => [...new Set((Array.isArray(names) ? names : []).map((n) => (typeof n === 'string' ? name(n) : '')).filter((n) => n !== ''))].slice(0, MAX_HIDDEN);
    const columnsOf = (stored) => {
        const list = Array.isArray(stored) ? stored : [];
        const keys = COLUMNS.map((c) => c[0]).filter((k) => list.includes(k));
        return keys.length ? keys : COLUMNS.filter((c) => c[2]).map((c) => c[0]);
    };
    const stored = (key) => {
        try {
            return JSON.parse(localStorage.getItem(key) || 'null');
        } catch (e) {
            return null;
        }
    };
    const store = (key, value) => {
        try {
            if (value === null) localStorage.removeItem(key);
            else localStorage.setItem(key, JSON.stringify(value));
        } catch (e) { /* privater Modus: dann eben nur für diese Seite */ }
    };
    const pad = (n) => String(n).padStart(2, '0');
    const validDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d);
    /** Mitternacht eines lokalen Tages (YYYY-MM-DD) plus offset Tage, in ms. */
    const midnight = (day, offset = 0) => {
        const [y, m, d] = day.split('-').map(Number);
        return new Date(y, m - 1, d + offset).getTime();
    };
    const optionsOf = (list) => JSON.stringify(list.map((o) => (o.hint ? o : { value: o.value, label: o.label })));

    Alpine.data('log', () => ({
        ranges: RANGES,
        columnList: COLUMNS,
        right: RIGHT,
        // Filter (in der Adresse)
        host: '',
        status: '',
        ip: '',
        country: '',
        q: '',
        hideBots: false,
        client: '',
        hidden: [],
        day: '',
        from: '',
        proto: '',
        referer: '',
        path: '',
        range: '',
        pathExact: false,
        // Anzeige
        columns: [],
        live: true,
        limit: LIMIT,
        seen: 0,
        fresh: 0,
        openRows: [],
        filtersOpen: false,
        columnsOpen: false,
        rows: [],
        loaded: false,
        loadError: '',
        busy: false,
        // Vorschläge
        hosts: [],
        suggest: {},
        counts: {},
        clients: [],
        clientCounts: {},
        hostsKey: '',
        suggestKey: '',
        clientsKey: '',
        seq: 0,
        inflight: false,
        timer: null,
        reloadTimer: null,
        busyTimer: null,

        init() {
            this.readUrl();
            this.columns = columnsOf(stored(COLUMNS_KEY));
            WATCHED.forEach((k) => this.$watch(k, () => this.changed(k)));
            this.load(false);
            this.loadSide();
            this.timer = setInterval(() => this.tick(), 2000);
        },
        destroy() {
            clearInterval(this.timer);
            clearTimeout(this.reloadTimer);
            clearTimeout(this.busyTimer);
        },

        // ---- Adresse -------------------------------------------------------------------

        readUrl() {
            const p = new URLSearchParams(location.search);
            const get = (k) => p.get(k) || '';
            ['host', 'status', 'ip', 'q', 'client', 'day', 'from', 'proto', 'referer', 'path', 'range'].forEach((k) => { this[k] = get(k); });
            this.country = get('country').trim().toUpperCase();
            this.hideBots = ['1', 'true'].includes(get('hide_bots'));
            // die Adresse gewinnt (ein geteilter Link), sonst kommt die letzte Wahl zurück
            const hide = [...p.entries()].filter(([k]) => k === 'hide' || /^hide\[\d*\]$/.test(k)).map(([, v]) => v);
            const inUrl = [...p.keys()].some((k) => k === 'hide' || k.startsWith('hide['));
            this.hidden = clean(inUrl ? hide : stored(HIDDEN_KEY));
            if (!validDay(this.day)) this.day = '';
            // ein Tag ist ein eigener Zeitraum; ein gleitender Zeitraum schlägt einen festen Beginn
            if (!RANGES[this.range] || this.day !== '') this.range = '';
            if (!/^[1-9]\d{0,15}$/.test(this.from) || this.day !== '' || this.range !== '') this.from = '';
            this.pathExact = this.path !== '';
        },

        writeUrl() {
            const query = pf.query({
                host: this.host, status: this.status, ip: this.ip.trim(), country: this.country, q: this.q,
                hide_bots: this.hideBots, client: this.client, hide: this.hidden, day: this.day, from: this.from,
                proto: this.proto, referer: this.referer, path: this.path, range: this.range,
            });
            history.replaceState(history.state, '', location.pathname + query);
        },

        // ---- Laden ---------------------------------------------------------------------

        tick() {
            if (document.hidden) return;
            this.loadSide();
            if (this.live && !this.inflight) this.load(false);
        },

        /** Ein Filter hat sich geändert: von vorn laden (mehrere Änderungen auf einmal: einmal). */
        changed(key) {
            if (key === 'country') {
                const c = this.country.trim().toUpperCase();
                if (c !== this.country) {
                    this.country = c;
                    return;
                }
            }
            if (key === 'day') {
                if (this.day !== '' && !validDay(this.day)) {
                    this.day = '';
                    return;
                }
                if (this.day !== '') {
                    this.range = '';
                    this.from = '';
                }
            }
            if (key === 'hidden' && !this.applyHidden()) return;
            this.limit = LIMIT;
            this.openRows = [];
            clearTimeout(this.reloadTimer);
            this.reloadTimer = setTimeout(() => {
                this.writeUrl();
                this.load(true);
                this.loadSide();
            }, 0);
        },

        requestQuery() {
            const params = {
                host: this.host, status: this.status, ip: this.ip.trim(), country: this.country, q: this.q,
                hide_bots: this.hideBots, limit: this.limit, client: this.client,
                proto: this.proto, referer: this.referer, path: this.path,
                // wiederholt statt "a,b": Client-Namen können Kommas enthalten
                exclude_client: this.hidden,
            };
            if (this.day !== '') {
                params.from = midnight(this.day);
                params.to = midnight(this.day, 1);
            } else if (this.range !== '') {
                params.from = Date.now() - RANGE_MS[this.range];
            } else if (this.from !== '') {
                params.from = this.from;
            }
            return pf.query(params);
        },

        /** user: vom Benutzer ausgelöst, dann wird die Liste gedimmt (nicht beim Live-Abruf). */
        async load(user) {
            const seq = ++this.seq;
            this.inflight = true;
            if (user) {
                clearTimeout(this.busyTimer);
                this.busyTimer = setTimeout(() => { if (seq === this.seq) this.busy = true; }, 150);
            }
            try {
                const rows = await pk95.api('/api/requests' + this.requestQuery());
                if (seq !== this.seq) return;
                this.fresh = this.seen;
                this.rows = Array.isArray(rows) ? rows : [];
                this.seen = Math.max(this.seen, this.rows.length ? this.rows[0].id : 0);
                this.loadError = '';
            } catch (err) {
                if (seq !== this.seq) return;
                if (err.status !== 401) {
                    this.loadError = err.message;
                    this.rows = [];
                }
            } finally {
                if (seq === this.seq) {
                    clearTimeout(this.busyTimer);
                    this.busy = false;
                    this.inflight = false;
                    this.loaded = true;
                }
            }
        },

        /** Hosts, Toplisten und Clients für die Filterfelder, jeweils höchstens einmal pro Minute. */
        loadSide() {
            const minute = Math.floor(Date.now() / 60000);
            const bots = this.hideBots ? '1' : '0';
            if (this.hostsKey !== String(minute)) {
                this.hostsKey = String(minute);
                pk95.api('/api/hosts').then((h) => { this.hosts = Array.isArray(h) ? h : []; }).catch(() => {});
            }
            const range = this.range !== '' ? this.range : '24h';
            const sKey = range + '|' + this.host + '|' + bots + '|' + minute;
            if (this.suggestKey !== sKey) {
                this.suggestKey = sKey;
                pk95.api('/api/stats' + pf.query({ range, host: this.host, hide_bots: this.hideBots })).then((d) => {
                    if (!d || typeof d !== 'object' || this.suggestKey !== sKey) return;
                    const suggest = {};
                    const counts = {};
                    ['hosts', 'paths', 'ips', 'countries', 'clients', 'protos', 'statuses', 'referers'].forEach((list) => {
                        suggest[list] = (Array.isArray(d[list]) ? d[list] : [])
                            .filter((it) => it && (typeof it.key === 'string' || typeof it.key === 'number') && String(it.key) !== '')
                            .slice(0, 50)
                            .map((it) => ({ key: String(it.key).slice(0, 500), count: Number(it.count) || 0 }));
                        counts[list] = Object.fromEntries(suggest[list].map((it) => [it.key, it.count]));
                    });
                    this.suggest = suggest;
                    this.counts = counts;
                }).catch(() => {}); // die letzten Listen bleiben
            }
            const cKey = this.host + '|' + bots + '|' + minute;
            if (this.clientsKey !== cKey) {
                this.clientsKey = cKey;
                pk95.api('/api/requests/clients' + pf.query({ range: '24h', host: this.host, hide_bots: this.hideBots })).then((d) => {
                    const list = Array.isArray(d) ? d : ((d && d.clients) || []);
                    this.clients = list.filter((c) => c && name(c.client) !== '').slice(0, 100)
                        .map((c) => ({ client: name(c.client), count: Number(c.count) || 0 }));
                    this.clientCounts = Object.fromEntries(this.clients.map((c) => [c.client, c.count]));
                }).catch(() => {});
            }
        },

        // ---- Filter --------------------------------------------------------------------

        setRange(key) {
            this.range = RANGES[key] ? key : '';
            this.day = '';
            this.from = '';
        },
        get rangeActive() {
            if (this.range !== '') return this.range;
            return this.day === '' && this.from === '' ? 'all' : null;
        },

        /** Das Pfadfeld wechselt zwischen Teilstring (q) und exakt (path); der Text zieht mit. */
        setPathExact(exact) {
            if (exact === this.pathExact) return;
            this.pathExact = exact;
            if (exact) {
                this.path = this.q.trim();
                this.q = '';
            } else {
                this.q = this.path;
                this.path = '';
            }
        },

        clearFilter(key) {
            if (CHIP_FILTERS.includes(key)) this[key] = key === 'hideBots' ? false : '';
        },
        clearAllFilters() {
            CHIP_FILTERS.forEach((k) => { this[k] = k === 'hideBots' ? false : ''; });
            this.pathExact = false;
        },
        filterBy(key, value) {
            if (key === 'ip' || key === 'host') this[key] = value;
        },

        get activeFilters() {
            return CHIP_FILTERS.filter((k) => this[k] !== '' && this[k] !== false).length + this.hidden.length;
        },

        /** Die gesetzten Filter als Chips: {key, text}. */
        get chips() {
            const out = [];
            const add = (key, text) => { if (text) out.push({ key, text }); };
            add('host', this.host && 'Host: ' + this.host);
            add('status', this.status && 'Status: ' + (STATUSES[this.status] || this.status));
            add('proto', this.proto);
            add('country', this.country && (pf.flag(this.country) + ' Land: ' + pf.country(this.country)).trim());
            add('ip', this.ip.trim() && 'IP: ' + this.ip.trim());
            add('client', this.client && 'Nur Client: ' + this.client);
            add('q', this.q && 'Pfad enthält: ' + this.q);
            add('path', this.path && 'Pfad: ' + this.path);
            add('referer', this.referer && 'Verweis: ' + this.referer);
            add('hideBots', this.hideBots && 'Ohne Bots');
            add('range', this.range && 'Letzte ' + RANGES[this.range]);
            if (this.from) {
                const d = new Date(Number(this.from));
                add('from', 'Seit ' + pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '., ' + pf.time(d));
            }
            if (this.day) {
                const d = new Date(midnight(this.day));
                const weekday = d.toLocaleDateString('de-DE', { weekday: 'short' }).replace('.', '');
                add('day', 'Tag: ' + weekday + ' ' + pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.');
            }
            return out;
        },

        // ---- Clients -------------------------------------------------------------------

        /**
         * Regeln wie updatedHidden in Core; false, wenn die Liste dafür neu gesetzt wurde. Anders als
         * Core erlaubt die Seite Namen mit Komma: Dieses Panel teilt exclude_client nicht an Kommas.
         */
        applyHidden() {
            const raw = Array.isArray(this.hidden) ? this.hidden : [];
            if (raw.length > MAX_HIDDEN) pk95.notice('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
            const next = clean(raw);
            if (JSON.stringify(next) !== JSON.stringify(raw)) {
                this.hidden = next;
                return false;
            }
            store(HIDDEN_KEY, next);
            if (this.client !== '' && next.includes(this.client)) this.client = '';
            return true;
        },
        hideClient(n) {
            n = name(n);
            if (n === '' || this.hidden.includes(n)) return;
            if (this.hidden.length >= MAX_HIDDEN) {
                pk95.notice('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
                return;
            }
            this.hidden = [...this.hidden, n];
        },
        showClient(n) {
            this.hidden = this.hidden.filter((x) => x !== n);
        },
        showAllClients() {
            this.hidden = [];
        },
        onlyClient(n) {
            this.client = name(n);
        },

        // ---- Spalten -------------------------------------------------------------------

        toggleColumn(key, el) {
            const isShown = this.columns.includes(key);
            if (isShown && this.columns.length === 1) {
                pk95.notice('error', 'Mindestens eine Spalte bleibt sichtbar.');
            } else {
                this.columns = columnsOf(isShown ? this.columns.filter((k) => k !== key) : [...this.columns, key]);
                store(COLUMNS_KEY, this.columns);
            }
            if (el) el.checked = this.columns.includes(key);
        },
        resetColumns() {
            this.columns = columnsOf(null);
            store(COLUMNS_KEY, null);
        },
        get shown() {
            return COLUMNS.map((c) => c[0]).filter((k) => this.columns.includes(k));
        },
        get primary() {
            const p = this.shown.filter((k) => COLUMN[k].primary);
            return p.length ? p : this.shown.slice(0, 1);
        },
        get secondary() {
            const p = this.primary;
            return this.shown.filter((k) => !p.includes(k));
        },
        columnLabel(k) {
            return COLUMN[k].label;
        },
        headClass(k) {
            return 'px-3 py-2 whitespace-nowrap' + (RIGHT.includes(k) ? ' text-right' : '') + (this.primary.includes(k) ? '' : ' max-md:hidden');
        },

        // ---- Zeilen --------------------------------------------------------------------

        toggle(id) {
            this.openRows = this.openRows.includes(id) ? this.openRows.filter((x) => x !== id) : [...this.openRows, id];
        },
        isOpen(id) {
            return this.openRows.includes(id);
        },
        older() {
            this.limit = Math.min(MAX_LIMIT, this.limit + LIMIT);
            this.load(true);
        },
        get more() {
            return this.rows.length >= this.limit && this.limit < MAX_LIMIT;
        },
        rowClass(r) {
            return 'cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-700/50' + (this.fresh && r.id > this.fresh ? ' bg-cerulean-50/60 dark:bg-cerulean-900/20' : '');
        },
        cellClass(k, r) {
            let c = CELL[k];
            if (k === 'status') c += ' ' + pf.statusTone(r.status);
            return this.primary.includes(k) ? c : c + ' max-md:hidden';
        },
        cellTip(k, r) {
            const v = { host: r.host, path: r.path, client: r.client, ua: r.ua, referer: r.referer }[k];
            return v ? v : null;
        },
        page(r) {
            return r.is_page === null || r.is_page === undefined ? '–' : (r.is_page ? 'Ja' : 'Nein');
        },
        cellText(k, r) {
            switch (k) {
                case 'time': return pf.stamp(r.ts);
                case 'status': return r.status ? String(r.status) : '–';
                case 'method': return r.method;
                case 'host': return r.host || '–';
                case 'path': return r.path;
                case 'proto': return r.proto || '–';
                case 'country': return r.country ? pf.flag(r.country) + ' ' + pf.country(r.country) : '–';
                case 'bot': return r.is_bot ? 'Bot' : '–';
                case 'ua': return r.ua || '–';
                case 'referer': return r.referer || '–';
                case 'bytes': return pf.bytes(r.bytes);
                case 'bytes_in': return pf.bytes(r.bytes_in || 0);
                case 'duration': return pf.ms(r.duration_ms);
                case 'page': return this.page(r);
                default: return '';
            }
        },
        /** Zweite Zeile auf kleinen Schirmen. */
        secondText(k, r) {
            switch (k) {
                case 'ip': return (pf.flag(r.country) + ' ' + r.ip).trim();
                case 'country': return r.country ? pf.country(r.country) : '–';
                case 'client': return (r.client || '–') + (r.is_bot && !this.shown.includes('bot') ? ' (Bot)' : '');
                case 'bot': return r.is_bot ? 'Ja' : 'Nein';
                default: return this.cellText(k, r);
            }
        },

        // ---- Auswahlen (combobox) ------------------------------------------------------

        hint(list, key) {
            const c = this.counts[list] && this.counts[list][key];
            return c !== undefined ? pf.num(c) : null;
        },
        /** Eingerichtete Hosts, dann Hosts des Zeitraums ohne Eintrag (z. B. Scanner). */
        get domains() {
            const configured = new Set();
            this.hosts.forEach((h) => (h.domains || []).forEach((d) => configured.add(d)));
            const list = [...configured].sort();
            (this.suggest.hosts || []).forEach((it) => { if (!list.includes(it.key)) list.push(it.key); });
            if (this.host !== '' && !list.includes(this.host)) list.unshift(this.host);
            return list.filter((d) => d !== '');
        },
        hostOptions() {
            return optionsOf(this.domains.map((d) => ({ value: d, label: d, hint: this.hint('hosts', d) })));
        },
        statusOptions() {
            const s = { ...STATUSES };
            (this.suggest.statuses || []).forEach((it) => { if (!s[it.key]) s[it.key] = 'Status ' + it.key; });
            if (this.status !== '' && !s[this.status]) s[this.status] = 'Status ' + this.status;
            return optionsOf(Object.entries(s).map(([k, l]) => ({ value: k, label: l, hint: this.hint('statuses', k) })));
        },
        protoOptions() {
            const list = [...new Set([...PROTOS, ...(this.suggest.protos || []).map((it) => it.key), this.proto])].filter((p) => p !== '').sort();
            return optionsOf(list.map((p) => ({ value: p, label: p, hint: this.hint('protos', p) })));
        },
        clientList() {
            const names = [...this.clients.map((c) => c.client), ...this.rows.map((r) => name(r.client)), ...this.hidden];
            return [...new Set(names.filter((n) => n !== ''))].map((c) => ({
                value: c, label: c, hint: this.clientCounts[c] !== undefined ? pf.num(this.clientCounts[c]) : null,
            }));
        },
        clientOptions() {
            return optionsOf(this.clientList().filter((o) => !this.hidden.includes(o.value)));
        },
        hiddenOptions() {
            return optionsOf(this.clientList());
        },
        /** Lage des Menüs einer combobox als Objekt (CSSOM): style="" verbietet die CSP. */
        menuStyle(style) {
            return Object.fromEntries(String(style || '').split(';').filter((p) => p.includes(':')).map((p) => {
                const i = p.indexOf(':');
                return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
            }));
        },
    }));
});
