/*
 * Seite Aufrufe wie in Core (app/Modules/Proxy/Views.php, Daily.php, Visitors.php): Seitenaufrufe,
 * Besucher oder Zugriffe pro Host und Tag als Wärmetabelle (7 oder 30 Tage), sortierbar und auf einen
 * Host einschränkbar, alle 60 s neu. Ein Klick auf eine Zahl zeigt, wer es war (/api/hosts/visitors).
 * Immer ohne Bots und ohne die unter Zugriffe ausgeblendeten Clients; die Liste der ausgeblendeten
 * Clients liegt ohne Core im Browser (localStorage, Schlüssel wie die Einstellung in Core).
 */
(function () {
    'use strict';

    const METRICS = { pages: 'Seitenaufrufe', visitors: 'Besucher', requests: 'Zugriffe' };
    const RANGES = { 7: '7 Tage', 30: '30 Tage' };
    const ESTIMATED = 'geschätzt, vor Einführung der Seitenzählung';
    const HOST_TYPES = ['configured', 'ip', 'none', 'unknown'];
    const HOST_TYPE_LABELS = { ip: 'ohne Host / direkte IP', none: 'ohne Host / direkte IP', unknown: 'unbekannter Name' };
    // Zellen nach Stärke 0..5 (Daily::HEAT), auf jeder Stufe lesbar.
    const HEAT = [
        '',
        'bg-cerulean-50 dark:bg-cerulean-950/50',
        'bg-cerulean-100 dark:bg-cerulean-900/60',
        'bg-cerulean-200 dark:bg-cerulean-800/70',
        'bg-cerulean-300 text-gray-900 dark:bg-cerulean-700 dark:text-white',
        'bg-cerulean-500 text-white dark:bg-cerulean-500',
    ];
    // Pfade, die Schwachstellen-Scanner probieren; nur ein Hinweis, nie ein Urteil (Visitors::SCANNER_PATHS).
    const SCANNER_PATHS = [
        '/wp-login.php', '/wp-admin', '/wp-includes', '/xmlrpc.php', '/.env', '/.git', '/.aws', '/.ssh', '/phpmyadmin', '/pma',
        '/cgi-bin', '/vendor/phpunit', '/actuator', '/server-status', '/hnap1', '/boaform', '/owa', '/autodiscover',
        '/admin.php', '/setup.cgi', '/shell', '/config.json', '/.ds_store', '/solr', '/console',
    ];
    const WEEKDAYS = ['So', 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa'];
    // Ausgeblendete Clients der Seite Zugriffe (in Core die Einstellung proxy_log_hidden_clients).
    const HIDDEN_KEY = 'proxy_log_hidden_clients';
    const MAX_HIDDEN = 20;
    const isDate = (d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d);
    const pad = (n) => String(n).padStart(2, '0');
    const natural = (a, b) => a.localeCompare(b, 'de', { numeric: true, sensitivity: 'base' });

    function readHidden() {
        try {
            const v = JSON.parse(localStorage.getItem(HIDDEN_KEY) || '[]');
            return Array.isArray(v) ? [...new Set(v.map((x) => String(x).trim()).filter((x) => x !== ''))].slice(0, MAX_HIDDEN) : [];
        } catch (e) {
            return [];
        }
    }

    const toDate = (day) => { const [y, m, d] = day.split('-').map(Number); return new Date(y, m - 1, d); };

    function point(p) {
        p = p || {};
        return {
            pages: Math.max(0, Number(p.pages) || 0),
            visitors: Math.max(0, Number(p.visitors) || 0),
            requests: Math.max(0, Number(p.requests) || 0),
            estimated: !!p.estimated,
        };
    }

    /** Antwort von /api/hosts/daily → Tage (älteste zuerst) und je Host Summe und Reihe nach Datum (Daily::normalize). */
    function normalize(json) {
        const hosts = {};
        (json.hosts || []).forEach((h) => {
            if (!h || typeof h !== 'object') return;
            const name = String(h.host || '').trim();
            const type = HOST_TYPES.includes(h.host_type) ? h.host_type : (name === '' ? 'none' : 'configured');
            const series = {};
            (h.series || []).forEach((p) => { if (p && isDate(p.date)) series[p.date] = point(p); });
            hosts[name] = { total: point(h.total), series, type };
        });
        let days = (json.days || []).filter(isDate);
        if (!days.length) days = [...new Set(Object.values(hosts).flatMap((h) => Object.keys(h.series)))];
        days.sort();
        return {
            days,
            hosts,
            since: isDate(json.since_page_tracking) ? json.since_page_tracking : null,
            computed_at: Number(json.computed_at) || null,
        };
    }

    /** Antwort von /api/hosts/visitors → Besucher mit den meisten Seitenaufrufen zuerst (Visitors::normalize). */
    function normalizeVisitors(json) {
        const visitors = [];
        (json.visitors || []).forEach((v) => {
            const ip = v ? String(v.ip || '').trim() : '';
            if (ip === '') return;
            const paths = (v.paths || []).filter((p) => p && typeof p === 'object').map((p) => ({
                ts: Number(p.ts) || 0, method: String(p.method || ''), path: String(p.path || ''),
                status: Number(p.status) || 0, client: String(p.client || ''), referer: String(p.referer || ''),
            })).sort((a, b) => a.ts - b.ts);
            visitors.push({
                ip,
                country: typeof v.country === 'string' ? v.country : '',
                clients: (v.clients || []).map((c) => String(c).trim()).filter((c) => c !== ''),
                is_bot: !!v.is_bot,
                pages: Math.max(0, Number(v.pages) || 0),
                requests: Math.max(0, Number(v.requests) || 0),
                first: Number(v.first) || 0,
                last: Number(v.last) || 0,
                paths,
                paths_truncated: !!v.paths_truncated,
            });
        });
        visitors.sort((a, b) => (b.pages - a.pages) || (b.requests - a.requests));
        return {
            estimated: !!json.estimated,
            visitors,
            total_visitors: Number.isFinite(Number(json.total_visitors)) ? Number(json.total_visitors) : null,
            visitors_truncated: !!json.visitors_truncated,
            host_type: HOST_TYPES.includes(json.host_type) ? json.host_type : null,
        };
    }

    /** Private, Loopback- und Link-Local-Adressen; das Panel nennt ihr Land "LAN". */
    function isLanIp(ip) {
        if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return true;
        const v6 = ip.toLowerCase();
        return v6 === '::1' || /^f[cd][0-9a-f]{2}:/.test(v6) || /^fe[89ab][0-9a-f]:/.test(v6);
    }

    document.addEventListener('alpine:init', () => {
        Alpine.data('views', () => ({
            metrics: METRICS,
            rangeOptions: Object.entries(RANGES).map(([k, v]) => [Number(k), v]),
            typeLabels: HOST_TYPE_LABELS,
            estimatedText: ESTIMATED.charAt(0).toUpperCase() + ESTIMATED.slice(1),
            days: 7,
            metric: 'pages',
            host: '',
            sort: 'total',
            dir: 'desc',
            hidden: [],
            data: { days: [], hosts: {}, since: null, computed_at: null },
            loaded: false,
            error: '',
            busy: false,
            pending: null,
            seq: 0,
            timer: null,
            busyTimer: null,
            // Besucher-Dialog: Host und Tag der angeklickten Zahl, null = zu
            visitHost: null,
            visitDate: null,
            visitAll: false,
            visit: {},
            visitBusy: false,
            visitSeq: 0,

            init() {
                const q = new URLSearchParams(location.search);
                this.days = RANGES[q.get('days')] ? Number(q.get('days')) : 7;
                this.metric = METRICS[q.get('metric')] ? q.get('metric') : 'pages';
                this.host = (q.get('host') || '').trim().slice(0, 253);
                this.dir = q.get('dir') === 'asc' ? 'asc' : 'desc';
                const sort = q.get('sort') || 'total';
                this.sort = sort === 'total' || sort === 'host' || isDate(sort) ? sort : 'total';
                this.hidden = readHidden();
                // Host, Kennzahl und Reihenfolge filtern nur die geladenen Zahlen, ohne neue Anfrage.
                this.$watch('host', () => this.syncUrl());
                this.load(false);
                // kein Abfragen, solange der Dialog offen ist: die Liste änderte sich unter dem Leser
                this.timer = setInterval(() => { if (this.visitHost === null) this.load(false); }, 60000);
            },
            destroy() {
                clearInterval(this.timer);
                clearTimeout(this.busyTimer);
            },

            syncUrl() {
                const q = pf.query({
                    days: this.days === 7 ? '' : this.days, metric: this.metric === 'pages' ? '' : this.metric, host: this.host,
                    sort: this.sort === 'total' ? '' : this.sort, dir: this.dir === 'desc' ? '' : this.dir,
                });
                history.replaceState(null, '', location.pathname + q);
            },

            /** Daily::load: immer ohne Bots und ohne die ausgeblendeten Clients. */
            async load(user, what) {
                const seq = ++this.seq;
                if (user) {
                    this.pending = what || null;
                    clearTimeout(this.busyTimer);
                    this.busyTimer = setTimeout(() => { if (seq === this.seq) this.busy = true; }, 150);
                }
                try {
                    const d = await pk95.api('/api/hosts/daily' + pf.query({ days: this.days, hide_bots: true, exclude_client: this.hidden }));
                    if (seq !== this.seq) return;
                    this.data = normalize(d || {});
                    this.error = '';
                } catch (err) {
                    if (seq !== this.seq) return;
                    if (err.status !== 401) this.error = err.message;
                }
                this.loaded = true;
                clearTimeout(this.busyTimer);
                this.busy = false;
                this.pending = null;
            },

            setDays(k) {
                if (k === this.days) return;
                this.days = k;
                if (isDate(this.sort)) this.sort = 'total';
                this.syncUrl();
                this.load(true, 'days');
            },
            setMetric(k) {
                // rechnet nur neu, die Zahlen aller Kennzahlen sind schon da
                this.metric = k;
                this.syncUrl();
            },
            sortBy(key) {
                if (this.sort === key) this.dir = this.dir === 'asc' ? 'desc' : 'asc';
                else [this.sort, this.dir] = [key, key === 'host' ? 'asc' : 'desc'];
                this.syncUrl();
            },
            ariaSort(key) {
                return this.sort === key ? (this.dir === 'asc' ? 'ascending' : 'descending') : 'none';
            },
            arrow(key) {
                return this.sort === key ? (this.dir === 'asc' ? '↑' : '↓') : '';
            },

            /** Zeilen der Tabelle wie Views::render: sortiert, eingerichtete Hosts zuerst. */
            get rows() {
                const m = this.metric;
                const days = this.data.days;
                let rows = [];
                for (const [name, h] of Object.entries(this.data.hosts)) {
                    if (this.host !== '' && name !== this.host) continue;
                    const values = {};
                    days.forEach((day) => { values[day] = h.series[day] ? h.series[day][m] : 0; });
                    rows.push({ host: name, type: h.type || 'configured', values, total: h.total[m], series: h.series });
                }
                const sort = this.sort;
                rows.sort((a, b) => {
                    if (sort === 'host') return natural(a.host, b.host);
                    if (sort === 'total') return (a.total - b.total) || natural(b.host, a.host);
                    return ((a.values[sort] || 0) - (b.values[sort] || 0)) || (a.total - b.total);
                });
                if (this.dir === 'desc') rows.reverse();
                rows = [...rows.filter((r) => r.type === 'configured'), ...rows.filter((r) => r.type !== 'configured')];
                return rows;
            },
            get dayTotals() {
                const rows = this.rows;
                const out = {};
                this.data.days.forEach((day) => { out[day] = rows.reduce((s, r) => s + r.values[day], 0); });
                return out;
            },
            get total() {
                return Object.values(this.dayTotals).reduce((s, n) => s + n, 0);
            },
            get estimated() {
                const out = {};
                const hosts = Object.values(this.data.hosts);
                this.data.days.forEach((day) => { out[day] = hosts.some((h) => h.series[day] && h.series[day].estimated); });
                return out;
            },
            /** Maßstab der Wärmetabelle über die Zellen der gezeigten Hosts, nicht die Summen. */
            get max() {
                return Math.max(1, ...this.rows.map((r) => Math.max(0, ...Object.values(r.values))));
            },
            get hostOptions() {
                const names = Object.keys(this.data.hosts).filter((n) => n !== '').sort(natural);
                if (this.host !== '' && !names.includes(this.host)) names.push(this.host);
                return names.map((n) => ({ value: n, label: n, hint: this.data.hosts[n] ? pf.num(this.data.hosts[n].total[this.metric]) : undefined }));
            },

            heatClass(level) {
                return HEAT[level];
            },
            /** Daily::heat: Wurzel-Skala, damit kleine Hosts neben großen sichtbar bleiben. */
            cellClass(r, day) {
                const v = r.values[day];
                const p = r.series[day];
                const heat = v <= 0 ? HEAT[0] : HEAT[Math.max(1, Math.min(5, Math.ceil(5 * Math.sqrt(v / this.max))))];
                return heat + (p && p.estimated ? ' italic' : '');
            },
            tip(day, p) {
                return this.label(day) + ': ' + pf.num(p.pages) + ' Seitenaufrufe, ' + pf.num(p.visitors) + ' Besucher, '
                    + pf.num(p.requests) + ' Zugriffe' + (p.estimated ? '\n' + this.estimatedText : '');
            },
            hostLabel(host) {
                return host === '' ? 'ohne Host-Header' : host;
            },
            /** 14.11. */
            label(day) {
                const d = toDate(day);
                return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.';
            },
            /** Sa */
            weekday(day) {
                return WEEKDAYS[toDate(day).getDay()];
            },
            /** 14.11.2026 */
            dateLong(day) {
                return pf.date(toDate(day));
            },

            // --- Besucher-Dialog ---

            showVisitors(host, date) {
                if (!isDate(date)) return;
                this.visitHost = String(host).trim().slice(0, 253);
                this.visitDate = date;
                this.visitAll = false;
                this.visit = { loaded: false, error: null, estimated: false, visitors: [], total_visitors: null, visitors_truncated: false, host_type: null };
                this.loadVisitors(false);
            },
            closeVisitors() {
                this.visitHost = null;
                this.visitDate = null;
                this.visitSeq++;
            },
            setVisitAll(all) {
                if (all === this.visitAll) return;
                this.visitAll = all;
                this.loadVisitors(true);
            },
            async loadVisitors(user) {
                const seq = ++this.visitSeq;
                const [host, date] = [this.visitHost, this.visitDate];
                if (user) this.visitBusy = true;
                try {
                    const d = await pk95.api('/api/hosts/visitors' + pf.query({ date, hide_bots: true, pages_only: this.visitAll ? '0' : '1', exclude_client: this.hidden })
                        + '&host=' + encodeURIComponent(host));
                    if (seq !== this.visitSeq) return;
                    const v = normalizeVisitors(d || {});
                    const known = this.data.hosts[host];
                    v.host_type = v.host_type || (known ? known.type : null);
                    // das Panel kennt den Tag vielleicht noch nicht als geschätzt, die Tabelle schon
                    v.estimated = v.estimated || !!(known && known.series[date] && known.series[date].estimated);
                    this.visit = Object.assign({ loaded: true, error: null }, v);
                } catch (err) {
                    if (seq !== this.visitSeq) return;
                    if (err.status !== 401) this.visit = Object.assign({}, this.visit, { loaded: true, error: err.message });
                }
                this.visitBusy = false;
            },
            visitSummary() {
                const people = this.visit.visitors;
                return pf.plural(people.length, 'Besucher', 'Besucher') + ' · ' + pf.num(people.reduce((s, v) => s + v.pages, 0)) + ' Seitenaufrufe · '
                    + pf.num(people.reduce((s, v) => s + v.requests, 0)) + ' Zugriffe';
            },
            clock(ms) {
                if (!(ms > 0)) return '–';
                const t = new Date(ms);
                return pad(t.getHours()) + ':' + pad(t.getMinutes()) + ':' + pad(t.getSeconds());
            },
            isLan(v) {
                return v.country === 'LAN' || isLanIp(v.ip);
            },
            /** Beobachtungen, die beim Einschätzen helfen, keine Urteile (Visitors::hints). */
            hints(v) {
                const hints = [];
                // eine Seite mit ihren Dateien sind oft 20 bis 60 Zugriffe: auffällig sind nur viele ohne (fast) jede Seite
                if (v.pages <= 2 && v.requests >= 50) hints.push('Viele Zugriffe, wenige Seiten');
                const statuses = v.paths.map((p) => p.status);
                if (statuses.length && Math.min(...statuses) >= 400) hints.push('Nur Fehlerstatus');
                const scanner = v.paths.some((p) => {
                    const path = p.path.split('?')[0].toLowerCase();
                    return SCANNER_PATHS.some((scan) => path === scan || path.startsWith(scan + '/') || (scan.includes('.') && path.startsWith(scan)));
                });
                if (scanner) hints.push('Typische Scanner-Pfade');
                if (v.is_bot) hints.push('Als Bot erkannt');
                return hints;
            },

            /** "Client ausblenden": in die Liste der Seite Zugriffe (AccessLog::hideRemembered). */
            async hideClient(name) {
                name = String(name).trim();
                const hidden = readHidden();
                if (name === '' || hidden.includes(name)) return;
                if (name.includes(',')) {
                    pk95.notice('error', '„' + name + '“ enthält ein Komma und lässt sich deshalb nicht ausblenden.');
                    return;
                }
                if (hidden.length >= MAX_HIDDEN) {
                    pk95.notice('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
                    return;
                }
                try {
                    localStorage.setItem(HIDDEN_KEY, JSON.stringify([...hidden, name]));
                } catch (e) {
                    pk95.notice('error', 'Der Browser speichert die Auswahl nicht.');
                    return;
                }
                this.hidden = readHidden();
                pk95.notice('success', '„' + name + '“ ist ausgeblendet, auch in den Zugriffen und Aufrufen.');
                this.visitBusy = true;
                await Promise.all([this.load(false), this.loadVisitors(true)]);
            },
        }));
    });
})();
