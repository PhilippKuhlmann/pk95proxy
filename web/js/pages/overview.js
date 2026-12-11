/*
 * Seite Übersicht wie in Core (app/Modules/Proxy/Overview.php, WafToday.php, resources/js/proxy-map.js):
 * Kacheln, Anfragen und Datenmenge im Zeitverlauf (SVG), Weltkarte, Ranglisten und die Web-Firewall
 * von heute. Zeitraum, Host und Bot-Filter stehen in der Adresse; neu geladen wird alle 10 s
 * (1 Std.) bzw. 30 s. Die Diagramme rechnet Core auf dem Server, hier rechnet sie der Browser.
 */
(function () {
    'use strict';

    const RANGES = { '1h': '1 Std.', '24h': '24 Std.', '7d': '7 Tage', '30d': '30 Tage' };
    const SERIES = {
        s2xx: ['2xx Erfolg', 'fill-cerulean-600', 'bg-cerulean-600'],
        s3xx: ['3xx Weiterleitung', 'fill-cerulean-300', 'bg-cerulean-300'],
        s4xx: ['4xx Client-Fehler', 'fill-amber-500', 'bg-amber-500'],
        s5xx: ['5xx Server-Fehler', 'fill-rose-500', 'bg-rose-500'],
    };
    const LISTS = ['series', 'hosts', 'paths', 'ips', 'countries', 'clients', 'protos', 'statuses', 'referers'];
    // Farben der Karte wie in Core (dort als CSS-Variablen in einem <style>; hier per CSSOM gesetzt, CSP).
    const MAP_COLORS = {
        light: ['#f9fafb', '#e5e7eb', '#cfe5fb', '#9ccbf5', '#5fa9ec', '#2283d9', '#0b5cab'],
        dark: ['#1f2937', '#374151', '#1e3a5f', '#1f5a92', '#2b7bc4', '#4f9de6', '#8cc4f7'],
    };
    const NS = 'http://www.w3.org/2000/svg';

    const pad = (n) => String(n).padStart(2, '0');
    /** 08.11., 14:03 */
    const dayTime = (ms) => { const t = new Date(ms); return pad(t.getDate()) + '.' + pad(t.getMonth() + 1) + '., ' + pad(t.getHours()) + ':' + pad(t.getMinutes()); };
    /** 08.11. */
    const dayLabel = (ms) => { const t = new Date(ms); return pad(t.getDate()) + '.' + pad(t.getMonth() + 1) + '.'; };
    const round1 = (v) => Math.round(v * 10) / 10;

    function niceStep(max, ticks) {
        if (max <= 0) return 1;
        const raw = max / ticks;
        const pow = 10 ** Math.floor(Math.log10(raw));
        const n = raw / pow;
        const nice = n <= 1 ? 1 : (n <= 2 ? 2 : (n <= 5 ? 5 : 10));
        return Math.max(1, nice * pow);
    }

    function bucketEnd(b, bucketMs) {
        return b.end ? b.end : b.ts + bucketMs;
    }

    /** "08.11. 14:00 bis 15:00" wie Overview::bucketLabel. */
    function bucketLabel(ts, bucketMs, end) {
        const e = new Date(end || ts + bucketMs);
        const until = pad(e.getHours()) + ':' + pad(e.getMinutes());
        return (bucketMs >= 3600000 ? pf.stamp(ts).slice(0, 12) : pf.time(ts)) + ' bis ' + until;
    }

    /** Geometrie eines gestapelten Balkendiagramms wie Overview::bars. */
    function bars(series, keys, bucketMs, width, height, left, ticks, axis) {
        const m = { top: 8, right: 4, bottom: 22, left };
        const plotW = width - m.left - m.right;
        const plotH = height - m.top - m.bottom;
        let max = 0;
        series.forEach((b) => { max = Math.max(max, keys.reduce((s, k) => s + (b[k] || 0), 0)); });
        const step = niceStep(max, ticks);
        const top = Math.max(step, Math.ceil(max / step) * step);
        const y = (v) => m.top + plotH - (v / top) * plotH;
        const n = Math.max(1, series.length);
        const slot = plotW / n;
        const barW = Math.min(24, Math.max(2, slot - (slot > 6 ? 3 : 1)));

        const grid = [];
        for (let v = 0; v <= top + 0.001; v += step) grid.push({ y: round1(y(v)) + 0.5, label: axis(v), base: v === 0 });
        const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(plotW / 70))));
        const labels = [];
        const out = [];
        series.forEach((b, i) => {
            if (i % every === 0) {
                labels.push({ x: round1(m.left + slot * i + slot / 2), text: bucketMs >= 3 * 3600000 ? dayLabel(b.ts) : pf.time(b.ts) });
            }
            const x = m.left + slot * i + (slot - barW) / 2;
            let acc = 0;
            const segs = [];
            keys.forEach((k) => {
                const v = b[k] || 0;
                if (v <= 0) return;
                const y0 = y(acc);
                const y1 = y(acc + v);
                acc += v;
                segs.push({ key: k, x: round1(x), y: round1(y1), w: round1(barW), h: round1(Math.max(1, y0 - y1 - (segs.length && y0 - y1 > 3 ? 2 : 0))) });
            });
            out.push({ band: { x: round1(m.left + slot * i), w: round1(slot) }, segs, b, end: bucketEnd(b, bucketMs) });
        });
        return { width, height, m, plotH, grid, labels, bars: out };
    }

    function el(name, attrs, parent) {
        const e = document.createElementNS(NS, name);
        for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
        if (parent) parent.append(e);
        return e;
    }

    /** Zeichnet Achsen, Beschriftung und Balken; tip(bar) liefert den Tooltip, fill(seg, last) die Balken. */
    function drawChart(svg, c, labelY, tip, seg) {
        svg.setAttribute('viewBox', '0 0 ' + c.width + ' ' + c.height);
        svg.replaceChildren();
        c.grid.forEach((g) => {
            el('line', { x1: c.m.left, x2: c.width - c.m.right, y1: g.y, y2: g.y,
                class: g.base ? 'stroke-gray-300 dark:stroke-gray-600' : 'stroke-gray-100 dark:stroke-gray-700' }, svg);
            el('text', { x: c.m.left - 8, y: g.y + 4, 'text-anchor': 'end', class: 'fill-current text-[11px]' }, svg).textContent = g.label;
        });
        c.labels.forEach((l) => {
            el('text', { x: l.x, y: c.height - labelY, 'text-anchor': 'middle', class: 'fill-current text-[11px]' }, svg).textContent = l.text;
        });
        c.bars.forEach((bar) => {
            const g = el('g', { class: 'group', 'data-tip': tip(bar) }, svg);
            el('rect', { x: bar.band.x, y: c.m.top, width: bar.band.w, height: c.plotH + 1, class: 'fill-transparent group-hover:fill-gray-100 dark:group-hover:fill-gray-700/50' }, g);
            bar.segs.forEach((s, i) => el('rect', Object.assign({ 'pointer-events': 'none' }, seg(s, i === bar.segs.length - 1)), g));
        });
    }

    // Kartendaten (Natural Earth): groß und unveränderlich, darum nur einmal geholt.
    let worldData = null;
    let worldPromise = null;
    function loadWorld() {
        worldPromise = worldPromise || fetch('/world.json', { credentials: 'same-origin' }).then((r) => {
            if (!r.ok) throw new Error('Fehler ' + r.status);
            return r.json();
        }).then((w) => { worldData = w; return w; }).catch((e) => { worldPromise = null; throw e; });
        return worldPromise;
    }

    const isDark = () => document.documentElement.classList.contains('dark');
    const midnight = () => { const t = new Date(); t.setHours(0, 0, 0, 0); return t.getTime(); };

    document.addEventListener('alpine:init', () => {
        Alpine.data('overview', () => ({
            ranges: RANGES,
            series: SERIES,
            range: '24h',
            host: '',
            hideBots: false,
            d: null,
            security: null,
            configured: [],
            waf: null,
            bansToday: null,
            loaded: false,
            loadError: '',
            busy: false,
            pendingRange: null,
            mapView: 'world',
            mapReady: false,
            mapError: '',
            mapTip: null,
            mapOff: '',
            seq: 0,
            timer: null,
            busyTimer: null,
            themeObserver: null,

            init() {
                const q = new URLSearchParams(location.search);
                this.range = RANGES[q.get('range')] ? q.get('range') : '24h';
                this.host = (q.get('host') || '').trim().slice(0, 253);
                this.hideBots = q.get('hide_bots') === '1';
                try { if (localStorage.getItem('proxypanel-map') === 'europe') this.mapView = 'europe'; } catch (e) { /* optional */ }
                this.$watch('host', () => this.reload(true));
                this.$watch('hideBots', () => this.reload(true));
                this.reload(false);
                this.schedule();
            },
            destroy() {
                clearInterval(this.timer);
                clearTimeout(this.busyTimer);
                if (this.themeObserver) this.themeObserver.disconnect();
            },

            schedule() {
                clearInterval(this.timer);
                this.timer = setInterval(() => this.reload(false), this.range === '1h' ? 10000 : 30000);
            },

            setRange(k) {
                if (!RANGES[k] || k === this.range) return;
                this.range = k;
                this.pendingRange = k;
                this.schedule();
                this.reload(true);
            },

            syncUrl() {
                const q = pf.query({ range: this.range === '24h' ? '' : this.range, host: this.host, hide_bots: this.hideBots });
                history.replaceState(null, '', location.pathname + q);
            },

            /** user: vom Benutzer ausgelöst, dunkelt den Bereich ab; sonst Abfrage im Hintergrund. */
            async reload(user) {
                const seq = ++this.seq;
                if (user) {
                    this.syncUrl();
                    clearTimeout(this.busyTimer);
                    this.busyTimer = setTimeout(() => { if (seq === this.seq) this.busy = true; }, 150);
                }
                const q = pf.query({ range: this.range, host: this.host, hide_bots: this.hideBots });
                const [stats, security, hosts, wafStatus, wafStats] = await Promise.allSettled([
                    pk95.api('/api/stats' + q),
                    pk95.api('/api/security'),
                    pk95.api('/api/hosts'),
                    pk95.api('/api/waf/status'),
                    pk95.api('/api/waf/stats' + pf.query({ from: midnight() })),
                ]);
                if (seq !== this.seq) return;

                if (stats.status === 'fulfilled') {
                    const d = stats.value || {};
                    LISTS.forEach((k) => { d[k] = Array.isArray(d[k]) ? d[k] : []; });
                    this.d = d;
                    this.loadError = '';
                } else if (stats.reason && stats.reason.status !== 401) {
                    this.d = null;
                    this.loadError = stats.reason.message;
                }
                this.security = security.status === 'fulfilled' && security.value ? security.value : null;
                this.bansToday = this.security && Array.isArray(this.security.bans)
                    ? this.security.bans.filter((b) => (b.created_at || 0) >= midnight()).length : null;

                const list = hosts.status === 'fulfilled' && Array.isArray(hosts.value) ? hosts.value : [];
                const configured = [...new Set(list.flatMap((h) => h.domains || []))].sort();
                if (this.host !== '' && !configured.includes(this.host)) configured.unshift(this.host);
                this.configured = configured;

                // Web-Firewall heute (WafToday): ohne WAF-Modul keine Karte, ein Fehler lässt die Zahlen leer.
                if (wafStatus.status === 'fulfilled' && wafStatus.value && wafStatus.value.module !== false) {
                    const st = wafStatus.status === 'fulfilled' && wafStats.status === 'fulfilled' && wafStats.value ? wafStats.value : null;
                    const hits = st && st.hits !== undefined ? Number(st.hits) : null;
                    const blocks = hits === null ? null : Number(st.blocks || 0);
                    this.waf = {
                        active: (wafStatus.value.hosts || []).some((h) => (h.mode || 'off') !== 'off'),
                        blocked: blocks,
                        detected: hits === null ? null : Math.max(0, hits - blocks),
                    };
                } else {
                    this.waf = null;
                }

                this.loaded = true;
                if (user) {
                    clearTimeout(this.busyTimer);
                    this.busy = false;
                    this.pendingRange = null;
                }
            },

            get hostOptions() {
                return this.configured.map((n) => ({ value: n, label: n }));
            },

            dayTime,

            securityText() {
                const s = this.security;
                const list = (s.mode === 'allow' ? s.allowed : s.blocked) || [];
                const parts = [];
                if (list.length) parts.push(s.mode === 'allow' ? 'nur ' + pf.plural(list.length, 'Land', 'Länder') + ' frei' : 'dazu ' + pf.plural(list.length, 'Land', 'Länder'));
                if (s.blocklist_networks) parts.push(pf.num(s.blocklist_networks) + ' Netze aus Blocklisten');
                if (!(s.guard && s.guard.enabled)) parts.push('Automatik aus');
                return parts.length ? parts.join(', ') : 'aktuell, alle Hosts';
            },

            wafUrl(tab, filters) {
                return '/waf' + pf.query(Object.assign({ tab }, filters || {}));
            },

            /** Zugriffe mit demselben Zeitraum, Host und Bot-Filter (Overview::logLink). */
            logLink(params) {
                const p = Object.assign({}, params);
                if (this.host !== '' && p.host === undefined) p.host = this.host;
                if (this.hideBots) p.hide_bots = '1';
                if (this.d && this.d.from > 0) p.from = String(this.d.from);
                return '/log' + pf.query(p);
            },

            bucketEnd(b) {
                return bucketEnd(b, this.d.bucket_ms);
            },
            bucketLabel(b) {
                return bucketLabel(b.ts, this.d.bucket_ms, this.bucketEnd(b));
            },
            tableRows() {
                return this.d.series.filter((b) => b.requests > 0).reverse();
            },

            drawRequests(svg) {
                const d = this.d;
                if (!d) return;
                const axis = (v) => (v >= 1e6 ? pf.dec(v / 1e6) + ' M' : (v >= 10000 ? pf.dec(v / 1e3) + ' T' : pf.num(v)));
                const c = bars(d.series, Object.keys(SERIES), d.bucket_ms, 1000, 240, 46, 4, axis);
                drawChart(svg, c, 6, (bar) => {
                    const b = bar.b;
                    const tip = [bucketLabel(b.ts, d.bucket_ms, bar.end), pf.num(b.requests) + ' gesamt'];
                    for (const [k, [label]] of Object.entries(SERIES)) tip.push(pf.num(b[k] || 0) + ' ' + label);
                    tip.push(pf.bytes(b.bytes) + ' Download');
                    return tip.join('\n');
                }, (s, last) => ({ x: s.x, y: s.y, width: s.w, height: s.h, rx: last ? Math.min(4, s.w / 2) : 0, class: SERIES[s.key][1] }));
            },

            drawBytes(svg, key, title) {
                const d = this.d;
                if (!d) return;
                const c = bars(d.series, [key], d.bucket_ms, 600, 150, 58, 3, (v) => pf.bytes(v));
                drawChart(svg, c, 5, (bar) => {
                    const missing = key === 'bytes_in' && bar.end <= d.upload_since;
                    return bucketLabel(bar.b.ts, d.bucket_ms, bar.end) + '\n' + (missing ? '– noch nicht erfasst' : pf.bytes(bar.b[key]) + ' ' + title);
                }, (s) => ({ x: s.x, y: s.y, width: Math.min(16, s.w), height: s.h, rx: Math.min(4, s.w / 2), class: 'fill-cerulean-500' }));
            },

            // --- Weltkarte (proxy-map.js) ---

            initMap() {
                this.applyMapColors();
                this.themeObserver = this.themeObserver || new MutationObserver(() => this.applyMapColors());
                this.themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
                loadWorld().then(() => { this.mapReady = true; }).catch((e) => { this.mapError = 'Karte konnte nicht geladen werden: ' + e.message; });
            },
            applyMapColors() {
                const box = this.$refs.map;
                if (!box) return;
                (isDark() ? MAP_COLORS.dark : MAP_COLORS.light).forEach((c, i) => {
                    box.style.setProperty(i === 0 ? '--proxy-map-line' : '--proxy-map-' + (i - 1), c);
                });
            },
            setMapView(v) {
                this.mapView = v;
                try { localStorage.setItem('proxypanel-map', v); } catch (e) { /* optional */ }
            },
            mapCounts() {
                const counts = {};
                ((this.d && this.d.countries) || []).forEach((c) => { counts[c.key] = c.count; });
                return counts;
            },
            mapMax() {
                return Math.max(0, ...Object.values(this.mapCounts()));
            },

            drawMap(svg) {
                const view = this.mapView;
                const counts = this.mapCounts();
                const total = this.d ? this.d.requests : 0;
                if (!this.mapReady || !worldData) return;
                const key = view + '|' + JSON.stringify(counts);
                if (svg.dataset.key === key) return;
                svg.dataset.key = key;
                const w = worldData;
                const max = Object.entries(counts).filter(([c]) => w.countries[c]).reduce((m, [, n]) => Math.max(m, n), 0);
                const step = (n) => Math.max(1, Math.ceil((Math.log(n + 1) / Math.log(max + 1)) * 5));
                svg.setAttribute('viewBox', w[view].join(' '));
                svg.replaceChildren();
                const add = (d, level, code) => {
                    const p = el('path', { d, fill: 'var(--proxy-map-' + level + ')', stroke: 'var(--proxy-map-line)', 'stroke-width': '0.3' }, svg);
                    if (code) {
                        p.dataset.c = code;
                        if (counts[code]) p.setAttribute('class', 'cursor-pointer');
                    }
                };
                w.unnamed.forEach((d) => add(d, 0));
                for (const [code, d] of Object.entries(w.countries)) add(d, counts[code] ? step(counts[code]) : 0, code);

                const tipFor = (e) => {
                    const code = e.target.dataset && e.target.dataset.c;
                    if (!code) { this.mapTip = null; return; }
                    const n = counts[code] || 0;
                    const r = this.$refs.mapBox.getBoundingClientRect();
                    const pct = total ? (n / total) * 100 : 0;
                    const pctText = pct > 0 && pct < 0.1 ? '<0,1' : pct.toLocaleString('de-DE', { maximumFractionDigits: 1 });
                    this.mapTip = {
                        x: Math.max(0, e.clientX - r.left + 12),
                        y: Math.max(0, e.clientY - r.top - 36),
                        text: pf.country(code) + ': ' + n.toLocaleString('de-DE') + ' Anfragen (' + pctText + ' %)',
                    };
                };
                svg.onpointermove = tipFor;
                svg.onpointerdown = tipFor;
                svg.onclick = (e) => {
                    const code = e.target.dataset && e.target.dataset.c;
                    if (code && counts[code]) location.href = this.logLink({ country: code });
                };
                const off = Object.entries(counts).filter(([c]) => !w.countries[c]);
                this.mapOff = off.length
                    ? 'Nicht auf der Karte: ' + off.map(([c, n]) => pf.country(c) + ' ' + n.toLocaleString('de-DE')).join(', ')
                    : '';
            },

            // --- Ranglisten (partials/top-card.blade.php) ---

            barWidth(it, items) {
                const max = items.reduce((m, x) => Math.max(m, x.count), 0);
                return max ? round1((it.count / max) * 100) : 0;
            },
            countryCard() {
                return { title: 'Länder', items: this.d.countries.slice(0, 10), label: (k) => pf.label(k), href: (k) => this.logLink({ country: k }) };
            },
            topCards() {
                const d = this.d;
                const id = (k) => k;
                const known = new Set(this.configured);
                const cards = [];
                if (!this.host) {
                    cards.push({ title: 'Hosts', items: d.hosts, label: (k) => k || '(ohne Hostname)', href: (k) => this.logLink({ host: k }), unknown: (k) => !known.has(k) });
                }
                cards.push(
                    { title: 'Pfade', items: d.paths, label: id, href: (k) => this.logLink({ path: k }) },
                    { title: 'IP-Adressen', items: d.ips, label: id, href: (k) => this.logLink({ ip: k }) },
                    { title: 'Clients', items: d.clients, label: id, href: (k) => this.logLink({ client: k }) },
                    { title: 'HTTP-Versionen', items: d.protos, label: id, href: (k) => this.logLink({ proto: k }) },
                    { title: 'Statuscodes', items: d.statuses, label: id, href: (k) => this.logLink({ status: k }) },
                    { title: 'Verweise', items: d.referers, label: id, href: (k) => this.logLink({ referer: k }) },
                );
                return cards;
            },
        }));
    });
})();
