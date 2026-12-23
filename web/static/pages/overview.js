/*
 * Overview (Core: overview.templ, charts.templ, WafToday): problems on top, each with the way to fix
 * it; key figures that lead to their page; requests and data volume over time (pk95ui.chart, with
 * the exact values as a table); the world map and the top lists. Range, host and bots stay in the
 * address (?range=, ?host=, ?hide_bots=1). The figures come anew every 10 s (1 Std.) or 30 s, the
 * state of Caddy, hosts and web firewall at most every 30 s.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const RANGES = { '1h': '1 Std.', '24h': '24 Std.', '7d': '7 Tage', '30d': '30 Tage' };
    // the status classes from below; blue and grey keep the yellow and red away from any green
    const CLASSES = [['s2xx', '2xx Erfolg', 'blue'], ['s3xx', '3xx Weiterleitung', 'gray'], ['s4xx', '4xx Client-Fehler', 'yellow'], ['s5xx', '5xx Server-Fehler', 'red']];
    const LISTS = ['series', 'hosts', 'paths', 'ips', 'countries', 'clients', 'protos', 'statuses', 'referers'];
    const RARELY = 'Lange Zeiträume werden seltener neu berechnet, um den Server zu schonen.';
    const DIRECTIONS = 'Download: von deinen Diensten zu den Besuchern. Upload: von den Besuchern zu deinen Diensten.';
    const STRANGER = 'Dieser Hostname ist nicht eingerichtet. Solche Anfragen erhalten eine 404.';
    const PENDING = 'Caddy holt das Zertifikat noch. Der Hostname muss per DNS auf diesen Server zeigen und Port 80 muss aus dem Internet erreichbar sein.';
    const MAP_KEY = 'pk95proxy-map';
    const SIDE_MS = 30000;

    const pad = (n) => String(n).padStart(2, '0');
    const dayTime = (ms) => { const t = new Date(ms); return pad(t.getDate()) + '.' + pad(t.getMonth() + 1) + '., ' + pad(t.getHours()) + ':' + pad(t.getMinutes()); };
    const midnight = () => { const t = new Date(); t.setHours(0, 0, 0, 0); return t.getTime(); };
    const share = (part, all) => px.pct(all ? (part / all) * 100 : 0);

    // ------------------------------------------------------------------ state

    const state = {
        range: RANGES[px.param('range')] ? px.param('range') : '24h',
        host: px.param('host').trim().slice(0, 253),
        hideBots: px.param('hide_bots') === '1',
        mapView: 'world',
        d: null, security: null, bansToday: null, waf: null, wafErrors: [], domains: [], hosts: [], checks: [], caddy: null,
        seq: 0, sideAt: 0, statsAt: 0, drawn: {},
    };
    try { if (localStorage.getItem(MAP_KEY) === 'europe') state.mapView = 'europe'; } catch { /* optional */ }

    const body = $('[data-ov-body]');
    const ranges = $('[data-ov-range]');
    const hostSelect = $('[data-ov-host]');
    const bots = $('[data-ov-bots]');
    const mapViews = $('[data-ov-mapview]');
    bots.checked = state.hideBots;
    const pressed = (group, value) => $$('button', group).forEach((b) => b.setAttribute('aria-pressed', String(b.value === value)));
    pressed(ranges, state.range);
    pressed(mapViews, state.mapView);

    // ------------------------------------------------------------------ loading

    async function loadSide() {
        const [security, hosts, wafStatus, wafStats, status, checks] = await Promise.allSettled([
            px.api('/api/security'),
            px.api('/api/hosts'),
            px.api('/api/waf/status'),
            px.api('/api/waf/stats' + px.query({ from: midnight() })),
            px.api('/api/status'),
            px.api('/api/hosts/checks'),
        ]);
        const ok = (r) => (r.status === 'fulfilled' ? r.value : null);
        state.security = ok(security);
        state.bansToday = state.security && Array.isArray(state.security.bans)
            ? state.security.bans.filter((b) => (b.created_at || 0) >= midnight()).length : null;
        state.hosts = Array.isArray(ok(hosts)) ? ok(hosts) : state.hosts;
        state.domains = [...new Set(state.hosts.flatMap((h) => h.domains || []))].sort();
        // Web-Firewall heute (WafToday): without the WAF module no figures, an error leaves them empty
        const ws = ok(wafStatus);
        if (ws && ws.module !== false) {
            const st = ok(wafStats);
            const hits = st && st.hits !== undefined ? Number(st.hits) : null;
            const blocks = hits === null ? null : Number(st.blocks || 0);
            state.waf = { active: (ws.hosts || []).some((h) => (h.mode || 'off') !== 'off'), blocked: blocks, detected: hits === null ? null : Math.max(0, hits - blocks) };
            state.wafErrors = (ws.hosts || []).filter((h) => String(h.error || '').trim() !== '');
        } else {
            state.waf = null;
            state.wafErrors = [];
        }
        const st = ok(status);
        state.caddy = st ? st.caddy_ok !== false : state.caddy;
        state.checks = Array.isArray(ok(checks)) ? ok(checks) : state.checks;
        state.sideAt = Date.now();
    }

    let dimTimer = null;
    let slowTimer = null;
    // load: the figures; user: a range or filter changed, the content dims until they are there
    async function load(user) {
        const seq = ++state.seq;
        if (user) {
            setParams();
            clearTimeout(dimTimer);
            clearTimeout(slowTimer);
            dimTimer = setTimeout(() => { if (seq === state.seq) body.setAttribute('aria-busy', 'true'); }, 150);
            slowTimer = setTimeout(() => { if (seq === state.seq) $('[data-ov-sub]').textContent = 'Lange Zeiträume brauchen etwas …'; }, 1500);
        }
        const side = Date.now() - state.sideAt >= SIDE_MS ? loadSide() : null;
        let failed = null;
        try {
            const d = await px.api('/api/stats' + px.query({ range: state.range, host: state.host, hide_bots: state.hideBots }));
            if (seq !== state.seq) return;
            LISTS.forEach((k) => { d[k] = Array.isArray(d[k]) ? d[k] : []; });
            state.d = d;
            state.statsAt = Date.now();
        } catch (e) {
            failed = e;
        }
        if (side) await side;
        if (seq !== state.seq) return;
        clearTimeout(dimTimer);
        clearTimeout(slowTimer);
        body.removeAttribute('aria-busy');
        if (failed && (failed.status !== 0 || !state.d)) px.loadFailed(failed.message);
        else if (!failed) px.loaded();
        render();
        if (failed) throw failed;
    }

    function setParams() {
        px.setParams({ range: state.range === '24h' ? '' : state.range, host: state.host, hide_bots: state.hideBots ? '1' : '' });
    }

    // ------------------------------------------------------------------ links

    // logLink: the requests with the same range, host and bot filter (Overview::logLink)
    function logLink(params) {
        const p = Object.assign({}, params);
        if (state.host !== '' && p.host === undefined) p.host = state.host;
        if (state.hideBots) p.hide_bots = '1';
        if (state.d && state.d.from > 0) p.from = String(state.d.from);
        return '/log' + px.query(p);
    }
    const wafLink = (tab, filters) => '/waf' + px.query(Object.assign({ tab }, filters || {}));

    // ------------------------------------------------------------------ problems

    const hostName = (id) => (state.hosts.find((h) => String(h.id) === String(id))?.domains || [])[0] || 'Host ' + id;
    const daysLeft = (notAfter) => Math.floor((notAfter - Date.now() / 1000) / 86400);
    const note = (tone, title, text, href, button) => html`<div class="pk-note pk-note--${tone}"${tone === 'red' ? px.raw(' role="alert"') : ''}><div><b>${title}</b>${text}</div>${href ? html`<a class="pk-btn pk-btn--plain pk-btn--small" href="${href}">${button}</a>` : ''}</div>`;
    const names = (list) => (list.length <= 3 ? list.join(', ') : list.slice(0, 3).join(', ') + ' und ' + px.num(list.length - 3) + ' weitere');

    function problems() {
        const out = [];
        if (state.caddy === false) {
            out.push(note('red', 'Caddy ist nicht erreichbar', 'PK95 Proxy erreicht die Admin-Schnittstelle von Caddy nicht. Änderungen an Hosts kommen dort erst an, wenn Caddy wieder antwortet.', '/settings', 'Einstellungen ansehen'));
        }
        const hosts = new Map(state.hosts.map((h) => [String(h.id), h]));
        const down = state.checks.filter((c) => {
            const h = hosts.get(String(c.host_id));
            return h && h.enabled && h.kind === 'proxy' && !h.maintenance && c.upstream_known && !c.upstream_up;
        });
        if (down.length === 1) {
            out.push(note('red', 'Ziel von ' + hostName(down[0].host_id) + ' nicht erreichbar', down[0].upstream_error || 'PK95 Proxy erreicht den Dienst hinter diesem Host nicht.', '/health', 'Erreichbarkeit ansehen'));
        } else if (down.length > 1) {
            out.push(note('red', px.num(down.length) + ' Ziele nicht erreichbar', names(down.map((c) => hostName(c.host_id))) + ' antworten nicht.', '/health', 'Erreichbarkeit ansehen'));
        }
        if (state.wafErrors.length) {
            const first = state.wafErrors[0];
            out.push(note('red', state.wafErrors.length === 1 ? 'Web-Firewall läuft auf ' + hostName(first.host_id) + ' nicht' : 'Web-Firewall läuft auf ' + px.num(state.wafErrors.length) + ' Hosts nicht',
                state.wafErrors.length === 1 ? 'Der Host läuft gerade ohne Web-Firewall: ' + String(first.error).trim() : names(state.wafErrors.map((h) => hostName(h.host_id))) + ' laufen gerade ohne Web-Firewall.',
                '/hosts' + px.query({ q: state.wafErrors.length === 1 ? hostName(first.host_id) : '' }), 'Hosts ansehen'));
        }
        const expired = [];
        const soon = [];
        const pending = [];
        state.checks.forEach((c) => (c.domains || []).forEach((d) => {
            if (d.status === 'ok' && d.not_after) {
                const left = daysLeft(d.not_after);
                if (left < 0) expired.push(d);
                else if (left < 14) soon.push(d);
            } else if (d.status === 'pending') pending.push(d);
        }));
        if (expired.length) {
            out.push(note('red', expired.length === 1 ? 'Zertifikat abgelaufen' : px.num(expired.length) + ' Zertifikate abgelaufen',
                names(expired.map((d) => d.domain)) + (expired.length === 1 ? ' ist' : ' sind') + ' seit ' + px.date(expired[0].not_after * 1000) + ' nicht mehr gültig.',
                '/certificates', 'Zertifikate ansehen'));
        }
        if (soon.length) {
            const d = soon.sort((a, b) => a.not_after - b.not_after)[0];
            const left = daysLeft(d.not_after);
            out.push(note('yellow', soon.length === 1 ? 'Zertifikat läuft bald ab' : px.num(soon.length) + ' Zertifikate laufen bald ab',
                soon.length === 1 ? d.domain + ' ist noch ' + px.plural(left, 'Tag', 'Tage') + ' gültig.' : names(soon.map((x) => x.domain)) + '. Das erste endet am ' + px.date(d.not_after * 1000) + '.',
                '/certificates', 'Zertifikate ansehen'));
        }
        if (pending.length) {
            out.push(note('yellow', pending.length === 1 ? 'Zertifikat für ' + pending[0].domain + ' ausstehend' : px.num(pending.length) + ' Zertifikate ausstehend',
                (pending.length === 1 ? '' : names(pending.map((d) => d.domain)) + '. ') + PENDING,
                '/hosts' + px.query({ q: pending.length === 1 ? pending[0].domain : '' }), 'Hosts ansehen'));
        }
        const box = $('[data-ov-problems]');
        box.hidden = out.length === 0;
        px.fill(box, out);
    }

    // ------------------------------------------------------------------ key figures

    const tile = (href, iconName, tone, value, label, tip) => html`<a class="pk-tile" href="${href}"${tip ? html` data-pk-tip="${tip}"` : ''}><span class="pk-tile__icon${tone ? ' pk-tile__icon--' + tone : ''}">${icon(iconName)}</span><span><b>${value}</b><small>${label}</small></span></a>`;

    function securityText(s) {
        const list = (s.mode === 'allow' ? s.allowed : s.blocked) || [];
        const parts = [];
        if (list.length) parts.push(s.mode === 'allow' ? 'nur ' + px.plural(list.length, 'Land', 'Länder') + ' frei' : 'dazu ' + px.plural(list.length, 'Land', 'Länder'));
        if (s.blocklist_networks) parts.push(px.num(s.blocklist_networks) + ' Netze aus Blocklisten');
        if (!(s.guard && s.guard.enabled)) parts.push('Automatik aus');
        return parts.length ? parts.join(', ') : 'aktuell, alle Hosts';
    }

    function tiles() {
        const d = state.d;
        const out = [];
        if (d) {
            out.push(tile(logLink({}), 'list', '', px.compact(d.requests), 'Anfragen, ' + (state.hideBots ? 'ohne Bots' : 'davon ' + share(d.bots, d.requests) + ' Bots')));
            out.push(tile('/views' + px.query({ metric: 'visitors', host: state.host }), 'user', '', px.compact(d.visitors), 'Besucher, verschiedene IP-Adressen'));
            out.push(html`<a class="pk-tile" href="${logLink({})}" data-pk-tip="${DIRECTIONS}"><span class="pk-tile__icon">${icon('download')}</span><span><b>${'↓\u00a0' + px.bytes(d.bytes).replace(' ', '\u00a0') + ' · ↑\u00a0' + px.bytes(d.bytes_in).replace(' ', '\u00a0')}</b><small>${'Download und Upload' + (d.upload_since > d.from ? ', Upload seit ' + dayTime(d.upload_since) : '')}</small><span class="pk-sr">${DIRECTIONS}</span></span></a>`);
            out.push(tile(logLink({ status: '5xx' }), 'warn', d.errors_5xx > 0 ? 'yellow' : '', share(d.errors_5xx, d.requests), 'Serverfehler: ' + px.num(d.errors_5xx) + ' × 5xx, ' + px.num(d.errors_4xx) + ' × 4xx'));
            out.push(tile('/health', 'clock', '', px.ms(d.p95_ms), 'Antwortzeit (P95), im Schnitt ' + px.ms(d.avg_ms)));
        }
        if (state.security) out.push(tile('/security', 'shield', '', px.num(state.security.bans_total), 'Gesperrte Adressen, ' + securityText(state.security)));
        const w = state.waf;
        if (w && !w.active) {
            out.push(tile(wafLink('einstellungen'), 'fire', '', 'Aus', 'Web-Firewall: auf keinem Host eingeschaltet'));
        } else if (w) {
            const dash = (v) => (v === null ? '–' : px.num(v));
            out.push(tile(wafLink('protokoll', { action: 'block' }), 'fire', (w.blocked || 0) > 0 ? 'red' : '', dash(w.blocked), 'Blockiert, Web-Firewall heute'));
            out.push(tile(wafLink('protokoll', { action: 'detect' }), 'eye', '', dash(w.detected), 'Nur erkannt, Web-Firewall heute'));
            out.push(tile('/security', 'lock', '', dash(state.bansToday), 'IP-Sperren heute'));
        }
        const box = $('[data-ov-tiles]');
        box.hidden = out.length === 0;
        px.fill(box, out);
    }

    // ------------------------------------------------------------------ charts

    const short = (ms) => (state.d.bucket_ms >= 3 * 3600000 ? px.stamp(ms).slice(0, 7) + px.time(ms) : px.time(ms));
    const bucketEnd = (b) => (b.end ? b.end : b.ts + state.d.bucket_ms);

    // one unit for all values of a chart (B, KB, MB, GB, TB), so the axis and the table read alike
    function byteUnit(max) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (max >= 1000 && i < units.length - 1) { max /= 1000; i++; }
        return { unit: units[i], div: 1000 ** i };
    }
    const round = (v) => Math.round(v * 100) / 100;

    // draw: pk95ui.chart again only when the numbers changed (a redraw takes the focus of a bar)
    function draw(name, data) {
        const key = JSON.stringify(data);
        if (state.drawn[name] === key) return;
        state.drawn[name] = key;
        pk95ui.chart($(`[data-ov-chart="${name}"]`), data);
    }

    function charts() {
        const d = state.d;
        const labels = d.series.map((b) => short(b.ts));
        draw('requests', {
            type: 'bars', label: 'Anfragen im Zeitverlauf nach Statusklasse', labelsName: 'Beginn', labels,
            series: CLASSES.map(([k, name, color]) => ({ name, color, values: d.series.map((b) => b[k] || 0) })),
            extra: { name: 'Gesamt', values: d.series.map((b) => b.requests || 0) },
        });
        $('[data-ov-requests-total]').textContent = px.plural(d.requests, 'Anfrage', 'Anfragen');
        for (const [key, title] of [['bytes', 'Download'], ['bytes_in', 'Upload']]) {
            const values = d.series.map((b) => (key === 'bytes_in' && bucketEnd(b) <= d.upload_since ? null : b[key] || 0));
            const u = byteUnit(Math.max(0, ...values.filter((v) => v !== null)));
            draw(key, {
                type: 'bars', label: title + ' im Zeitverlauf', labelsName: 'Beginn', labels, unit: u.unit,
                series: [{ name: title, color: 'blue', values: values.map((v) => (v === null ? null : round(v / u.div))) }],
            });
            $(`[data-ov-total="${key}"]`).textContent = px.bytes(key === 'bytes' ? d.bytes : d.bytes_in);
        }
    }

    // ------------------------------------------------------------------ world map

    let world = null;
    let worldPromise = null;
    function loadWorld() {
        worldPromise = worldPromise || fetch('/world.json', { credentials: 'same-origin' }).then((r) => {
            if (!r.ok) throw new Error('Fehler ' + r.status);
            return r.json();
        }).then((w) => { world = w; return w; }).catch((e) => { worldPromise = null; throw e; });
        return worldPromise;
    }

    const NS = 'http://www.w3.org/2000/svg';
    function map() {
        const d = state.d;
        const counts = {};
        d.countries.forEach((c) => { counts[c.key] = c.count; });
        px.fill($('[data-ov-countries]'), d.countries.length
            ? d.countries.map((c) => html`<tr><td><a href="${logLink({ country: c.key })}">${px.label(c.key)}</a></td><td data-label="Anfragen" class="pk-table__num">${px.num(c.count)}</td><td data-label="Download" class="pk-table__num">${px.bytes(c.bytes || 0)}</td></tr>`)
            : html`<tr><td class="pk-muted" colspan="3">Keine Daten</td></tr>`);
        if (!world) {
            loadWorld().then(map).catch((e) => {
                const err = $('[data-ov-map-error]');
                err.hidden = false;
                err.textContent = 'Karte konnte nicht geladen werden: ' + e.message;
            });
            return;
        }
        $('[data-ov-map-error]').hidden = true;
        const known = Object.entries(counts).filter(([c]) => world.countries[c]);
        const most = known.reduce((m, [, n]) => Math.max(m, n), 0);
        $('[data-ov-map-most]').textContent = px.num(most) + ' Anfragen';
        const off = Object.entries(counts).filter(([c]) => !world.countries[c]);
        const offNote = $('[data-ov-map-off]');
        offNote.hidden = off.length === 0;
        offNote.textContent = off.length ? 'Nicht auf der Karte: ' + off.map(([c, n]) => px.country(c) + ' ' + px.num(n)).join(', ') : '';

        const svg = $('[data-ov-map]');
        const key = state.mapView + '|' + JSON.stringify(counts);
        if (svg.dataset.key === key) return;
        svg.dataset.key = key;
        const level = (n) => (n ? Math.max(1, Math.ceil((Math.log(n + 1) / Math.log(most + 1)) * 5)) : 0);
        svg.setAttribute('viewBox', world[state.mapView].join(' '));
        const paths = [];
        const add = (path, n, code) => {
            const p = document.createElementNS(NS, 'path');
            p.setAttribute('d', path);
            p.setAttribute('class', 'px-map__l' + level(n));
            if (code && n) {
                p.dataset.country = code;
                p.dataset.pkTip = px.country(code) + ': ' + px.num(n) + ' Anfragen (' + share(n, d.requests) + ')';
            }
            paths.push(p);
        };
        world.unnamed.forEach((path) => add(path, 0));
        for (const [code, path] of Object.entries(world.countries)) add(path, counts[code] || 0, code);
        svg.replaceChildren(...paths);
    }
    $('[data-ov-map]').addEventListener('click', (e) => {
        const code = e.target.dataset?.country;
        if (code) location.href = logLink({ country: code });
    });
    mapViews.addEventListener('pk-change', (e) => {
        state.mapView = e.detail.value === 'europe' ? 'europe' : 'world';
        try { localStorage.setItem(MAP_KEY, state.mapView); } catch { /* optional */ }
        if (state.d) map();
    });

    // ------------------------------------------------------------------ top lists (partials/top-card)

    function topPanel(title, items, label, param, unknown) {
        const most = items.reduce((m, x) => Math.max(m, x.count), 0);
        const rows = items.map((it) => {
            const text = label(it.key);
            const name = param && it.key !== ''
                ? html`<a class="px-rankname" href="${logLink({ [param]: it.key })}" data-pk-tip="${it.key + ': Zugriffe ansehen'}">${px.wbr(text)}</a>`
                : html`<span class="px-rankname">${px.wbr(text)}</span>`;
            const stranger = unknown && unknown(it.key) ? html` <span class="pk-tag" tabindex="0" data-pk-tip="${STRANGER}">unbekannt<span class="pk-sr">${': ' + STRANGER}</span></span>` : '';
            const width = most ? Math.round((it.count / most) * 1000) / 10 : 0;
            return html`<li><div><span class="px-rankcell">${name}${stranger}</span><span>${px.num(it.count)}</span></div><div class="pk-bar" data-width="${width}"><span></span></div></li>`;
        });
        return html`<div class="pk-panel__head"><h2 class="pk-panel__title">${title}</h2></div>${items.length ? html`<ol class="pk-rank">${rows}</ol>` : html`<p class="pk-muted">Keine Daten</p>`}`;
    }

    function tops() {
        const d = state.d;
        const id = (k) => k;
        const known = new Set(state.domains);
        px.fill($('[data-ov-top="countries"]'), topPanel('Länder', d.countries.slice(0, 10), (k) => px.label(k), 'country'));
        const cards = [];
        if (!state.host) cards.push(['Hosts', d.hosts, (k) => k || '(ohne Hostname)', 'host', (k) => k !== '' && !known.has(k)]);
        cards.push(['Pfade', d.paths, id, 'path'], ['IP-Adressen', d.ips, id, 'ip'], ['Clients', d.clients, id, 'client'],
            ['HTTP-Versionen', d.protos, id, 'proto'], ['Statuscodes', d.statuses, id, 'status'], ['Verweise', d.referers, id, 'referer']);
        px.fill($('[data-ov-tops]'), cards.map(([title, items, label, param, unknown]) => html`<section class="pk-panel">${topPanel(title, items, label, param, unknown)}</section>`));
        $$('.pk-bar[data-width]', body).forEach((b) => b.style.setProperty('--pk-value', b.dataset.width + '%'));
    }

    // ------------------------------------------------------------------ the page

    function hostOptions() {
        const list = [...state.domains];
        if (state.host !== '' && !list.includes(state.host)) list.unshift(state.host);
        const key = list.join('\n');
        if (hostSelect.dataset.key === key || hostSelect.closest('.pk-combo')?.contains(document.activeElement)) return;
        hostSelect.dataset.key = key;
        hostSelect.replaceChildren(new Option('Alle Hosts', ''), ...list.map((n) => new Option(n, n)));
        hostSelect.value = state.host;
        hostSelect.dispatchEvent(new Event('pk-sync'));
    }

    function render() {
        hostOptions();
        problems();
        const d = state.d;
        const sub = $('[data-ov-sub]');
        if (d) px.fill(sub, html`Stand ${px.time(d.computed_at)} <span class="px-info" tabindex="0" role="img" aria-label="${RARELY}" data-pk-tip="${RARELY}">${icon('info')}</span>`);
        $('[data-ov-loading]').hidden = !!d || $('[data-load-error]')?.hidden === false;
        tiles();
        const empty = $('[data-ov-empty]');
        const figures = $('[data-ov-figures]');
        if (!d) {
            empty.hidden = true;
            figures.hidden = true;
            return;
        }
        empty.hidden = d.requests > 0;
        if (d.requests === 0) {
            figures.hidden = true;
            px.fill(empty, state.domains.length
                ? html`<div class="pk-empty">${icon('list')}<div><b>In diesem Zeitraum gab es keine Zugriffe</b><p>Wähle einen längeren Zeitraum oder entferne die Filter.</p></div></div>`
                : html`<div class="pk-empty">${icon('globe')}<div><b>In diesem Zeitraum gab es keine Zugriffe</b><p>Sobald ein Host eingerichtet ist und Anfragen eingehen, erscheinen sie hier.</p></div><a class="pk-btn" href="/hosts">${icon('plus')} Host einrichten</a></div>`);
            return;
        }
        figures.hidden = false;
        charts();
        map();
        tops();
    }

    // ------------------------------------------------------------------ filters

    ranges.addEventListener('pk-change', (e) => {
        if (!RANGES[e.detail.value] || e.detail.value === state.range) return;
        state.range = e.detail.value;
        refresh.now(true);
    });
    hostSelect.addEventListener('change', () => {
        if (hostSelect.value === state.host) return;
        state.host = hostSelect.value;
        refresh.now(true);
    });
    bots.addEventListener('change', () => {
        state.hideBots = bots.checked;
        refresh.now(true);
    });

    // ------------------------------------------------------------------ start

    // every 10 s; the figures of 24 hours and more only every 30 s (the server keeps them that long)
    const live = px.live(() => (state.range === '1h' || Date.now() - state.statsAt >= 30000 ? load(false) : undefined), 10);
    const refresh = { now: (user) => (user ? load(true).catch(() => {}) : live.now()) };
    load(false).catch(() => {});
})();
