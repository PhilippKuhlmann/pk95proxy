/*
 * Aufrufe (Core: views.templ, daily.go, visitors.templ; API /api/hosts/daily, /api/hosts/visitors):
 * page views, visitors or requests per host and day as a heat table (7 or 30 days), sortable and
 * limited to one host, every 60 s anew (not while the dialog is open). A click on a number shows who
 * it was. Always without bots and without the clients hidden on the page Zugriffe; that list lives in
 * the browser (localStorage, the key of the setting in Core).
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const METRICS = { pages: 'Seitenaufrufe', visitors: 'Besucher', requests: 'Zugriffe' };
    const RANGES = { 7: '7 Tage', 30: '30 Tage' };
    const ESTIMATED = 'geschätzt, vor Einführung der Seitenzählung';
    const HOST_TYPES = ['configured', 'ip', 'none', 'unknown'];
    const HOST_TYPE_LABELS = { ip: 'ohne Host / direkte IP', none: 'ohne Host / direkte IP', unknown: 'unbekannter Name' };
    // paths that vulnerability scanners try; only a hint, never a verdict (Visitors::SCANNER_PATHS)
    const SCANNER_PATHS = [
        '/wp-login.php', '/wp-admin', '/wp-includes', '/xmlrpc.php', '/.env', '/.git', '/.aws', '/.ssh', '/phpmyadmin', '/pma',
        '/cgi-bin', '/vendor/phpunit', '/actuator', '/server-status', '/hnap1', '/boaform', '/owa', '/autodiscover',
        '/admin.php', '/setup.cgi', '/shell', '/config.json', '/.ds_store', '/solr', '/console',
    ];
    const WEEKDAYS = ['So', 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa'];
    // the hidden clients of the page Zugriffe (in Core the setting proxy_log_hidden_clients)
    const HIDDEN_KEY = 'proxy_log_hidden_clients';
    const MAX_HIDDEN = 20;
    const isDate = (d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d);
    const pad = (n) => String(n).padStart(2, '0');
    const natural = (a, b) => a.localeCompare(b, 'de', { numeric: true, sensitivity: 'base' });
    const toDate = (day) => { const [y, m, d] = day.split('-').map(Number); return new Date(y, m - 1, d); };
    const dayLabel = (day) => { const d = toDate(day); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.'; };
    const weekday = (day) => WEEKDAYS[toDate(day).getDay()];
    const hostLabel = (host) => (host === '' ? 'ohne Host-Header' : host);
    const clock = (ms) => { if (!(ms > 0)) return '–'; const t = new Date(ms); return pad(t.getHours()) + ':' + pad(t.getMinutes()) + ':' + pad(t.getSeconds()); };
    const upper = (s) => s.charAt(0).toUpperCase() + s.slice(1);

    function readHidden() {
        try {
            const v = JSON.parse(localStorage.getItem(HIDDEN_KEY) || '[]');
            return Array.isArray(v) ? [...new Set(v.map((x) => String(x).trim()).filter((x) => x !== ''))].slice(0, MAX_HIDDEN) : [];
        } catch {
            return [];
        }
    }

    function point(p) {
        p = p || {};
        return {
            pages: Math.max(0, Number(p.pages) || 0), visitors: Math.max(0, Number(p.visitors) || 0),
            requests: Math.max(0, Number(p.requests) || 0), estimated: !!p.estimated,
        };
    }

    // normalize: /api/hosts/daily → days (oldest first) and per host the sum and the series by date (Daily::normalize)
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
        return { days, hosts, since: isDate(json.since_page_tracking) ? json.since_page_tracking : null, computed_at: Number(json.computed_at) || null };
    }

    // normalizeVisitors: /api/hosts/visitors → visitors with the most page views first (Visitors::normalize)
    function normalizeVisitors(json) {
        const visitors = [];
        (json.visitors || []).forEach((v) => {
            const ip = v ? String(v.ip || '').trim() : '';
            if (ip === '') return;
            const paths = (v.paths || []).filter((p) => p && typeof p === 'object').map((p) => ({
                ts: Number(p.ts) || 0, method: String(p.method || ''), path: String(p.path || ''),
                status: Number(p.status) || 0, client: String(p.client || ''),
            })).sort((a, b) => a.ts - b.ts);
            visitors.push({
                ip, country: typeof v.country === 'string' ? v.country : '',
                clients: (v.clients || []).map((c) => String(c).trim()).filter((c) => c !== ''),
                is_bot: !!v.is_bot, pages: Math.max(0, Number(v.pages) || 0), requests: Math.max(0, Number(v.requests) || 0),
                first: Number(v.first) || 0, last: Number(v.last) || 0, paths, paths_truncated: !!v.paths_truncated,
            });
        });
        visitors.sort((a, b) => (b.pages - a.pages) || (b.requests - a.requests));
        return {
            estimated: !!json.estimated, visitors,
            total_visitors: Number.isFinite(Number(json.total_visitors)) ? Number(json.total_visitors) : null,
            visitors_truncated: !!json.visitors_truncated,
            host_type: HOST_TYPES.includes(json.host_type) ? json.host_type : null,
        };
    }

    // private, loopback and link-local addresses; the panel calls their country "LAN"
    function isLanIp(ip) {
        if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return true;
        const v6 = ip.toLowerCase();
        return v6 === '::1' || /^f[cd][0-9a-f]{2}:/.test(v6) || /^fe[89ab][0-9a-f]:/.test(v6);
    }

    // hints: observations that help to judge a visitor, no verdicts (Visitors::hints)
    function hints(v) {
        const out = [];
        // a page with its files is often 20 to 60 requests: only many without (almost) any page stand out
        if (v.pages <= 2 && v.requests >= 50) out.push('Viele Zugriffe, wenige Seiten');
        const statuses = v.paths.map((p) => p.status);
        if (statuses.length && Math.min(...statuses) >= 400) out.push('Nur Fehlerstatus');
        const scanner = v.paths.some((p) => {
            const path = p.path.split('?')[0].toLowerCase();
            return SCANNER_PATHS.some((scan) => path === scan || path.startsWith(scan + '/') || (scan.includes('.') && path.startsWith(scan)));
        });
        if (scanner) out.push('Typische Scanner-Pfade');
        if (v.is_bot) out.push('Als Bot erkannt');
        return out;
    }

    // ------------------------------------------------------------------ state

    const sortParam = px.param('sort') || 'total';
    const state = {
        days: RANGES[px.param('days')] ? Number(px.param('days')) : 7,
        metric: METRICS[px.param('metric')] ? px.param('metric') : 'pages',
        host: px.param('host').trim().slice(0, 253),
        sort: sortParam === 'total' || sortParam === 'host' || isDate(sortParam) ? sortParam : 'total',
        dir: px.param('dir') === 'asc' ? 'asc' : 'desc',
        hidden: readHidden(),
        data: { days: [], hosts: {}, since: null, computed_at: null },
        loaded: false, seq: 0,
    };

    const panel = $('[data-views]');
    const table = $('[data-views-table]');
    const hostSelect = $('[data-views-host]');
    const pressed = (group, value) => $$('button', group).forEach((b) => b.setAttribute('aria-pressed', String(b.value === String(value))));
    pressed($('[data-views-days]'), state.days);
    pressed($('[data-views-metric]'), state.metric);

    function setParams() {
        px.setParams({
            days: state.days === 7 ? '' : state.days, metric: state.metric === 'pages' ? '' : state.metric, host: state.host,
            sort: state.sort === 'total' ? '' : state.sort, dir: state.dir === 'desc' ? '' : state.dir,
        });
    }

    let dimTimer = null;
    // load: Daily::load, always without bots and without the hidden clients; user dims the table meanwhile
    async function load(user) {
        const seq = ++state.seq;
        if (user) {
            clearTimeout(dimTimer);
            dimTimer = setTimeout(() => { if (seq === state.seq) panel.setAttribute('aria-busy', 'true'); }, 150);
        }
        try {
            const d = await px.api('/api/hosts/daily' + px.query({ days: state.days, hide_bots: true, exclude_client: state.hidden }));
            if (seq !== state.seq) return;
            state.data = normalize(d || {});
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            if (seq !== state.seq) return;
            if (!state.loaded || e.status !== 0) {
                px.loadFailed(e.message);
                $('[data-loading]', panel).hidden = true;
            }
            throw e;
        } finally {
            if (seq === state.seq) {
                clearTimeout(dimTimer);
                panel.removeAttribute('aria-busy');
            }
        }
    }

    // ------------------------------------------------------------------ the table (Views::render)

    function rows() {
        const m = state.metric;
        const days = state.data.days;
        let out = [];
        for (const [name, h] of Object.entries(state.data.hosts)) {
            if (state.host !== '' && name !== state.host) continue;
            const values = {};
            days.forEach((day) => { values[day] = h.series[day] ? h.series[day][m] : 0; });
            out.push({ host: name, type: h.type || 'configured', values, total: h.total[m], series: h.series });
        }
        const sort = state.sort;
        out.sort((a, b) => {
            if (sort === 'host') return natural(a.host, b.host);
            if (sort === 'total') return (a.total - b.total) || natural(b.host, a.host);
            return ((a.values[sort] || 0) - (b.values[sort] || 0)) || (a.total - b.total);
        });
        if (state.dir === 'desc') out.reverse();
        // configured hosts first
        return [...out.filter((r) => r.type === 'configured'), ...out.filter((r) => r.type !== 'configured')];
    }

    const order = (key) => (state.sort === key ? html` aria-sort="${state.dir === 'asc' ? 'ascending' : 'descending'}"` : '');
    const tip = (day, p) => dayLabel(day) + ': ' + px.num(p.pages) + ' Seitenaufrufe, ' + px.num(p.visitors) + ' Besucher, '
        + px.num(p.requests) + ' Zugriffe' + (p.estimated ? '\n' + upper(ESTIMATED) : '');

    function hostCell(r) {
        if (r.host === '') return html`<th scope="row" class="px-sticky"><i class="pk-muted">${hostLabel('')}</i></th>`;
        const kind = HOST_TYPE_LABELS[r.type];
        return html`<th scope="row" class="px-sticky"><a class="px-url" href="${'/log' + px.query({ host: r.host })}" data-pk-tip="${r.host + ': Zugriffe ansehen'}">${px.wbr(r.host)}</a>${kind ? html` <span class="pk-tag" data-host-type="${r.type}">${kind}</span>` : ''}</th>`;
    }

    function dayCell(r, day, most) {
        const p = r.series[day];
        if (!p) return html`<td class="pk-table__num px-heatcell" data-pk-tip="${dayLabel(day) + ': keine Aufrufe'}"><span class="px-none">–</span></td>`;
        const v = r.values[day];
        // Daily::heat: a root scale, so small hosts stay visible next to big ones
        const heat = v <= 0 ? 0 : Math.max(1, Math.min(5, Math.ceil(5 * Math.sqrt(v / most))));
        return html`<td class="pk-table__num px-heatcell${heat ? ' px-heat' + heat : ''}${p.estimated ? ' px-guess' : ''}"><button type="button" class="px-cellbtn" data-visitors-cell data-host="${r.host}" data-day="${day}"
            data-pk-tip="${tip(day, p) + '\nBesucher anzeigen'}" aria-label="${hostLabel(r.host) + ', ' + dayLabel(day) + ': ' + px.num(v) + ' ' + METRICS[state.metric] + '. Besucher anzeigen'}">${v > 0 ? px.num(v) : html`<span class="px-none">–</span>`}</button></td>`;
    }

    function render() {
        const d = state.data;
        $('[data-views-sub]').textContent = 'Echte Seitenaufrufe pro Host und Tag' + (d.computed_at ? ' · Stand ' + px.time(d.computed_at) : '');
        hostOptions();
        leftOut();
        const list = rows();
        $('[data-loading]', panel).hidden = true;
        const wrap = $('[data-views-wrap]');
        const empty = $('[data-views-empty]');
        wrap.hidden = list.length === 0;
        $('[data-views-foot]').hidden = list.length === 0;
        empty.hidden = list.length > 0;
        if (!list.length) {
            px.fill(empty, html`<div class="pk-empty">${icon('eye')}<div><b>${state.host !== '' ? 'Für ' + state.host + ' gibt es in diesem Zeitraum keine Aufrufe.' : 'In diesem Zeitraum gibt es keine Aufrufe.'}</b><p>Hier erscheinen die Seitenaufrufe jedes Hosts, sobald Besucher Seiten abrufen.</p></div>${state.host !== '' ? html`<button type="button" class="pk-btn pk-btn--plain" data-views-all>Alle Hosts zeigen</button>` : ''}</div>`);
            return;
        }
        const estimated = {};
        const hosts = Object.values(d.hosts);
        d.days.forEach((day) => { estimated[day] = hosts.some((h) => h.series[day] && h.series[day].estimated); });
        const totals = {};
        d.days.forEach((day) => { totals[day] = list.reduce((s, r) => s + r.values[day], 0); });
        const total = Object.values(totals).reduce((s, n) => s + n, 0);
        // the scale of the heat over the cells of the hosts shown, not the sums
        const most = Math.max(1, ...list.map((r) => Math.max(0, ...Object.values(r.values))));

        $('[data-views-caption]').textContent = METRICS[state.metric] + ' pro Host und Tag, letzte ' + state.days + ' Tage';
        px.fill(table.tHead, html`<tr>
            <th scope="col" class="px-sticky"${order('host')}><button type="button" data-pk-remote data-sort="host">Host</button></th>
            ${d.days.map((day) => html`<th scope="col" class="pk-table__num${estimated[day] ? ' px-guess' : ''}"${order(day)}${estimated[day] ? html` data-pk-tip="${upper(ESTIMATED)}"` : ''}><button type="button" data-pk-remote data-sort="${day}" class="px-daybtn"><span>${weekday(day)}</span><span>${dayLabel(day)}</span>${estimated[day] ? html`<span class="pk-sr">${', ' + ESTIMATED}</span>` : ''}</button></th>`)}
            <th scope="col" class="pk-table__num"${order('total')}><button type="button" data-pk-remote data-sort="total">Summe</button></th></tr>`);
        const out = [];
        list.forEach((r, i) => {
            if (r.type !== 'configured' && (i === 0 || list[i - 1].type === 'configured')) {
                // without an own host: straight to the IP, without a Host header, or a name no host is set up for
                out.push(html`<tr class="px-group-row"><th scope="colgroup" colspan="${d.days.length + 2}" data-other-hosts><span class="px-sticky-text">Ohne eingerichteten Host: direkt auf die IP, ohne Host-Header oder ein Name, für den kein Host eingerichtet ist</span></th></tr>`);
            }
            out.push(html`<tr>${hostCell(r)}${d.days.map((day) => dayCell(r, day, most))}<td class="pk-table__num"><b>${px.num(r.total)}</b></td></tr>`);
        });
        px.fill(table.tBodies[0], out);
        px.fill(table.tFoot, html`<tr><th scope="row" class="px-sticky">Summe</th>${d.days.map((day) => html`<td class="pk-table__num${estimated[day] ? ' px-guess' : ''}">${px.num(totals[day])}</td>`)}<td class="pk-table__num">${px.num(total)}</td></tr>`);
        $('[data-views-scale]').textContent = 'viel ' + METRICS[state.metric] + ' pro Tag';
    }

    function leftOut() {
        const n = state.hidden.length;
        const since = state.data.since ? html` Seitenaufrufe werden seit ${px.date(toDate(state.data.since))} gezählt, frühere Tage sind geschätzt (<i>kursiv</i>).` : '';
        px.fill($('[data-left-out]'), n
            ? html`Ohne Bots und ohne ${n === 1 ? 'den ausgeblendeten Client' : n + ' ausgeblendete Clients'} <b>${state.hidden.join(', ')}</b> (<a href="/log">ändern unter Zugriffe</a>).${since}`
            : html`Ohne Bots.${since}`);
    }

    function hostOptions() {
        const names = Object.keys(state.data.hosts).filter((n) => n !== '').sort(natural);
        if (state.host !== '' && !names.includes(state.host)) names.push(state.host);
        const hint = (n) => (state.data.hosts[n] ? px.num(state.data.hosts[n].total[state.metric]) : '');
        const key = state.metric + '\n' + names.map((n) => n + '=' + hint(n)).join('\n');
        if (hostSelect.dataset.key === key || hostSelect.closest('.pk-combo')?.contains(document.activeElement)) return;
        hostSelect.dataset.key = key;
        hostSelect.replaceChildren(new Option('Alle Hosts', ''), ...names.map((n) => {
            const o = new Option(n, n);
            if (hint(n)) o.dataset.hint = hint(n);
            return o;
        }));
        hostSelect.value = state.host;
        hostSelect.dispatchEvent(new Event('pk-sync'));
    }

    // ------------------------------------------------------------------ filters and order

    $('[data-views-days]').addEventListener('pk-change', (e) => {
        const days = Number(e.detail.value);
        if (!RANGES[days] || days === state.days) return;
        state.days = days;
        if (isDate(state.sort)) state.sort = 'total';
        setParams();
        load(true).catch(() => {});
    });
    // the metric, the host and the order only compute anew: the numbers of all metrics are there already
    $('[data-views-metric]').addEventListener('pk-change', (e) => {
        if (!METRICS[e.detail.value]) return;
        state.metric = e.detail.value;
        setParams();
        render();
    });
    hostSelect.addEventListener('change', () => {
        state.host = hostSelect.value;
        setParams();
        render();
    });
    table.addEventListener('click', (e) => {
        const sort = e.target.closest('[data-sort]');
        if (sort) {
            const key = sort.dataset.sort;
            if (state.sort === key) state.dir = state.dir === 'asc' ? 'desc' : 'asc';
            else [state.sort, state.dir] = [key, key === 'host' ? 'asc' : 'desc'];
            setParams();
            render();
            $(`[data-sort="${CSS.escape(key)}"]`, table)?.focus();
            return;
        }
        const cell = e.target.closest('[data-visitors-cell]');
        if (cell) showVisitors(cell.dataset.host, cell.dataset.day);
    });
    panel.addEventListener('click', (e) => {
        if (!e.target.closest('[data-views-all]')) return;
        state.host = '';
        hostSelect.value = '';
        setParams();
        render();
    });

    // ------------------------------------------------------------------ the dialog of visitors

    const dialog = $('#visitors-dialog');
    const visit = { host: null, date: null, all: false, seq: 0, data: null };
    const allButtons = $('[data-visit-all]', dialog);

    function showVisitors(host, date) {
        if (!isDate(date)) return;
        visit.host = String(host).trim().slice(0, 253);
        visit.date = date;
        visit.all = false;
        visit.data = null;
        pressed(allButtons, '0');
        $('#visitors-title').textContent = hostLabel(visit.host) + ' · ' + weekday(date) + ' ' + dayLabel(date);
        renderVisit();
        delete dialog.dataset.dirty;
        dialog.showModal();
        loadVisitors(false);
    }
    dialog.addEventListener('close', () => { visit.seq++; visit.host = null; });

    async function loadVisitors(user) {
        const seq = ++visit.seq;
        const body = $('[data-visit-body]', dialog);
        if (user) body.setAttribute('aria-busy', 'true');
        try {
            const d = await px.api('/api/hosts/visitors' + px.query({ date: visit.date, hide_bots: true, pages_only: visit.all ? '0' : '1', exclude_client: state.hidden })
                + '&host=' + encodeURIComponent(visit.host));
            if (seq !== visit.seq) return;
            const v = normalizeVisitors(d || {});
            const known = state.data.hosts[visit.host];
            v.host_type = v.host_type || (known ? known.type : null);
            // the panel may not know the day as estimated yet, the table does
            v.estimated = v.estimated || !!(known && known.series[visit.date] && known.series[visit.date].estimated);
            visit.data = Object.assign({ error: null }, v);
        } catch (e) {
            if (seq !== visit.seq) return;
            visit.data = Object.assign({}, visit.data || { visitors: [] }, { error: e.message });
        } finally {
            if (seq === visit.seq) body.removeAttribute('aria-busy');
        }
        renderVisit();
    }

    function visitorRow(v) {
        const lan = v.country === 'LAN' || isLanIp(v.ip);
        const where = lan ? px.tag('Lokales Netz') : v.country !== '' ? html`<span class="pk-small"><span aria-hidden="true">${px.flag(v.country)}</span> ${px.country(v.country)}</span>` : '';
        const paths = v.paths.length
            ? html`<ol class="px-paths" aria-label="${'Aufrufe von ' + v.ip}">${v.paths.map((p) => html`<li><span class="pk-mono pk-muted">${clock(p.ts)}</span><span class="pk-mono">${p.method}</span>${p.status ? px.state(px.statusTone(p.status), String(p.status)) : html`<span class="pk-muted">–</span>`}<span class="pk-mono px-url">${px.wbr(p.path)}</span>${p.client ? html`<span class="pk-muted">${p.client}</span>` : ''}</li>`)}</ol>`
            : html`<p class="pk-muted pk-small">Keine Pfade übermittelt.</p>`;
        return html`<li><details class="px-visitor">
            <summary>${icon('chevron-down')}<span class="px-visitor__main"><span class="pk-actions px-tight"><b class="pk-mono px-nowrap">${v.ip}</b>${where}${hints(v).map((h) => html`<span class="pk-badge pk-badge--yellow" data-visitor-hint>${h}</span>`)}</span>
                <small>${(v.clients.length ? v.clients.join(', ') : 'Client unbekannt') + ' · ' + clock(v.first) + '–' + clock(v.last) + ' Uhr'}</small></span>
                <span class="px-visitor__num"><span><b>${px.num(v.pages)}</b> Seiten</span><small>${px.num(v.requests) + ' Zugriffe'}</small></span></summary>
            <div class="pk-stack px-visitor__more">${paths}
                ${v.paths_truncated ? html`<p class="pk-small px-warn" data-paths-truncated>Gekürzt: Nicht alle Aufrufe dieses Besuchers sind aufgeführt. Alle zeigt „In Zugriffe öffnen“.</p>` : ''}
                <div class="pk-actions"><a class="pk-btn pk-btn--plain pk-btn--small" href="${'/log' + px.query({ host: visit.host, ip: v.ip, day: visit.date })}">In Zugriffe öffnen</a>
                ${v.clients.map((c) => html`<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-hide-client="${c}">${icon('eye-off')} Client „${c}“ ausblenden</button>`)}</div></div></details></li>`;
    }

    function renderVisit() {
        const v = visit.data;
        const n = state.hidden.length;
        $('[data-visit-left-out]', dialog).textContent = (n === 0 ? 'Ohne Bots.' : n === 1 ? 'Ohne Bots und ohne den ausgeblendeten Client ' + state.hidden[0] + '.'
            : 'Ohne Bots und ohne ' + n + ' ausgeblendete Clients: ' + state.hidden.join(', ') + '.') + ' Die Hinweise an einem Besucher sind Beobachtungen, keine Bewertung.';
        const type = $('[data-visit-type]', dialog);
        const kind = v && HOST_TYPE_LABELS[v.host_type];
        type.hidden = !kind;
        if (kind) px.fill(type, html`${px.tag(kind)} Kein eingerichteter Host.`);
        $('[data-visit-loading]', dialog).hidden = !!v;
        const ok = v && v.error === null;
        $('[data-visit-summary]', dialog).textContent = ok
            ? px.plural(v.visitors.length, 'Besucher', 'Besucher') + ' · ' + px.num(v.visitors.reduce((s, x) => s + x.pages, 0)) + ' Seitenaufrufe · ' + px.num(v.visitors.reduce((s, x) => s + x.requests, 0)) + ' Zugriffe'
            : '';
        $('[data-visit-estimated]', dialog).hidden = !(v && v.estimated);
        $('[data-visit-estimated-pages]', dialog).hidden = visit.all;
        const error = $('[data-visit-error]', dialog);
        error.hidden = !(v && v.error !== null);
        $('span', error).textContent = v && v.error ? v.error : '';
        const truncated = $('[data-visit-truncated]', dialog);
        truncated.hidden = !(ok && v.visitors_truncated);
        truncated.textContent = ok ? 'Gezeigt werden die ' + px.num(v.visitors.length) + ' Besucher mit den meisten Aufrufen, insgesamt waren es ' + px.num(v.total_visitors || v.visitors.length) + '.' : '';
        const none = $('[data-visit-none]', dialog);
        none.hidden = !(ok && v.visitors.length === 0);
        none.textContent = 'An diesem Tag gab es keine Besucher' + (visit.all ? '' : ' mit Seitenaufrufen') + '.';
        const list = $('[data-visitors]', dialog);
        list.hidden = !(ok && v.visitors.length > 0);
        // the open rows stay open when the list comes anew
        const open = new Set($$('details[open]', list).map((dt) => dt.dataset.ip));
        px.fill(list, ok ? v.visitors.map((x) => visitorRow(x)) : '');
        $$('details', list).forEach((dt, i) => {
            dt.dataset.ip = v.visitors[i].ip;
            dt.open = open.has(dt.dataset.ip);
        });
    }

    allButtons.addEventListener('pk-change', (e) => {
        const all = e.detail.value === '1';
        if (all === visit.all) return;
        visit.all = all;
        loadVisitors(true);
    });

    // hideClient: into the list of the page Zugriffe (AccessLog::hideRemembered)
    async function hideClient(name) {
        name = String(name).trim();
        const hidden = readHidden();
        if (name === '' || hidden.includes(name)) return;
        if (name.includes(',')) {
            px.toast('error', '„' + name + '“ enthält ein Komma und lässt sich deshalb nicht ausblenden.');
            return;
        }
        if (hidden.length >= MAX_HIDDEN) {
            px.toast('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
            return;
        }
        try {
            localStorage.setItem(HIDDEN_KEY, JSON.stringify([...hidden, name]));
        } catch {
            px.toast('error', 'Der Browser speichert die Auswahl nicht.');
            return;
        }
        state.hidden = readHidden();
        px.toast('success', '„' + name + '“ ist ausgeblendet, auch in den Zugriffen und Aufrufen.');
        await Promise.all([load(false).catch(() => {}), loadVisitors(true)]);
    }
    dialog.addEventListener('click', (e) => {
        const b = e.target.closest('[data-hide-client]');
        if (b) px.busy(b, () => hideClient(b.dataset.hideClient));
    });

    // ------------------------------------------------------------------ start

    // every 60 s; px.live waits while the dialog is open (the list would change under the reader)
    const refresh = px.live(() => load(false), 60);
    window.addEventListener('storage', (e) => {
        if (e.key !== HIDDEN_KEY) return;
        state.hidden = readHidden();
        refresh.now();
    });
    load(false).catch(() => {});
})();
