/*
 * Zugriffe (Core: log.templ, logtable.templ, AccessLog; API /api/requests): the live list of
 * requests (every 2 s), filters (range or day, host, status, HTTP version, country, IP, client, path
 * as part or exact, referrer, bots) in the address and as removable chips, hidden clients, a choice of
 * columns, details per request and "Ältere laden" (up to 500).
 *
 * The suggestions of the filter fields come from the top lists of /api/stats (at most once a minute),
 * the clients from /api/requests/clients. The panel filters, never this page, so loading more stays right.
 * Unlike Core the browser keeps the columns and the hidden clients (localStorage): without Core
 * there are no user settings.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const RANGES = { '1h': '1 Std.', '24h': '24 Std.', '7d': '7 Tage', '30d': '30 Tage' };
    const RANGE_MS = { '1h': 3600000, '24h': 86400000, '7d': 7 * 86400000, '30d': 30 * 86400000 };
    const STATUSES = { '2xx': '2xx Erfolg', '3xx': '3xx Weiterleitung', '4xx': '4xx Client-Fehler', '5xx': '5xx Server-Fehler' };
    const PROTOS = ['HTTP/1.0', 'HTTP/1.1', 'HTTP/2.0', 'HTTP/3.0'];
    // key, title, shown by default, a number (right), the class of a column that gives way on medium screens
    // (px-wide: only from 1440 px, px-col1280: only from 1280 px; else it stands in the details)
    const COLUMNS = [
        ['time', 'Zeit', true], ['status', 'Status', true], ['method', 'Methode', true, false, 'px-wide'], ['host', 'Host', true],
        ['path', 'Pfad', true], ['proto', 'HTTP-Version', false], ['ip', 'IP-Adresse', true], ['country', 'Land', false],
        ['client', 'Client', true, false, 'px-col1280'], ['bot', 'Bot', false], ['ua', 'User-Agent', false], ['referer', 'Verweis', false],
        ['bytes', 'Größe', true, true, 'px-wide'], ['bytes_in', 'Upload', false, true], ['duration', 'Dauer', true, true, 'px-col1280'], ['page', 'Seitenaufruf', false],
    ];
    const COLUMN = Object.fromEntries(COLUMNS.map(([k, label, def, num, give]) => [k, { label, def, num: !!num, give: give || '' }]));
    // the filters with a chip; clearing one sets it back to empty
    const FILTERS = ['host', 'status', 'proto', 'country', 'ip', 'client', 'q', 'path', 'referer', 'hide_bots', 'range', 'from', 'day'];
    const HIDDEN_KEY = 'proxy_log_hidden_clients';
    const COLUMNS_KEY = 'proxy_log_columns';
    const MAX_HIDDEN = 20;
    const LIMIT = 100;
    const MAX_LIMIT = 500;

    const name = (n) => String(n ?? '').trim().slice(0, 200);
    // clean: valid, unique client names, at most MAX_HIDDEN
    const clean = (names) => [...new Set((Array.isArray(names) ? names : []).map((n) => (typeof n === 'string' ? name(n) : '')).filter((n) => n !== ''))].slice(0, MAX_HIDDEN);
    const columnsOf = (stored) => {
        const list = Array.isArray(stored) ? stored : [];
        const keys = COLUMNS.map((c) => c[0]).filter((k) => list.includes(k));
        return keys.length ? keys : COLUMNS.filter((c) => c[2]).map((c) => c[0]);
    };
    const stored = (key) => {
        try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch { return null; }
    };
    const store = (key, value) => {
        try {
            if (value === null) localStorage.removeItem(key);
            else localStorage.setItem(key, JSON.stringify(value));
        } catch { /* private mode: then only for this page */ }
    };
    const pad = (n) => String(n).padStart(2, '0');
    const validDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d);
    // midnight of a local day (YYYY-MM-DD) plus offset days, in ms
    const midnight = (day, offset = 0) => {
        const [y, m, d] = day.split('-').map(Number);
        return new Date(y, m - 1, d + offset).getTime();
    };

    // ------------------------------------------------------------------ state (the address wins: a shared link)

    const f = { host: '', status: '', ip: '', country: '', q: '', hide_bots: false, client: '', day: '', from: '', proto: '', referer: '', path: '', range: '' };
    const state = {
        hidden: [], columns: columnsOf(stored(COLUMNS_KEY)), live: true, limit: LIMIT, seen: 0, fresh: 0, open: new Set(),
        rows: [], loaded: false, seq: 0, inflight: false, pathExact: false,
        hosts: [], suggest: {}, counts: {}, clients: [], clientCounts: {}, hostsKey: '', suggestKey: '', clientsKey: '', rendered: '',
    };

    function readUrl() {
        const p = new URLSearchParams(location.search);
        const get = (k) => p.get(k) || '';
        ['host', 'status', 'ip', 'q', 'client', 'day', 'from', 'proto', 'referer', 'path', 'range'].forEach((k) => { f[k] = get(k); });
        f.country = get('country').trim().toUpperCase();
        f.hide_bots = ['1', 'true'].includes(get('hide_bots'));
        // the address wins (a shared link), else the last choice comes back
        const hide = [...p.entries()].filter(([k]) => k === 'hide' || /^hide\[\d*\]$/.test(k)).map(([, v]) => v);
        const inUrl = [...p.keys()].some((k) => k === 'hide' || k.startsWith('hide['));
        state.hidden = clean(inUrl ? hide : stored(HIDDEN_KEY));
        if (!validDay(f.day)) f.day = '';
        // a day is a range of its own; a sliding range beats a fixed start
        if (!RANGES[f.range] || f.day !== '') f.range = '';
        if (!/^[1-9]\d{0,15}$/.test(f.from) || f.day !== '' || f.range !== '') f.from = '';
        state.pathExact = f.path !== '';
    }

    function writeUrl() {
        const query = px.query({
            host: f.host, status: f.status, ip: f.ip.trim(), country: f.country, q: f.q, hide_bots: f.hide_bots, client: f.client,
            hide: state.hidden, day: f.day, from: f.from, proto: f.proto, referer: f.referer, path: f.path, range: f.range,
        });
        history.replaceState(history.state, '', location.pathname + query);
    }

    // ------------------------------------------------------------------ loading

    function requestQuery() {
        const params = {
            host: f.host, status: f.status, ip: f.ip.trim(), country: f.country, q: f.q, hide_bots: f.hide_bots, limit: state.limit,
            client: f.client, proto: f.proto, referer: f.referer, path: f.path,
            // repeated instead of "a,b": client names may contain commas
            exclude_client: state.hidden,
        };
        if (f.day !== '') {
            params.from = midnight(f.day);
            params.to = midnight(f.day, 1);
        } else if (f.range !== '') {
            params.from = Date.now() - RANGE_MS[f.range];
        } else if (f.from !== '') {
            params.from = f.from;
        }
        return px.query(params);
    }

    const panel = $('[data-log]');
    const table = $('[data-log-table]');
    let dimTimer = null;
    // load: user dims the list until the rows are there (not on the live refresh)
    async function load(user) {
        const seq = ++state.seq;
        state.inflight = true;
        if (user) {
            clearTimeout(dimTimer);
            dimTimer = setTimeout(() => { if (seq === state.seq) panel.setAttribute('aria-busy', 'true'); }, 150);
        }
        try {
            const rows = await px.api('/api/requests' + requestQuery());
            if (seq !== state.seq) return;
            state.fresh = state.seen;
            state.rows = Array.isArray(rows) ? rows : [];
            state.seen = Math.max(state.seen, state.rows.length ? state.rows[0].id : 0);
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
                state.inflight = false;
            }
        }
    }

    // loadSide: hosts, top lists and clients for the filter fields, each at most once a minute
    function loadSide() {
        const minute = String(Math.floor(Date.now() / 60000));
        if (state.hostsKey !== minute) {
            state.hostsKey = minute;
            px.api('/api/hosts').then((h) => { state.hosts = Array.isArray(h) ? h : []; options(); }).catch(() => {});
        }
        const range = f.range !== '' ? f.range : '24h';
        const sKey = range + '|' + f.host + '|' + f.hide_bots + '|' + minute;
        if (state.suggestKey !== sKey) {
            state.suggestKey = sKey;
            px.api('/api/stats' + px.query({ range, host: f.host, hide_bots: f.hide_bots })).then((d) => {
                if (!d || typeof d !== 'object' || state.suggestKey !== sKey) return;
                const suggest = {};
                const counts = {};
                ['hosts', 'paths', 'ips', 'countries', 'clients', 'protos', 'statuses', 'referers'].forEach((list) => {
                    suggest[list] = (Array.isArray(d[list]) ? d[list] : [])
                        .filter((it) => it && (typeof it.key === 'string' || typeof it.key === 'number') && String(it.key) !== '')
                        .slice(0, 50)
                        .map((it) => ({ key: String(it.key).slice(0, 500), count: Number(it.count) || 0 }));
                    counts[list] = Object.fromEntries(suggest[list].map((it) => [it.key, it.count]));
                });
                state.suggest = suggest;
                state.counts = counts;
                options();
            }).catch(() => {}); // the last lists stay
        }
        const cKey = f.host + '|' + f.hide_bots + '|' + minute;
        if (state.clientsKey !== cKey) {
            state.clientsKey = cKey;
            px.api('/api/requests/clients' + px.query({ range: '24h', host: f.host, hide_bots: f.hide_bots })).then((d) => {
                const list = Array.isArray(d) ? d : ((d && d.clients) || []);
                state.clients = list.filter((c) => c && name(c.client) !== '').slice(0, 100).map((c) => ({ client: name(c.client), count: Number(c.count) || 0 }));
                state.clientCounts = Object.fromEntries(state.clients.map((c) => [c.client, c.count]));
                options();
            }).catch(() => {});
        }
    }

    // changed: a filter changed, load from the start
    function changed() {
        state.limit = LIMIT;
        state.open.clear();
        writeUrl();
        fields();
        chips();
        load(true).catch(() => {});
        loadSide();
    }

    // ------------------------------------------------------------------ the fields

    const field = (key) => $(`[data-filter="${key}"]`);
    const hiddenSelect = $('[data-client-hide]');
    const pathExact = $('[data-path-exact]');
    const rangeGroup = $('[data-log-range]');
    const dayInput = $('[data-day-input]');

    const hint = (list, key) => {
        const c = state.counts[list] && state.counts[list][key];
        return c !== undefined ? px.num(c) : '';
    };
    // fill: new options for a select, only when they changed and not while it is open
    function fill(select, list, empty, value) {
        const key = JSON.stringify(list);
        if (select.closest('.pk-combo')?.contains(document.activeElement)) return;
        if (select.dataset.key !== key) {
            select.dataset.key = key;
            const opts = list.map((o) => {
                const opt = new Option(o.label, o.value);
                if (o.hint) opt.dataset.hint = o.hint;
                return opt;
            });
            select.replaceChildren(...(empty ? [new Option(empty, '')] : []), ...opts);
        }
        if (select.multiple) [...select.options].forEach((o) => { o.selected = value.includes(o.value); });
        else select.value = value;
        select.dispatchEvent(new Event('pk-sync'));
    }
    function datalist(id, list, label) {
        const el = document.getElementById(id);
        const key = JSON.stringify(list);
        if (el.dataset.key === key) return;
        el.dataset.key = key;
        el.replaceChildren(...list.map((it) => { const o = document.createElement('option'); o.value = it.key; o.textContent = label(it); return o; }));
    }

    // domains: the hosts set up, then the hosts of the range without an entry (scanners, for example)
    function domains() {
        const configured = new Set();
        state.hosts.forEach((h) => (h.domains || []).forEach((d) => configured.add(d)));
        const list = [...configured].sort();
        (state.suggest.hosts || []).forEach((it) => { if (!list.includes(it.key)) list.push(it.key); });
        if (f.host !== '' && !list.includes(f.host)) list.unshift(f.host);
        return list.filter((d) => d !== '');
    }
    function clientList() {
        const names = [...state.clients.map((c) => c.client), ...state.rows.map((r) => name(r.client)), ...state.hidden];
        return [...new Set(names.filter((n) => n !== ''))].map((c) => ({ value: c, label: c, hint: state.clientCounts[c] !== undefined ? px.num(state.clientCounts[c]) : '' }));
    }

    function options() {
        fill(field('host'), domains().map((d) => ({ value: d, label: d, hint: hint('hosts', d) })), 'Alle Hosts', f.host);
        const s = { ...STATUSES };
        (state.suggest.statuses || []).forEach((it) => { if (!s[it.key]) s[it.key] = 'Status ' + it.key; });
        if (f.status !== '' && !s[f.status]) s[f.status] = 'Status ' + f.status;
        fill(field('status'), Object.entries(s).map(([k, l]) => ({ value: k, label: l, hint: hint('statuses', k) })), 'Alle Status', f.status);
        const protos = [...new Set([...PROTOS, ...(state.suggest.protos || []).map((it) => it.key), f.proto])].filter((p) => p !== '').sort();
        fill(field('proto'), protos.map((p) => ({ value: p, label: p, hint: hint('protos', p) })), 'Alle Versionen', f.proto);
        const clients = clientList();
        fill(field('client'), clients.filter((o) => !state.hidden.includes(o.value)), 'Alle Clients', f.client);
        fill(hiddenSelect, clients, '', state.hidden);
        datalist('log-countries', state.suggest.countries || [], (it) => px.country(it.key) + ' · ' + px.num(it.count));
        datalist('log-ips', state.suggest.ips || [], (it) => px.num(it.count));
        datalist('log-paths', state.suggest.paths || [], (it) => px.num(it.count));
        datalist('log-referers', state.suggest.referers || [], (it) => px.num(it.count));
    }

    // fields: the values of the state in the fields (after a chip, a button in the details or the address)
    function fields() {
        for (const k of ['country', 'ip', 'referer']) if (document.activeElement !== field(k)) field(k).value = f[k];
        const path = field('path');
        pathExact.checked = state.pathExact;
        path.placeholder = state.pathExact ? 'Pfad genau, z. B. /login' : 'Pfad enthält …';
        if (document.activeElement !== path) path.value = state.pathExact ? f.path : f.q;
        field('hide_bots').checked = f.hide_bots;
        if (document.activeElement !== dayInput) { dayInput.value = f.day; dayInput.dispatchEvent(new Event('pk-sync')); }
        const active = f.range !== '' ? f.range : f.day === '' && f.from === '' ? 'all' : null;
        $$('button', rangeGroup).forEach((b) => b.setAttribute('aria-pressed', String(b.value === active)));
        const n = FILTERS.filter((k) => f[k] !== '' && f[k] !== false).length + state.hidden.length;
        $('[data-filters-toggle] span').textContent = 'Filter' + (n ? ' (' + n + ')' : '');
        options();
    }

    const debounce = (fn, ms) => { let t = null; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
    const typed = (key, ms, transform = (v) => v) => debounce(() => {
        const v = transform(field(key).value);
        if (v === f[key]) return;
        f[key] = v;
        changed();
    }, ms);
    field('country').addEventListener('input', typed('country', 400, (v) => v.trim().toUpperCase()));
    field('ip').addEventListener('input', typed('ip', 300));
    field('referer').addEventListener('input', typed('referer', 400));
    field('path').addEventListener('input', debounce(() => {
        const key = state.pathExact ? 'path' : 'q';
        if (field('path').value === f[key]) return;
        f[key] = field('path').value;
        changed();
    }, 300));
    // the path field switches between part (q) and exact (path); the text goes along
    pathExact.addEventListener('change', () => {
        state.pathExact = pathExact.checked;
        if (state.pathExact) {
            f.path = f.q.trim();
            f.q = '';
        } else {
            f.q = f.path;
            f.path = '';
        }
        changed();
    });
    for (const key of ['host', 'status', 'proto', 'client']) {
        field(key).addEventListener('change', () => {
            if (field(key).value === f[key]) return;
            f[key] = field(key).value;
            changed();
        });
    }
    field('hide_bots').addEventListener('change', () => {
        f.hide_bots = field('hide_bots').checked;
        changed();
    });
    hiddenSelect.addEventListener('change', () => setHidden([...hiddenSelect.selectedOptions].map((o) => o.value)));
    dayInput.addEventListener('change', () => {
        const day = validDay(dayInput.value) ? dayInput.value : '';
        if (day === f.day) return;
        f.day = day;
        if (day !== '') {
            f.range = '';
            f.from = '';
        }
        changed();
    });
    rangeGroup.addEventListener('pk-change', (e) => {
        f.range = RANGES[e.detail.value] ? e.detail.value : '';
        f.day = '';
        f.from = '';
        changed();
    });

    // the filters open with a button below 768 px, above they are always there
    const filters = $('[data-filters]');
    $('[data-filters-toggle]').addEventListener('click', (e) => {
        const open = !filters.hasAttribute('data-open');
        filters.toggleAttribute('data-open', open);
        e.currentTarget.setAttribute('aria-expanded', String(open));
    });

    // ------------------------------------------------------------------ chips

    function chipList() {
        const out = [];
        const add = (key, text) => { if (text) out.push({ key, text }); };
        add('host', f.host && 'Host: ' + f.host);
        add('status', f.status && 'Status: ' + (STATUSES[f.status] || f.status));
        add('proto', f.proto);
        add('country', f.country && (px.flag(f.country) + ' Land: ' + px.country(f.country)).trim());
        add('ip', f.ip.trim() && 'IP: ' + f.ip.trim());
        add('client', f.client && 'Nur Client: ' + f.client);
        add('q', f.q && 'Pfad enthält: ' + f.q);
        add('path', f.path && 'Pfad: ' + f.path);
        add('referer', f.referer && 'Verweis: ' + f.referer);
        add('hide_bots', f.hide_bots && 'Ohne Bots');
        add('range', f.range && 'Letzte ' + RANGES[f.range]);
        if (f.from) {
            const d = new Date(Number(f.from));
            add('from', 'Seit ' + pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '., ' + px.time(d));
        }
        if (f.day) {
            const d = new Date(midnight(f.day));
            const weekday = d.toLocaleDateString('de-DE', { weekday: 'short' }).replace('.', '');
            add('day', 'Tag: ' + weekday + ' ' + pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.');
        }
        return out;
    }

    function chips() {
        const list = chipList();
        const box = $('[data-filter-chips]');
        box.hidden = list.length === 0;
        px.fill(box, html`${list.map((c) => html`<button type="button" class="pk-tag px-fchip" data-filter-chip="${c.key}" aria-label="${'Filter ' + c.text + ' entfernen'}" data-pk-tip="Filter entfernen"><span>${c.text}</span>${icon('x')}</button>`)}
            ${list.length > 1 ? html`<button type="button" class="pk-link pk-small" data-clear-filters>Alle entfernen</button>` : ''}`);
        const n = state.hidden.length;
        const hiddenBox = $('[data-client-chips]');
        hiddenBox.hidden = n === 0;
        px.fill(hiddenBox, html`<span class="pk-small pk-muted">${n === 1 ? '1 Client ausgeblendet:' : n + ' Clients ausgeblendet:'}</span>
            ${state.hidden.map((c) => html`<button type="button" class="pk-tag px-fchip" data-show-client="${c}" aria-label="${'Client ' + c + ' wieder zeigen'}" data-pk-tip="Wieder zeigen"><span>${c}</span>${icon('x')}</button>`)}
            <button type="button" class="pk-link pk-small" data-show-all>Alle zeigen</button>`);
    }

    // ------------------------------------------------------------------ clients

    // setHidden: the rules of updatedHidden in Core. Unlike Core names with a comma are fine: this
    // panel does not split exclude_client at commas.
    function setHidden(list) {
        if (list.length > MAX_HIDDEN) px.toast('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
        state.hidden = clean(list);
        store(HIDDEN_KEY, state.hidden);
        if (f.client !== '' && state.hidden.includes(f.client)) f.client = '';
        changed();
    }
    function hideClient(n) {
        n = name(n);
        if (n === '' || state.hidden.includes(n)) return;
        if (state.hidden.length >= MAX_HIDDEN) {
            px.toast('error', 'Höchstens ' + MAX_HIDDEN + ' Clients lassen sich ausblenden.');
            return;
        }
        setHidden([...state.hidden, n]);
    }

    // ------------------------------------------------------------------ columns

    function columnMenu() {
        px.fill($('[data-columns-list]'), COLUMNS.map(([k, label]) => html`<label class="pk-check"><input type="checkbox" data-column="${k}"${state.columns.includes(k) ? px.raw(' checked') : ''}><span>${label}</span></label>`));
    }
    $('[data-columns-list]').addEventListener('change', (e) => {
        const box = e.target.closest('[data-column]');
        if (!box) return;
        const key = box.dataset.column;
        const shown = state.columns.includes(key);
        if (shown && state.columns.length === 1) {
            px.toast('error', 'Mindestens eine Spalte bleibt sichtbar.');
            box.checked = true;
            return;
        }
        state.columns = columnsOf(shown ? state.columns.filter((k) => k !== key) : [...state.columns, key]);
        store(COLUMNS_KEY, state.columns);
        state.rendered = '';
        render();
    });
    $('[data-columns-reset]').addEventListener('click', () => {
        state.columns = columnsOf(null);
        store(COLUMNS_KEY, null);
        columnMenu();
        state.rendered = '';
        render();
    });

    // ------------------------------------------------------------------ the rows

    const shown = () => COLUMNS.map((c) => c[0]).filter((k) => state.columns.includes(k));
    // ipText: an IPv4 address never breaks, an IPv6 address may after a colon
    const ipText = (ip) => (String(ip).includes(':') ? px.raw(String(ip).split(':').map(px.esc).join(':<wbr>')) : ip);
    const page = (r) => (r.is_page === null || r.is_page === undefined ? '–' : (r.is_page ? 'Ja' : 'Nein'));

    function cell(k, r, cols) {
        const label = COLUMN[k].label;
        const num = (COLUMN[k].num ? ' pk-table__num' : '') + (COLUMN[k].give ? ' ' + COLUMN[k].give : '');
        const td = (content, extra = '', value = '') => html`<td data-label="${label}" class="px-col-${k}${num}${extra}"${value !== '' ? html` data-value="${value}"` : ''}>${content}</td>`;
        switch (k) {
            case 'time': return td(html`<span class="px-nowrap">${px.stamp(r.ts)}</span>`);
            case 'status': return td(r.status ? px.state(px.statusTone(r.status), String(r.status)) : '–', ' px-nowrap');
            case 'method': return td(r.method || '–', ' pk-mono');
            case 'host': return td(r.host ? px.wbr(r.host) : '–', ' px-url');
            case 'path': return td(px.wbr(r.path), ' pk-mono px-url');
            case 'proto': return td(r.proto || '–', ' px-nowrap');
            case 'ip': return td(html`<span${r.country ? html` data-pk-tip="${px.country(r.country)}"` : ''}><span class="${String(r.ip).includes(':') ? '' : 'px-nowrap'}">${px.flag(r.country) ? px.flag(r.country) + '\u00a0' : ''}${ipText(r.ip)}</span>${r.country && r.country !== 'LAN' && !cols.includes('country') ? html` <span class="pk-muted px-nowrap">${r.country}</span>` : ''}</span>`, ' pk-mono');
            case 'country': return td(r.country ? px.label(r.country) : '–');
            case 'client': return td(html`<span class="px-client"><span>${r.client || '–'}</span>${r.is_bot && !cols.includes('bot') ? px.tag('Bot') : ''}${r.client ? html`<button type="button" class="pk-iconbtn px-quick" data-hide-client="${r.client}" data-pk-tip="${'Client „' + r.client + '“ ausblenden'}" aria-label="${'Client ' + r.client + ' ausblenden'}">${icon('eye-off')}</button>` : ''}</span>`);
            case 'bot': return td(r.is_bot ? px.tag('Bot') : '–');
            case 'ua': return td(r.ua || '–', ' px-url');
            case 'referer': return td(r.referer ? px.wbr(r.referer) : '–', ' px-url');
            case 'bytes': return td(px.bytes(r.bytes));
            case 'bytes_in': return td(px.bytes(r.bytes_in || 0));
            case 'duration': return td(px.ms(r.duration_ms));
            case 'page': return td(page(r));
            default: return td('');
        }
    }

    function details(r, cols) {
        const kv = (dt, dd, cls = '') => html`<div><dt>${dt}</dt><dd class="${cls}">${dd}</dd></div>`;
        return html`<tr class="px-detail" data-detail="${r.id}"><td colspan="${cols.length + 1}"><div class="pk-stack">
            <dl class="pk-kv">${kv('Pfad', px.wbr(r.path), 'pk-mono')}${kv('Methode', r.method || '–', 'pk-mono')}${kv('Protokoll', r.proto || '–')}${kv('Download', px.bytes(r.bytes))}${kv('Upload', px.bytes(r.bytes_in || 0))}${kv('Dauer', px.ms(r.duration_ms))}
            ${kv('Land', px.label(r.country))}${kv('Client', (r.client || '–') + (r.is_bot ? ' (Bot)' : ''))}${kv('User-Agent', r.ua || '–')}${kv('Verweis', r.referer ? px.wbr(r.referer) : '–')}</dl>
            <div class="pk-actions">
                <button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-only="ip" data-value="${r.ip}">Nur diese IP-Adresse</button>
                ${r.host ? html`<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-only="host" data-value="${r.host}">Nur dieser Host</button>` : ''}
                ${r.client ? html`<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-only="client" data-value="${r.client}">Nur dieser Client</button>
                <button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-hide-client="${r.client}">${icon('eye-off')} Client „${r.client}“ ausblenden</button>` : ''}
            </div></div></td></tr>`;
    }

    function row(r, cols) {
        const open = state.open.has(r.id);
        const what = (r.method || '') + ' ' + (r.path || '');
        return html`<tr data-row="${r.id}" class="${state.fresh && r.id > state.fresh ? 'px-new' : ''}">${cols.map((k) => cell(k, r, cols))}
            <td class="pk-table__act"><button type="button" class="pk-iconbtn px-toggle" aria-expanded="${String(open)}" aria-label="${'Details zu ' + what.trim()}" data-pk-tip="${open ? 'Details schließen' : 'Details'}" data-toggle="${r.id}">${icon('chevron-down')}</button></td></tr>
            ${open ? details(r, cols) : ''}`;
    }

    function render() {
        const cols = shown();
        const rows = state.rows;
        $('[data-loading]', panel).hidden = true;
        $('[data-log-wrap]').hidden = rows.length === 0;
        $('[data-log-foot]').hidden = rows.length === 0;
        const empty = $('[data-log-empty]');
        empty.hidden = rows.length > 0;
        if (!rows.length) {
            state.rendered = '';
            const filtered = chipList().length > 0;
            px.fill(empty, filtered || state.hidden.length
                ? html`<div class="pk-empty">${icon('search')}<div><b>Keine passenden Zugriffe</b><p>Entferne einen Filter oder wähle einen längeren Zeitraum.</p></div>${filtered
                    ? html`<button type="button" class="pk-btn pk-btn--plain" data-clear-filters>Alle Filter entfernen</button>`
                    : html`<button type="button" class="pk-btn pk-btn--plain" data-show-all>Alle Clients zeigen</button>`}</div>`
                : html`<div class="pk-empty">${icon('list')}<div><b>Keine passenden Zugriffe</b><p>Hier erscheinen Anfragen, sobald sie über den Proxy laufen.</p></div><a class="pk-btn" href="/hosts">Hosts ansehen</a></div>`);
            return;
        }
        $('[data-log-count]').textContent = px.plural(rows.length, 'Zugriff', 'Zugriffe') + (rows.length >= state.limit && state.limit >= MAX_LIMIT ? ', mehr zeigt ein engerer Filter' : '');
        $('[data-older]').hidden = !(rows.length >= state.limit && state.limit < MAX_LIMIT);
        // the same rows again: nothing to do (a new table would take the focus and the text selection)
        const key = cols.join(',') + '|' + state.fresh + '|' + [...state.open].join(',') + '|' + rows.map((r) => r.id).join(',');
        if (key === state.rendered) return;
        state.rendered = key;
        const focus = document.activeElement?.closest?.('[data-toggle], [data-hide-client], [data-only]');
        const again = focus && table.contains(focus) ? [...focus.attributes].find((a) => ['data-toggle', 'data-hide-client', 'data-only'].includes(a.name)) : null;
        const againRow = focus?.closest('[data-row], [data-detail]');
        px.fill(table.tHead.rows[0], html`${cols.map((k) => html`<th class="px-col-${k}${COLUMN[k].num ? ' pk-table__num' : ''}${COLUMN[k].give ? ' ' + COLUMN[k].give : ''}" data-col="${k}">${COLUMN[k].label}</th>`)}<th><span class="pk-sr">Details</span></th>`);
        px.fill(table.tBodies[0], rows.map((r) => row(r, cols)));
        if (again && againRow) {
            const id = againRow.dataset.row || againRow.dataset.detail;
            const scope = $(`[data-row="${id}"]`, table)?.parentNode;
            const target = scope && [...$$(`[${again.name}]`, scope)].find((el) => el.getAttribute(again.name) === again.value
                && (el.closest('[data-row]')?.dataset.row === id || el.closest('[data-detail]')?.dataset.detail === id));
            target?.focus();
        }
    }

    // ------------------------------------------------------------------ clicks

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-filter-chip]'))) {
            const key = el.dataset.filterChip;
            if (FILTERS.includes(key)) f[key] = key === 'hide_bots' ? false : '';
            if (key === 'path') state.pathExact = false;
            changed();
        } else if ((el = hit('[data-clear-filters]'))) {
            FILTERS.forEach((k) => { f[k] = k === 'hide_bots' ? false : ''; });
            state.pathExact = false;
            changed();
        } else if ((el = hit('[data-show-client]'))) {
            setHidden(state.hidden.filter((x) => x !== el.dataset.showClient));
        } else if ((el = hit('[data-show-all]'))) {
            setHidden([]);
        } else if ((el = hit('[data-hide-client]'))) {
            e.stopPropagation();
            hideClient(el.dataset.hideClient);
        } else if ((el = hit('[data-only]'))) {
            const key = el.dataset.only;
            f[key] = key === 'client' ? name(el.dataset.value) : el.dataset.value;
            changed();
        } else if ((el = hit('[data-toggle]'))) {
            toggle(Number(el.dataset.toggle));
        } else if ((el = hit('[data-older]'))) {
            state.limit = Math.min(MAX_LIMIT, state.limit + LIMIT);
            px.busy(el, () => load(true).catch(() => {}));
        } else if ((el = hit('tr[data-row]')) && !hit('a, button, input, select') && !window.getSelection()?.toString()) {
            // a click into the row opens its details, unless it selected text
            toggle(Number(el.dataset.row));
        }
    });
    function toggle(id) {
        if (state.open.has(id)) state.open.delete(id);
        else state.open.add(id);
        render();
    }

    $('[data-live]').addEventListener('click', (e) => {
        state.live = !state.live;
        e.currentTarget.setAttribute('aria-pressed', String(state.live));
        const dot = $('[data-live-state]');
        dot.className = 'pk-state' + (state.live ? ' pk-state--green' : '');
        dot.textContent = state.live ? 'Live' : 'Angehalten';
        if (state.live) refresh.now();
    });

    // ------------------------------------------------------------------ start

    readUrl();
    columnMenu();
    fields();
    chips();
    // every 2 s while live; px.live waits while a field has the focus or the tab is hidden
    const refresh = px.live(() => {
        loadSide();
        return state.live && !state.inflight ? load(false) : undefined;
    }, 2);
    load(false).catch(() => {});
    loadSide();
})();
