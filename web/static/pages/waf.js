/*
 * Web-Firewall (Core: waf.templ, waf.go; API /api/waf/…): problems on top, then four tabs Übersicht
 * (key figures, hits per hour or day, the most frequent rules and hosts), Protokoll (hits with filters,
 * "Ausnahme anlegen"), Ausnahmen (for all hosts and per host) and Einstellungen (central settings with
 * partials/waf-tuning, web/static/waf.js). Only the open tab loads its data; Übersicht and Protokoll
 * every 15 s. Tab, period and filters stay in the address.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const TABS = ['uebersicht', 'protokoll', 'ausnahmen', 'einstellungen'];
    const DAYS = ['1', '7', '30'];
    const MODES = ['off', 'detect', 'block'];
    const ACTIONS = { detect: 'Erkannt', block: 'Blockiert' };
    const FILTERS = ['host', 'rule', 'action', 'ip', 'country', 'q'];
    // from so many hosts with WAF on, Ausnahmen lists links instead of loading every host
    const HOST_EXCEPTIONS_MAX = 25;
    const TARGET_NAME = /^[A-Za-z0-9_.\-[\]]+$/;
    const MSG_NOT_EXCLUDABLE = 'Für diese Regel gibt es keine Ausnahme: Sie wertet die Punktzahl aus, eine Ausnahme schaltet den Schutz auf dem Pfad ganz ab.';

    const strs = (list) => (Array.isArray(list) ? list.map(String) : []);
    const objects = (list) => (Array.isArray(list) ? list.filter((x) => x && typeof x === 'object') : []);
    const domainOf = (h) => String((h.domains || [])[0] || '#' + h.id);
    const where = (e) => (e.path_prefix ? 'unter ' + e.path_prefix : 'überall');
    // param: a parameter of a rule (ARGS:query) may break after its colon
    const param = (target) => (target ? px.raw(String(target).split(':').map(px.esc).join(':<wbr>')) : '–');
    const hostLink = (domain) => '/hosts' + px.query({ q: String(domain).startsWith('#') ? '' : domain });

    // rules that only add up the score (949, 959, 980) get no exception
    function excludable(id) {
        if (!/^\d+$/.test(String(id ?? ''))) return false;
        return ![949, 959, 980].includes(Math.floor(Number(id) / 1000));
    }
    // the path of a hit without its query as the start of an exception
    const pathPrefix = (path) => String(path || '').split('?')[0] || '/';
    // "COLLECTION:name" when Proxy knows the collection for exceptions, else null
    function exceptionTarget(target, collections) {
        target = String(target || '').trim();
        if (target.length > 100 || !target.includes(':')) return null;
        const i = target.indexOf(':');
        return collections.includes(target.slice(0, i)) && TARGET_NAME.test(target.slice(i + 1)) ? target : null;
    }

    // ------------------------------------------------------------------ state and address

    const state = {
        tab: TABS.includes(px.param('tab')) ? px.param('tab') : 'uebersicht',
        days: DAYS.includes(px.param('days')) ? px.param('days') : '1',
        filter: Object.fromEntries(FILTERS.map((k) => [k, px.param(k)])),
        limit: 100,
        status: null, loaded: false, hostNames: [], wafHosts: [], hits: [],
        settings: null, hasCentral: false, centralExceptions: [], groups: null,
        seq: 0,
    };
    if (!ACTIONS[state.filter.action]) state.filter.action = '';

    function writeUrl() {
        const params = { tab: state.tab === 'uebersicht' ? '' : state.tab, days: state.days === '1' ? '' : state.days };
        FILTERS.forEach((k) => { params[k] = state.filter[k]; });
        px.setParams(params);
    }
    const filtered = () => FILTERS.some((k) => state.filter[k] !== '');

    // ------------------------------------------------------------------ loading

    // refresh: the status and the open tab; seq drops answers that came too late
    async function refresh() {
        const seq = ++state.seq;
        if (!(await loadStatus(seq)) || seq !== state.seq) return;
        if (state.tab !== 'einstellungen') await loadHosts();
        if (seq !== state.seq) return;
        if (state.tab === 'protokoll') await loadLog(seq);
        else if (state.tab === 'ausnahmen') await loadExceptions(seq);
        else if (state.tab === 'einstellungen') await loadSettingsTab();
        else await loadOverview(seq);
    }

    async function loadStatus(seq) {
        let s;
        try {
            s = await px.api('/api/waf/status');
        } catch (e) {
            if (e.status === 404) unavailable();
            else if (!state.loaded) {
                px.loadFailed(e.message);
                $('[data-waf-loading]').hidden = true;
            }
            return false;
        }
        if (seq !== state.seq) return false;
        const error = String(s.error || '').trim();
        const loaded = !!s.rules_loaded;
        if ('module' in s ? s.module === false : (!loaded && error.includes('ohne WAF-Modul'))) {
            unavailable();
            return false;
        }
        state.status = {
            crs: String(s.crs_version || ''), coraza: String(s.coraza_version || ''), loaded, error,
            hosts: objects(s.hosts), v19: 'exception_targets' in s, targets: strs(s.exception_targets),
            bypassed: Number(s.bypassed_today || 0),
        };
        state.loaded = true;
        px.loaded();
        status();
        return true;
    }

    function unavailable() {
        state.status = null;
        $('[data-waf-loading]').hidden = true;
        $('[data-waf-unavailable]').hidden = false;
        $('[data-waf-main]').hidden = true;
    }

    async function loadHosts() {
        try {
            const proxies = objects(await px.api('/api/hosts')).filter((h) => h.kind === 'proxy');
            state.hostNames = proxies.map((h) => [String(h.id), domainOf(h)]).sort((a, b) => a[1].localeCompare(b[1]));
            state.wafHosts = proxies.filter((h) => (h.waf_mode || 'off') !== 'off');
        } catch {
            state.hostNames = [];
            state.wafHosts = [];
        }
        hostOptions();
    }

    function hostName(id) {
        const hit = state.hostNames.find(([k]) => k === String(id));
        if (hit) return hit[1];
        const st = state.status?.hosts.find((h) => String(h.host_id) === String(id));
        return st ? st.domain : 'Host ' + id;
    }

    // a 422 of the web firewall: its field messages, else the message
    const apiError = (e) => {
        const fields = e.data && e.data.fields ? Object.values(e.data.fields) : [];
        return fields.length ? fields.join(' ') : e.message;
    };
    const note = (el, text) => {
        el.hidden = !text;
        $('span', el).textContent = text ? ' ' + text : '';
    };

    // ------------------------------------------------------------------ status: line below the title, problems on top

    function status() {
        const s = state.status;
        $('[data-waf-loading]').hidden = true;
        $('[data-waf-unavailable]').hidden = true;
        $('[data-waf-main]').hidden = false;
        $('[data-waf-sub]').textContent = 'Prüft Anfragen mit den OWASP-Regeln' + (s.crs ? ' (CRS ' + s.crs + ')' : '') + (s.coraza ? ', Coraza ' + s.coraza : '')
            + '. Den Modus stellst du pro Host unter Hosts ein.';
        $('[data-waf-rules-error]').hidden = s.loaded;
        $('[data-waf-rules-text]').textContent = s.error || 'unbekannter Fehler';
        const errors = s.hosts.filter((h) => String(h.error || '').trim() !== '');
        const box = $('[data-waf-host-errors]');
        box.hidden = errors.length === 0;
        px.fill(box, errors.map((h) => {
            const domain = h.domain || hostName(h.host_id);
            return html`<div class="pk-note pk-note--red" role="alert" data-waf-host-error><div><b>${domain + ' läuft ohne Web-Firewall'}</b>${String(h.error).trim()}</div><a class="pk-btn pk-btn--plain pk-btn--small" href="${hostLink(domain)}">Host ansehen</a></div>`;
        }));
    }

    // ------------------------------------------------------------------ tabs

    const tabs = $('[data-waf-tabs]');
    function showTab(tab) {
        $(`[data-tab="${tab}"]`, tabs).click();
    }
    // pk95-ui.js switches the tabs (click, arrow keys, px.showTabOf); the page follows aria-selected
    new MutationObserver(() => {
        const tab = $('[aria-selected="true"]', tabs)?.dataset.tab;
        if (!tab || tab === state.tab) return;
        state.tab = tab;
        writeUrl();
        refresh();
    }).observe(tabs, { subtree: true, attributes: true, attributeFilter: ['aria-selected'] });

    // filterBy: a filter from a rule, a host, an address or a key figure, always shown in Protokoll
    function filterBy(key, value) {
        if (!FILTERS.includes(key)) return;
        state.filter[key] = value;
        state.limit = 100;
        logFilters();
        if (state.tab !== 'protokoll' && !(key === 'host' && state.tab === 'uebersicht' && value === '')) {
            state.tab = 'protokoll';
            showTab('protokoll');
        }
        writeUrl();
        refresh();
    }

    // ------------------------------------------------------------------ Übersicht

    const days = $('[data-days]');
    $$('button', days).forEach((b) => b.setAttribute('aria-pressed', String(b.value === state.days)));
    days.addEventListener('pk-change', (e) => {
        state.days = DAYS.includes(e.detail.value) ? e.detail.value : '1';
        writeUrl();
        refresh();
    });

    async function loadOverview(seq) {
        const now = Date.now();
        try {
            const d = await px.api('/api/waf/stats' + px.query({ from: now - Number(state.days) * 86400000, to: now, host: state.filter.host }));
            if (seq !== state.seq) return;
            note($('[data-stats-error]'), '');
            overview(d && typeof d === 'object' ? d : {});
        } catch (e) {
            if (seq !== state.seq || e.status === 401) return;
            note($('[data-stats-error]'), apiError(e));
            $('[data-stats]').hidden = true;
        }
        $('[data-stats-loading]').hidden = true;
    }

    function overview(d) {
        const host = state.filter.host;
        $('[data-overview-title]').textContent = host !== '' ? 'Übersicht: ' + hostName(host) : 'Übersicht';
        $('[data-overview-host]').hidden = host === '';
        $('[data-stats]').hidden = false;
        const hits = Number(d.hits || 0);
        const blocks = Number(d.blocks || 0);
        $('[data-waf-hits]').textContent = px.num(hits);
        $('[data-waf-blocks]').textContent = px.num(blocks);
        $('[data-waf-detected]').textContent = px.num(Math.max(0, hits - blocks));
        $('[data-waf-bypassed]').hidden = !state.status.v19;
        $('[data-waf-bypassed-count]').textContent = px.num(state.status.bypassed);
        // the tiles lead to Protokoll with their filter; the address works without the script too
        $$('[data-waf-summary] a[data-filter]').forEach((a) => {
            a.href = '/waf' + px.query({ tab: 'protokoll', host, action: a.dataset.value });
        });

        // hits per hour (24 hours) or per day; red and yellow, never green beside red
        const series = objects(d.series);
        const daily = Number(d.bucket_ms || 0) >= 86400000;
        $('[data-chart-title]').textContent = daily ? 'Treffer je Tag' : 'Treffer je Stunde';
        pk95ui.chart($('[data-waf-chart]'), {
            type: 'bars', label: daily ? 'Treffer je Tag' : 'Treffer je Stunde', labelsName: daily ? 'Tag' : 'Uhrzeit',
            labels: series.map((p) => (daily ? px.stamp(p.ts).slice(0, 6) : px.time(p.ts))),
            series: [
                { name: 'Nur erkannt', color: 'yellow', values: series.map((p) => Math.max(0, Number(p.hits || 0) - Number(p.blocks || 0))) },
                { name: 'Blockiert', color: 'red', values: series.map((p) => Number(p.blocks || 0)) },
            ],
        });
        const by = d.hits_by_paranoia || {};
        const levels = ['1', '2', '3', '4', '0'].filter((l) => Number(by[l] || 0) > 0)
            .map((l) => (l === '0' ? 'vor 1.9' : 'Stufe ' + l) + ': ' + px.num(by[l]));
        $('[data-waf-levels]').hidden = levels.length === 0;
        $('[data-waf-levels]').textContent = 'Treffer nach Stufe: ' + levels.join(' · ');

        rank($('[data-waf-top="rules"]'), objects(d.top_rules).slice(0, 8), (r) => ['rule', String(r.rule_id), html`<span class="pk-mono">${r.rule_id}</span> ${r.msg || ''}`]);
        rank($('[data-waf-top="hosts"]'), objects(d.top_hosts).slice(0, 8), (r) => ['host', String(r.host_id), r.domain || '?']);
    }

    // rank: the most frequent ones; the longest bar is 100 %, a click shows their hits in Protokoll
    function rank(list, items, row) {
        const max = Math.max(1, ...items.map((r) => Number(r.count || 0)));
        px.fill(list, items.length ? items.map((r) => {
            const [key, value, label] = row(r);
            return html`<li><div><button type="button" class="pk-link px-rankname" data-filter="${key}" data-value="${value}" data-pk-tip="Im Protokoll zeigen">${label}</button><span>${px.num(r.count)}</span></div>
                <div class="pk-bar"><span data-width="${Math.max(1, Math.round(100 * Number(r.count || 0) / max))}"></span></div></li>`;
        }) : html`<li class="pk-muted">Keine Treffer.</li>`);
        $$('[data-width]', list).forEach((s) => s.style.setProperty('--pk-value', s.dataset.width + '%'));
    }

    // ------------------------------------------------------------------ Protokoll

    const filters = $('[data-log-filters]');
    const control = (k) => $(`[data-log-filter="${k}"]`, filters);
    function hostOptions() {
        const select = control('host');
        const want = state.filter.host;
        select.replaceChildren(new Option('Alle Hosts', ''), ...state.hostNames.map(([id, d]) => new Option(d, id)));
        if (want !== '' && !state.hostNames.some(([id]) => id === want)) select.append(new Option(hostName(want), want));
        select.value = want;
        select.dispatchEvent(new Event('pk-sync'));
    }
    // logFilters: the filters of the state into the fields
    function logFilters() {
        ['action', 'rule', 'ip', 'q'].forEach((k) => {
            const c = control(k);
            if (c.value !== state.filter[k]) {
                c.value = state.filter[k];
                c.dispatchEvent(new Event('pk-sync'));
            }
        });
        if (control('host').value !== state.filter.host) hostOptions();
        const chip = $('[data-log-country]', filters);
        chip.hidden = state.filter.country === '';
        px.fill(chip, state.filter.country ? html`<span aria-hidden="true">${px.flag(state.filter.country)}</span>${'Land: ' + px.country(state.filter.country)}${icon('x')}` : '');
        chip.setAttribute('aria-label', 'Filter Land ' + px.country(state.filter.country) + ' entfernen');
        $('[data-log-clear]', filters).hidden = !filtered();
    }
    logFilters();

    let typing = null;
    filters.addEventListener('change', (e) => {
        const k = e.target.dataset?.logFilter;
        if (k !== 'host' && k !== 'action') return;
        state.filter[k] = e.target.value;
        state.limit = 100;
        logFilters();
        writeUrl();
        refresh();
    });
    filters.addEventListener('input', (e) => {
        const k = e.target.dataset?.logFilter;
        if (!['rule', 'ip', 'q'].includes(k)) return;
        clearTimeout(typing);
        typing = setTimeout(() => {
            state.filter[k] = e.target.value.trim();
            state.limit = 100;
            $('[data-log-clear]', filters).hidden = !filtered();
            writeUrl();
            refresh();
        }, 300);
    });

    function clearFilters() {
        FILTERS.forEach((k) => { state.filter[k] = ''; });
        state.limit = 100;
        logFilters();
        writeUrl();
        refresh();
    }

    async function loadLog(seq) {
        const f = state.filter;
        const panel = $('#waf-protokoll');
        try {
            const d = await px.api('/api/waf/events' + px.query({ host: f.host, rule: f.rule, action: f.action, ip: f.ip, country: f.country, q: f.q, limit: state.limit }));
            if (seq !== state.seq) return;
            state.hits = objects(Array.isArray(d) ? d : d?.items);
            note($('[data-log-error]'), '');
        } catch (e) {
            if (seq !== state.seq || e.status === 401) return;
            state.hits = [];
            note($('[data-log-error]'), apiError(e));
        }
        $('[data-loading]', panel).hidden = true;
        hitList();
    }

    const onlyDetected = (hit, r) => (hit.block_paranoia || 0) > 0 && r.paranoia > hit.block_paranoia;

    function hitList() {
        const list = $('[data-waf-events]');
        const hits = state.hits;
        const failed = !$('[data-log-error]').hidden;
        list.hidden = hits.length === 0;
        $('[data-log-foot]').hidden = hits.length === 0;
        $('[data-log-count]').textContent = px.plural(hits.length, 'Treffer', 'Treffer') + (hits.length >= state.limit ? ', die neuesten' : '');
        $('[data-log-older]').hidden = !(hits.length >= state.limit && state.limit < 500);
        const empty = $('[data-log-empty]');
        empty.hidden = hits.length > 0 || failed;
        if (!hits.length) {
            px.fill(empty, html`<div class="pk-empty">${icon('shield')}<div><b>${filtered() ? 'Keine passenden Treffer' : 'Noch keine Treffer'}</b><p>Hier erscheinen Anfragen, bei denen eine Regel angeschlagen hat.</p></div>${filtered() ? html`<button type="button" class="pk-btn pk-btn--plain" data-log-clear>Filter zurücksetzen</button>` : ''}</div>`);
        }
        px.fill(list, hits.map((hit, i) => html`<li data-waf-hit="${hit.id ?? ''}">
            <time data-pk-tip="${px.dateTime(hit.ts || 0)}" tabindex="0">${px.stamp(hit.ts || 0)}</time>
            <div>
                <span class="pk-actions px-hitline">
                    ${px.badge(hit.action === 'block' ? 'red' : 'yellow', ACTIONS[hit.action] || hit.action || 'Erkannt')}
                    <button type="button" class="pk-link" data-filter="host" data-value="${String(hit.host_id || '')}" data-pk-tip="Nur diesen Host zeigen">${hit.domain || '?'}</button>
                    <button type="button" class="pk-link pk-mono px-nowrap" data-filter="ip" data-value="${hit.ip || ''}" data-pk-tip="Nur diese Adresse zeigen"><span aria-hidden="true">${px.flag(hit.country)}</span> ${hit.ip || ''}</button>
                    <span class="pk-muted">${(hit.anomaly_score || 0) + ' Punkte'}</span>
                </span>
                <span class="pk-mono px-url px-path">${(hit.method || '') + ' ' + (hit.path || '')}</span>
                <ul class="px-rules">${objects(hit.rules).map((r, j) => html`<li data-waf-rule="${r.id ?? ''}">
                    <span><button type="button" class="pk-link pk-mono" data-filter="rule" data-value="${String(r.id ?? '')}" data-pk-tip="Nur diese Regel zeigen">${r.id || '?'}</button> ${r.msg || ''}
                        ${r.paranoia > 0 ? html` <span class="pk-tag" data-waf-rule-level="${r.paranoia}">${'Stufe ' + r.paranoia + (onlyDetected(hit, r) ? ' · nur erkannt' : '')}</span>` : ''}
                        ${r.target ? html`<small class="px-url">${'in ' + r.target + (r.data ? ': ' : '')}${r.data ? html`<span class="pk-mono">${r.data}</span>` : ''}</small>` : ''}</span>
                    ${hit.host_id && excludable(r.id) ? html`<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-waf-except="${i + ':' + j}">Ausnahme anlegen</button>` : ''}</li>`)}</ul>
            </div></li>`));
    }

    // ------------------------------------------------------------------ the exception of a hit

    const exDialog = $('#waf-exception');
    const exForm = $('[data-exception-form]', exDialog);
    const ex = { hit: null, target: '' };

    async function newException(button, hit, r) {
        await px.busy(button, async () => {
            await loadSettings(); // "Für alle Hosts" needs the central settings
            const target = String(r.target || '');
            const collections = target !== '' ? state.status.targets : [];
            const usable = exceptionTarget(target, collections);
            ex.hit = hit;
            ex.target = usable || '';
            exForm.reset();
            const f = exForm.elements;
            f.rule_id.value = String(r.id);
            ruleCheck();
            f.path_prefix.value = pathPrefix(hit.path || '/');
            f.use_target.checked = usable !== null;
            $('[data-exception-target]', exForm).hidden = usable === null;
            f.use_target.disabled = usable === null;
            $('[data-exception-target-label]', exForm).textContent = 'Nur für den Parameter ' + (usable || '');
            const hint = $('[data-exception-target-hint]', exForm);
            hint.hidden = !(target !== '' && usable === null && collections.length);
            hint.textContent = 'Die Regel hat ' + target + ' getroffen. Dafür gibt es keine Ausnahme je Parameter, sie gilt für die ganze Regel.';
            $('[data-exception-scope]', exForm).hidden = !state.hasCentral;
            $('[data-exception-scope]', exForm).disabled = !state.hasCentral;
            $('[data-exception-scope-host]', exForm).textContent = 'Nur für ' + String(hit.domain || '');
            $('#waf-exception-title').textContent = 'Ausnahme für ' + String(hit.domain || '');
            delete exDialog.dataset.dirty;
            exDialog.showModal();
        });
    }

    // a rule that only adds up the score is refused by the browser's own check, at the field
    const ruleCheck = () => {
        const v = String(exForm.elements.rule_id.value).trim();
        exForm.elements.rule_id.setCustomValidity(/^\d+$/.test(v) && !excludable(v) ? MSG_NOT_EXCLUDABLE : '');
    };
    exForm.elements.rule_id.addEventListener('input', ruleCheck);

    px.submit(exForm, async () => {
        const f = exForm.elements;
        const rule = String(f.rule_id.value).trim();
        const body = { rule_id: parseInt(rule, 10), path_prefix: String(f.path_prefix.value).trim(), note: String(f.note.value).trim() };
        if (f.use_target.checked && ex.target !== '') body.target = ex.target;
        const central = state.hasCentral && f.scope.value === 'all';
        const domain = String(ex.hit.domain || '');
        const saved = await px.api(central ? '/api/waf/settings/exceptions' : '/api/hosts/' + ex.hit.host_id + '/waf/exceptions', { method: 'POST', body });
        const at = (body.path_prefix !== '' ? ' unter ' + body.path_prefix : (central ? ' überall' : ' für den ganzen Host')) + (body.target ? ', nur ' + body.target : '');
        if (central && saved && typeof saved === 'object') state.centralExceptions.push(saved);
        delete exDialog.dataset.dirty;
        exDialog.close();
        px.toast('success', 'Ausnahme angelegt: Regel ' + body.rule_id + at + ' (' + (central ? 'alle Hosts' : domain) + ').');
    }, (key) => String(key).replace(/^exceptions\.\d+\./, ''));

    // ------------------------------------------------------------------ Ausnahmen

    async function loadExceptions(seq) {
        await loadSettings();
        if (seq !== state.seq) return;
        centralExceptions();
        const panel = $('[data-waf-host-exceptions]');
        const noteBox = $('[data-host-exceptions-note]');
        const table = $('#host-exceptions');
        if (state.wafHosts.length > HOST_EXCEPTIONS_MAX) {
            $('[data-loading]', panel).hidden = true;
            $('[data-host-exceptions-table]').hidden = true;
            $('[data-host-exceptions-search]').hidden = true;
            noteBox.hidden = false;
            px.fill(noteBox, html`<p class="pk-muted">Zu viele Hosts, um alle auf einmal zu laden. Die Ausnahmen stehen im Dialog des jeweiligen Hosts:</p>
                <p class="pk-actions">${state.wafHosts.map((h) => html`<a href="${hostLink(domainOf(h))}">${domainOf(h)}</a>`)}</p>`);
            return;
        }
        const lists = await Promise.all(state.wafHosts.map(async (h) => {
            try {
                const w = await px.api('/api/hosts/' + h.id + '/waf');
                return objects(w.exceptions).map((e) => Object.assign({}, e, { host_id: h.id, domain: domainOf(h) }));
            } catch {
                return [];
            }
        }));
        if (seq !== state.seq) return;
        const rows = lists.flat().sort((a, b) => a.domain.localeCompare(b.domain) || a.rule_id - b.rule_id);
        state.hostExceptions = rows;
        $('[data-loading]', panel).hidden = true;
        $('[data-host-exceptions-table]').hidden = rows.length === 0;
        $('[data-host-exceptions-search]').hidden = rows.length < 2;
        noteBox.hidden = rows.length > 0;
        if (!rows.length) px.fill(noteBox, html`<p class="pk-muted">Kein Host hat eigene Ausnahmen. Du legst sie im Protokoll mit „Ausnahme anlegen“ an.</p>`);
        px.rows(table, rows.map((e, i) => html`<tr>
            <td data-value="${e.domain}" class="px-break"><a href="${hostLink(e.domain)}">${px.wbr(e.domain)}</a></td>
            <td data-label="Regel" class="pk-mono" data-value="${String(e.rule_id).padStart(6, '0')}">${e.rule_id}</td>
            <td data-label="Pfad" class="pk-mono px-url">${e.path_prefix ? px.wbr(e.path_prefix) : 'überall'}</td>
            <td data-label="Parameter" class="pk-mono px-url">${param(e.target)}</td>
            <td data-label="Notiz">${e.note ? html`<span class="pk-muted">${e.note}</span>` : ''}</td>
            <td class="pk-table__act"><button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${'Ausnahme für Regel ' + e.rule_id + ' auf ' + e.domain + ' löschen'}" data-pk-tip="Löschen" data-host-exception="${i}">${icon('trash')}</button></td></tr>`));
        const search = $('[data-host-exceptions-search] input');
        if (search.value) search.dispatchEvent(new Event('input', { bubbles: true }));
    }

    function centralExceptions() {
        const box = $('[data-waf-central-exceptions]');
        box.hidden = !state.hasCentral;
        if (!state.hasCentral) return;
        const list = state.centralExceptions;
        $('[data-central-none]').hidden = list.length > 0;
        $('[data-central-table]').hidden = list.length === 0;
        px.rows($('#central-exceptions'), list.map((e) => html`<tr>
            <td class="pk-mono" data-value="${String(e.rule_id).padStart(6, '0')}">${e.rule_id}</td>
            <td data-label="Pfad" class="pk-mono px-url">${e.path_prefix ? px.wbr(e.path_prefix) : 'überall'}</td>
            <td data-label="Parameter" class="pk-mono px-url">${param(e.target)}</td>
            <td data-label="Notiz">${e.note ? html`<span class="pk-muted">${e.note}</span>` : ''}</td>
            <td class="pk-table__act"><button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${'Ausnahme für Regel ' + e.rule_id + ' löschen'}" data-pk-tip="Löschen" data-central-exception="${e.id}">${icon('trash')}</button></td></tr>`));
    }

    async function deleteCentral(e) {
        if (!(await px.confirm({ title: 'Ausnahme für Regel ' + e.rule_id + ' löschen?', text: 'Regel ' + e.rule_id + ' prüft dann auf allen Hosts wieder ' + where(e) + '.', button: 'Löschen' }))) return;
        try {
            await px.api('/api/waf/settings/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
            state.centralExceptions = state.centralExceptions.filter((x) => String(x.id) !== String(e.id));
            centralExceptions();
            px.toast('success', 'Ausnahme für Regel ' + e.rule_id + ' gelöscht.');
        } catch (err) { px.fail(err); }
    }

    async function deleteHost(e) {
        if (!(await px.confirm({ title: 'Ausnahme für Regel ' + e.rule_id + ' auf ' + e.domain + ' löschen?', text: 'Regel ' + e.rule_id + ' prüft auf ' + e.domain + ' dann wieder ' + where(e) + '.', button: 'Löschen' }))) return;
        try {
            await px.api('/api/hosts/' + e.host_id + '/waf/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
            px.toast('success', 'Ausnahme für Regel ' + e.rule_id + ' gelöscht.');
            await refresh();
        } catch (err) { px.fail(err); }
    }

    // ------------------------------------------------------------------ Einstellungen

    const settingsForm = $('[data-settings-form]');
    const tuning = $('[data-waf-tuning]', settingsForm);

    // loadSettings: the central settings, once; refreshing and other tabs never overwrite what is typed
    async function loadSettings() {
        if (state.settings || !state.status || !state.status.v19) return;
        try {
            fillSettings(await px.api('/api/waf/settings'));
            note($('[data-settings-error]'), '');
        } catch (e) {
            if (e.status !== 401) note($('[data-settings-error]'), e.message);
        }
    }

    async function loadSettingsTab() {
        const v19 = state.status.v19;
        $('[data-settings-old]').hidden = v19;
        if (!v19) {
            $('[data-settings-loading]').hidden = true;
            return;
        }
        await loadSettings();
        if (state.settings && state.hasCentral && state.groups === null) {
            try {
                state.groups = objects(await px.api('/api/waf/groups'));
            } catch {
                state.groups = [];
            }
            pxWaf.setup(tuning, { groups: state.groups });
            fillSettings(state.settings);
        }
        $('[data-settings-loading]').hidden = true;
        $('[data-waf-settings]').hidden = !state.settings;
    }

    function fillSettings(s) {
        s = s || {};
        state.settings = s;
        state.hasCentral = !!s.central && typeof s.central === 'object';
        if (state.hasCentral) state.centralExceptions = objects(s.exceptions);
        const f = settingsForm.elements;
        f.use_internal_networks.checked = !!s.use_internal_networks;
        f.bypass_cidrs.value = strs(s.bypass_cidrs).join('\n');
        f.bypass_cidrs.dispatchEvent(new Event('pk-sync'));
        $('[data-settings-title]').textContent = state.hasCentral ? 'Zentrale Einstellungen' : 'Einstellungen';
        const central = $('[data-central-only]', settingsForm);
        central.hidden = !state.hasCentral;
        central.disabled = !state.hasCentral;
        if (state.hasCentral && state.groups !== null) {
            f.new_host_mode.value = MODES.includes(s.new_host_mode) ? s.new_host_mode : 'detect';
            f.new_host_mode.dispatchEvent(new Event('pk-sync'));
            pxWaf.fill(tuning, pxWaf.tuningForm(s.central, s.defaults || {}), { defaults: s.defaults || {}, suggested: s.suggested || {} });
        }
        px.saved(settingsForm);
    }

    // central.limits.max_args → limits.max_args (the fields of the partial), the rest by its name
    px.submit(settingsForm, async () => {
        const f = settingsForm.elements;
        const body = { use_internal_networks: f.use_internal_networks.checked, bypass_cidrs: px.lines(f.bypass_cidrs.value) };
        if (state.hasCentral) {
            body.new_host_mode = f.new_host_mode.value;
            body.central = pxWaf.tuningPayload(pxWaf.read(tuning), state.settings.defaults || {});
        }
        fillSettings(await px.api('/api/waf/settings', { method: 'PUT', body }));
        px.toast('success', 'Einstellungen gespeichert.');
    }, (key) => String(key).replace(/^central\./, ''));

    // ------------------------------------------------------------------ clicks

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-filter]'))) {
            e.preventDefault();
            filterBy(el.dataset.filter, el.dataset.value || '');
        } else if (hit('[data-log-clear]')) clearFilters();
        else if ((el = hit('[data-log-older]'))) {
            state.limit = Math.min(500, state.limit + 100);
            px.busy(el, refresh);
        } else if ((el = hit('[data-waf-except]'))) {
            const [i, j] = el.dataset.wafExcept.split(':').map(Number);
            const h = state.hits[i];
            if (h) newException(el, h, objects(h.rules)[j]);
        } else if ((el = hit('[data-central-exception]'))) {
            const x = state.centralExceptions.find((c) => String(c.id) === el.dataset.centralException);
            if (x) deleteCentral(x);
        } else if ((el = hit('[data-host-exception]'))) {
            const x = (state.hostExceptions || [])[Number(el.dataset.hostException)];
            if (x) deleteHost(x);
        }
    });

    // ------------------------------------------------------------------ start

    if (state.tab !== 'uebersicht') showTab(state.tab);
    refresh();
    px.live(() => (state.tab === 'uebersicht' || state.tab === 'protokoll' ? refresh() : Promise.resolve()), 15);
})();
