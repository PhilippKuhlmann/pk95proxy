/*
 * Sicherheit (Core: security.templ, security.go; API /api/security, /api/blocklists): the country
 * rule, the blocklists, the automatic IP bans with their rules and the dry run, bans by hand and
 * hiding the server software. The states and tables come anew every 30 s, every 2 s while a rule or
 * a list is being set up; the forms are filled once and keep what is typed meanwhile.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const REASONS = {
        scan: 'Scan', auth: 'Anmeldefehler', not_found: 'Nicht gefunden', unknown_hosts: 'Unbekannte Hosts',
        repeat: 'Wiederholung', waf: 'Web-Firewall', manual: 'Von Hand',
    };
    const THRESHOLDS = ['scan_hits', 'auth_fails', 'not_found', 'repeat_hits', 'unknown_hosts', 'waf_blocks', 'window_minutes', 'ban_hours'];
    // where a message of GuardConfig.Validate and handleAddBan (guard.go) belongs
    const GUARD_FIELDS = [
        [/^Scan-Pfade/, 'scan_hits'], [/^Anmeldefehler/, 'auth_fails'], [/^Nicht gefundene/, 'not_found'],
        [/^Wiederholungen/, 'repeat_hits'], [/^Unbekannte Hostnamen/, 'unknown_hosts'], [/^WAF-Blocks/, 'waf_blocks'],
        [/Zeitfenster/, 'window_minutes'], [/Sperrdauer/, 'ban_hours'], [/IP-Adresse|CIDR/, 'exempt'],
    ];
    const BAN_FIELDS = [[/Sperrdauer/, 'hours'], [/IP-Adresse|Bereich|Adress|Nie sperren/, 'ip']];
    const LIST_FIELDS = [[/Namen/, 'name'], [/Adresse|https|Liste gibt es schon|eigene Listen/, 'url']];

    const reason = (r) => REASONS[r] || r;
    const sameSet = (a, b) => a.length === b.length && a.every((c) => b.includes(c));
    const byName = (a, b) => px.country(a).localeCompare(px.country(b), 'de');
    // 08.11., 14:03 Uhr (the state of a blocklist)
    const listStamp = (ts) => px.stamp(ts).slice(0, 6) + ', ' + px.time(ts) + ' Uhr';
    const set = (control, value) => {
        if (control.type === 'checkbox') control.checked = !!value;
        else control.value = value ?? '';
        control.dispatchEvent(new Event('pk-sync'));
    };

    // ------------------------------------------------------------------ state

    const state = {
        sec: null, bl: null, filled: false, loaded: false,
        // countries: the choice of each mode and what is applied
        rows: [], traffic: {}, picked: { block: [], allow: [] }, saved: { mode: 'block', block: [], allow: [] },
    };

    const countryForm = $('[data-country-form]');
    const guardForm = $('[data-guard-form]');
    const banForm = $('[data-ban-form]');
    const listForm = $('[data-blocklist-form]');
    const bansTable = $('#bans');
    const banSearch = $('[data-ban-search]');
    const hideServer = $('[data-hide-server]');

    const busy = () => !!(state.sec && (state.sec.queued || state.sec.running));
    const mode = () => (countryForm.elements.mode.value === 'allow' ? 'allow' : 'block');
    const current = () => state.picked[mode()] || [];

    let fast = null;
    async function load() {
        try {
            const [sec, bl] = await Promise.all([
                px.api('/api/security'),
                px.api('/api/blocklists').catch((e) => {
                    if (e.status === 401 || e.status === 0) throw e;
                    return { lists: [], status: null, error: e.message };
                }),
            ]);
            state.sec = sec;
            state.bl = bl;
            if (!state.filled) fill(sec);
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            if (!state.loaded) {
                px.loadFailed(e.message);
                $$('[data-loading]').forEach((el) => { el.hidden = true; });
            }
            throw e;
        } finally {
            // while a rule or a list is being set up, every 2 s
            clearTimeout(fast);
            if (busy() || (state.bl?.lists || []).some((l) => l.pending)) {
                fast = setTimeout(() => { if (!px.pageBusy()) refresh.now(); }, 2000);
            }
        }
    }

    // fill: the forms from the first answer (as mount() in Core); later answers leave them alone
    function fill(d) {
        state.filled = true;
        state.saved = { mode: d.mode === 'allow' ? 'allow' : 'block', block: [...(d.blocked || [])], allow: [...(d.allowed || [])] };
        state.picked = { block: [...state.saved.block], allow: [...state.saved.allow] };
        $$('input[name="mode"]', countryForm).forEach((r) => { r.checked = r.value === state.saved.mode; });
        fillGuard(d.guard || {});
        countries();
    }

    function fillGuard(g) {
        const f = guardForm.elements;
        set(f.enabled, g.enabled);
        set(f.notify, g.notify);
        set(f.exempt, (g.exempt || []).join('\n'));
        THRESHOLDS.forEach((k) => set(f[k], String(g[k] ?? 0)));
        f.enabled.disabled = false;
        $('[data-guard-save]').disabled = false;
        px.saved(guardForm);
    }

    function render() {
        const d = state.sec;
        countryState(d);
        countryButtons();
        blocklists();
        bans(d);
        hideServer.disabled = hideServer.getAttribute('aria-busy') === 'true';
        if (hideServer.getAttribute('aria-busy') !== 'true') hideServer.setAttribute('aria-checked', String(!!d.hide_server));
    }

    // ------------------------------------------------------------------ countries

    function countryState(d) {
        const f = d.firewall;
        let out;
        if (busy()) out = px.state('blue', 'Wird geladen …');
        else if (f && f.error) out = html`${px.state('red', 'Fehler')}<span class="pk-error">${f.error}</span>`;
        else if (f && (f.countries || []).length) {
            out = html`${px.state('green', 'Aktiv: ' + px.plural(f.countries.length, 'Land', 'Länder') + ' ' + (f.mode === 'allow' ? 'freigegeben' : 'gesperrt')
                + ', ' + px.num(f.networks) + ' Netzbereiche, seit ' + px.stamp(f.applied_at))}
                <span class="pk-help">${'Bisher ' + px.num(f.dropped || 0) + ' Pakete verworfen (Stand der letzten Prüfung). Verworfene Verbindungen erscheinen nicht in den Zugriffen.'}</span>`;
        } else out = px.state('', 'Keine Länderregel aktiv');
        px.fill($('[data-country-state]'), out);
    }

    // the countries of the world map; those with requests in 7 days first, they are the likely ones
    async function loadCountries() {
        const [world, stats] = await Promise.all([
            px.api('/world.json').catch(() => null),
            px.api('/api/stats' + px.query({ range: '7d' })).catch(() => null),
        ]);
        const traffic = {};
        ((stats && stats.countries) || []).forEach((c) => { traffic[c.key] = Number(c.count) || 0; });
        state.traffic = traffic;
        const codes = Object.keys((world && world.countries) || {});
        codes.sort((a, b) => (traffic[b] || 0) - (traffic[a] || 0) || byName(a, b));
        const hasTraffic = Object.keys(traffic).length > 0;
        $('[data-country-count]').textContent = px.num(codes.length) + ' Länder' + (hasTraffic ? ' · Zahl rechts: Zugriffe in 7 Tagen' : '');
        px.fill($('[data-country-list]'), codes.length ? codes.map((c) => html`<label data-country="${c}" data-name="${px.country(c).toLowerCase()}" data-pk-tip="${px.country(c)}">
            <input type="checkbox" name="country" value="${c}"><span aria-hidden="true">${px.flag(c)}</span><span>${px.country(c)}</span>${traffic[c]
                ? html`<small>${px.num(traffic[c])}<span class="pk-sr"> Zugriffe in 7 Tagen</span></small>` : ''}</label>`)
            : html`<p class="pk-error">Die Liste der Länder ließ sich nicht laden.</p>`);
        countries();
        search();
    }

    // countries: the choice of the mode in the list, the chips, the texts
    function countries() {
        const m = mode();
        const chosen = current();
        $$('input[name="country"]', countryForm).forEach((c) => { c.checked = chosen.includes(c.value); });
        $$('[data-mode-only]', countryForm).forEach((p) => { p.hidden = p.dataset.modeOnly !== m; });
        $('[data-chosen-title]').textContent = m === 'allow' ? 'Freigegebene Länder' : 'Gesperrte Länder';
        const tip = m === 'allow' ? 'Nicht mehr freigeben' : 'Entsperren';
        px.fill($('[data-chosen]'), chosen.length
            ? [...chosen].sort(byName).map((c) => html`<button type="button" class="px-chip" data-unpick="${c}" data-pk-tip="${tip}" aria-label="${px.country(c) + ': ' + tip}"><span aria-hidden="true">${px.flag(c)}</span>${px.country(c)}${icon('x')}</button>`)
            : html`<span class="pk-muted">${m === 'allow' ? 'Noch keine. Wähle mindestens ein Land aus.' : 'Keine. Alle Länder dürfen zugreifen.'}</span>`);
        countryButtons();
    }

    const applied = () => mode() === state.saved.mode && sameSet(state.saved[mode()] || [], current());
    function countryButtons() {
        const same = applied();
        $('[data-country-unsaved]').hidden = same;
        $('[data-country-apply]').disabled = !state.filled || same || busy() || (mode() === 'allow' && current().length === 0);
        // back at the applied state: nothing unsaved any more, the refresh may go on
        if (same) px.saved(countryForm);
    }

    function pick(code, on) {
        const m = mode();
        state.picked[m] = state.picked[m].filter((c) => c !== code);
        if (on) state.picked[m].push(code);
    }

    // after proxy.js has marked the form (both listen on document, proxy.js first)
    document.addEventListener('change', (e) => {
        if (!countryForm.contains(e.target)) return;
        if (e.target.name === 'country') {
            pick(e.target.value, e.target.checked);
            countries();
        } else if (e.target.name === 'mode') countries();
    });
    countryForm.addEventListener('click', (e) => {
        const chip = e.target.closest('[data-unpick]');
        if (!chip) return;
        pick(chip.dataset.unpick, false);
        countryForm.dataset.dirty = '1';
        countries();
    });

    const countrySearch = $('[data-country-search]');
    function search() {
        const q = countrySearch.value.trim().toLowerCase();
        $$('[data-country]', countryForm).forEach((l) => {
            l.hidden = q !== '' && !l.dataset.name.includes(q) && q.toUpperCase() !== l.dataset.country;
        });
    }
    countrySearch.addEventListener('input', search);
    // Enter in the search does not apply the rule
    countrySearch.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });

    // confirmText: what applying means (Security::confirmText)
    function confirmText() {
        const next = current();
        const n = next.length;
        if (mode() === 'allow') {
            let text = 'Nur noch ' + (n === 1 ? '1 Land erreicht' : n + ' Länder erreichen') + ' deine Dienste von außen.';
            text += next.includes('DE')
                ? ' Im Urlaub oder über einen VPN-Dienst im Ausland kommst du dann nicht mehr an deine Dienste.'
                : ' Deutschland ist nicht dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.';
            const excluded = Object.entries(state.traffic).reduce((sum, [code, count]) => (code !== 'LAN' && !next.includes(code) ? sum + count : sum), 0);
            if (excluded) text += ' In den letzten 7 Tagen kamen ' + px.num(excluded) + ' Zugriffe aus anderen Ländern.';
            return text;
        }
        let text = n ? px.plural(n, 'Land wird', 'Länder werden') + ' gesperrt.' : 'Die Sperre wird aufgehoben.';
        if (next.includes('DE')) text += ' Deutschland ist dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.';
        return text;
    }

    px.submit(countryForm, async () => {
        const m = mode();
        const yes = await px.confirm({ title: m === 'allow' ? 'Freigabe übernehmen?' : 'Ländersperre übernehmen?', tone: 'blue', button: 'Übernehmen', text: confirmText() });
        if (!yes) return;
        const list = [...current()];
        await px.api('/api/security/countries', { method: 'PUT', body: { mode: m, countries: list } });
        state.saved = { ...state.saved, mode: m, [m]: list };
        px.saved(countryForm);
        countryButtons();
        px.toast('success', 'Regel wird geladen …');
        await refresh.now();
    });

    // ------------------------------------------------------------------ blocklists

    const listOn = (l) => !!(l.enabled || l.included_by);
    function listLine(l) {
        if (l.error) {
            return l.fetched_at
                ? 'Abruf gescheitert, die Fassung vom ' + listStamp(l.fetched_at) + ' bleibt aktiv: ' + l.error
                : 'Abruf gescheitert: ' + l.error + '. Das Panel versucht es alle 30 Minuten erneut.';
        }
        if (l.pending) return 'Wird geladen …';
        if (l.fetched_at) return px.num(l.count || 0) + ' Einträge, Stand ' + listStamp(l.fetched_at);
        return '';
    }

    function blocklists() {
        const bl = state.bl || {};
        const lists = bl.lists || [];
        const status = bl.status || {};
        const problem = bl.error || status.error || '';
        let out;
        if (problem) out = html`${px.state('red', 'Fehler')}<span class="pk-error">${problem}</span>`;
        else if (status.networks) out = px.state('green', px.num(status.networks) + ' Netze gesperrt, ' + px.num(status.dropped || 0) + ' Pakete abgewiesen');
        else if (lists.some((l) => l.enabled)) out = px.state('blue', 'Wird eingerichtet …');
        else out = px.state('', 'Keine Liste aktiv');
        px.fill($('[data-blocklist-state]'), out);
        px.fill($('[data-blocklist-rows]'), lists.map((l) => {
            const line = listOn(l) ? listLine(l) : '';
            return html`<div class="pk-setting">
                <span><b>${l.name}</b>${l.recommended ? html` <span class="pk-tag">Empfohlen</span>` : ''}
                    ${l.description ? html`<small>${l.description}</small>` : ''}
                    ${l.custom && (l.urls || [])[0] ? html`<small class="pk-mono px-url">${px.wbr(l.urls[0])}</small>` : ''}
                    ${l.warning ? html`<small class="px-warn">${l.warning}</small>` : ''}
                    ${l.included_by ? html`<small>${'Über die ' + l.included_by + ' aktiv'}</small>` : ''}
                    ${line ? html`<small class="${l.error ? 'px-bad' : ''}">${line}</small>` : ''}</span>
                <span class="pk-actions">
                    ${l.custom ? html`<button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${l.name + ' löschen'}" data-pk-tip="Löschen" data-list-delete="${l.id}">${icon('trash')}</button>` : ''}
                    <button type="button" class="pk-switch" role="switch" data-pk-remote aria-checked="${String(listOn(l))}" aria-label="${l.name}"
                        data-pk-tip="${l.included_by ? 'Über die ' + l.included_by + ' aktiv' : listOn(l) ? 'Ausschalten' : 'Einschalten'}"${l.included_by ? px.raw(' disabled') : ''} data-list-toggle="${l.id}"></button>
                </span></div>`;
        }));
    }

    const listOf = (id) => (state.bl?.lists || []).find((l) => String(l.id) === String(id));

    async function toggleList(button, l) {
        const on = !listOn(l);
        if (on && l.warning && !(await px.confirm({ title: l.name + ' einschalten?', tone: 'blue', button: 'Einschalten', text: l.warning }))) return;
        await px.busy(button, async () => {
            try {
                await px.api('/api/blocklists/' + encodeURIComponent(l.id), { method: 'PUT', body: { enabled: on } });
                px.toast('success', l.name + (on ? ' eingeschaltet.' : ' ausgeschaltet.'));
            } catch (e) { px.fail(e); }
            await refresh.now();
        });
    }

    async function removeList(l) {
        if (!(await px.confirm({ title: l.name + ' löschen?', button: 'Löschen', text: l.name + ' wird entfernt, die Adressen daraus sind danach nicht mehr gesperrt.' }))) return;
        try {
            await px.api('/api/blocklists/' + encodeURIComponent(l.id), { method: 'DELETE' });
            px.toast('success', l.name + ' gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    px.submit(listForm, async () => {
        const item = await px.api('/api/blocklists', { method: 'POST', body: { name: listForm.elements.name.value, url: listForm.elements.url.value.trim() } });
        px.toast('success', item.name + ' hinzugefügt.');
        listForm.reset();
        px.saved(listForm);
        await refresh.now();
    }, LIST_FIELDS);

    // ------------------------------------------------------------------ bans

    function bans(d) {
        const s = d.ban_status || {};
        const g = d.guard || {};
        px.fill($('[data-ban-state]'), html`${s.error ? html`<span class="pk-error">${s.error}</span>` : ''}
            ${g.enabled ? px.state('green', 'Automatik aktiv, ' + px.plural(d.bans_total || 0, 'Adresse', 'Adressen') + ' gesperrt')
                : px.state('', 'Automatik ausgeschaltet, ' + px.plural(d.bans_total || 0, 'Sperre', 'Sperren') + ' aktiv')}
            ${!s.error && s.applied_at ? html`<span class="pk-help">${'Bisher ' + px.num(s.dropped || 0) + ' Pakete verworfen (Stand ' + px.stamp(s.applied_at) + ').'}</span>` : ''}`);
        const list = d.bans || [];
        $('[data-bans] [data-loading]').hidden = true;
        $('[data-bans-table]').hidden = list.length === 0;
        $('[data-bans-foot]').hidden = list.length === 0;
        $('[data-bans-empty]').hidden = list.length > 0;
        if (!list.length) {
            px.fill($('[data-bans-empty]'), html`<div class="pk-empty">${icon('shield')}<div><b>Keine Sperren</b><p>Hier stehen Adressen, die die Automatik oder du von Hand gesperrt hast.</p></div><button type="button" class="pk-btn pk-btn--plain" data-ban-first>IP von Hand sperren</button></div>`);
        }
        const pad = (n) => String(n || 0).padStart(15, '0');
        px.rows(bansTable, list.map((b) => html`<tr data-ban="${b.ip}">
            <td data-value="${b.ip}"><span class="pk-mono px-nowrap"><span aria-hidden="true">${px.flag(b.country)}</span> ${b.ip}</span><small>${px.country(b.country)}</small></td>
            <td data-label="Grund" class="px-hyph">${reason(b.reason) + ((b.strikes || 1) > 1 ? ' (' + b.strikes + '.)' : '')}</td>
            <td data-label="Details" class="px-break"><span class="px-url">${px.wbr(b.detail || '')}</span>${b.host ? html`<small>${px.wbr(b.host)}</small>` : ''}</td>
            <td data-label="Seit" class="px-nowrap px-col800" data-value="${pad(b.created_at)}">${px.stamp(b.created_at)}</td>
            <td data-label="Bis" class="px-nowrap" data-value="${b.expires_at ? pad(b.expires_at) : '9'}">${b.expires_at ? px.stamp(b.expires_at) : 'Dauerhaft'}<small class="px-alt800">${'seit ' + px.stamp(b.created_at)}</small></td>
            <td class="pk-table__act">
                <button type="button" class="pk-iconbtn" aria-label="${'Sperre für ' + b.ip + ' aufheben'}" data-pk-tip="Sperre aufheben" data-unban="${b.ip}">${icon('x')}</button>
                <button type="button" class="pk-iconbtn" aria-label="${b.ip + ' nie mehr sperren'}" data-pk-tip="Nie sperren" data-exempt="${b.ip}">${icon('shield')}</button>
            </td></tr>`));
        if (banSearch.value) banSearch.dispatchEvent(new Event('input', { bubbles: true }));
        else banCount(list.length);
    }

    function banCount(shown) {
        const d = state.sec;
        const n = (d.bans || []).length;
        let text = n < (d.bans_total || 0) ? 'Die neuesten ' + px.num(n) + ' von ' + px.num(d.bans_total) : px.plural(n, 'Sperre', 'Sperren');
        if (shown !== n) text = px.num(shown) + ' von ' + text;
        $('[data-bans-count]').textContent = text;
    }
    bansTable.addEventListener('pk-filtered', (e) => banCount(e.detail.shown));

    async function unban(ip, exempt) {
        const yes = await px.confirm(exempt
            ? { title: ip + ' nie mehr sperren?', tone: 'blue', button: 'Nie mehr sperren', text: ip + ' wird entsperrt und kommt auf die Liste „Nie sperren“.' }
            : { title: 'Sperre für ' + ip + ' aufheben?', tone: 'blue', button: 'Aufheben', text: ip + ' wird entsperrt. Macht die Adresse weiter, wird sie erneut gesperrt.' });
        if (!yes) return;
        try {
            await px.api('/api/security/bans' + px.query({ ip, exempt: exempt ? '1' : '' }), { method: 'DELETE' });
            px.toast('success', ip + ' entsperrt.');
            if (exempt) {
                // the rules show the new entry; typed changes there stay
                const f = guardForm.elements.exempt;
                if (!px.lines(f.value).includes(ip)) set(f, (f.value.trim() + '\n' + ip).trim());
            }
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    px.submit(banForm, async () => {
        const res = await px.api('/api/security/bans', { method: 'POST', body: { ip: banForm.elements.ip.value.trim(), hours: parseInt(banForm.elements.hours.value, 10) || 0 } });
        px.toast('success', res.ip + ' gesperrt.');
        set(banForm.elements.ip, '');
        px.saved(banForm);
        await refresh.now();
    }, BAN_FIELDS);

    // ------------------------------------------------------------------ rules and the dry run

    px.submit(guardForm, async () => {
        const f = guardForm.elements;
        const body = { enabled: f.enabled.checked, notify: f.notify.checked, exempt: px.lines(String(f.exempt.value).replace(/,/g, '\n')) };
        THRESHOLDS.forEach((k) => { body[k] = parseInt(f[k].value, 10) || 0; });
        fillGuard(await px.api('/api/security/guard', { method: 'PUT', body }));
        px.toast('success', 'Gespeichert.');
        await refresh.now();
    }, GUARD_FIELDS);

    const scanPanel = $('[data-scan-result]');
    const scanTable = $('#scan');
    // scan: a dry run with the saved rules; with apply the hits are banned at once
    async function scan(button, apply) {
        await px.busy(button, async () => {
            try {
                const res = await px.api('/api/security/guard/scan', { method: 'POST', body: { apply } });
                if (apply) {
                    px.toast('success', px.plural(Number(res.added) || 0, 'Adresse', 'Adressen') + ' gesperrt.');
                    scanPanel.hidden = true;
                    await refresh.now();
                    return;
                }
                const matches = res.matches || [];
                $('[data-scan-title]').textContent = matches.length ? px.plural(matches.length, 'Adresse', 'Adressen') + ' der letzten 24 Stunden' : 'Letzte 24 Stunden geprüft';
                $('[data-scan-table]').hidden = matches.length === 0;
                $('[data-scan-none]').hidden = matches.length > 0;
                $('[data-scan-apply]').hidden = matches.length === 0;
                $('[data-scan-count]').textContent = matches.length ? 'Probelauf mit den gespeicherten Regeln' : '';
                px.rows(scanTable, matches.map((m) => html`<tr>
                    <td data-value="${m.ip}"><span class="pk-mono px-nowrap"><span aria-hidden="true">${px.flag(m.country)}</span> ${m.ip}</span><small>${px.country(m.country)}</small></td>
                    <td data-label="Grund">${reason(m.reason)}</td>
                    <td data-label="Details"><span class="px-url">${m.detail || ''}</span></td>
                    <td data-label="Host" class="px-break">${px.wbr(m.host || '')}</td></tr>`));
                scanPanel.hidden = false;
                scanPanel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            } catch (e) { px.fail(e); }
        });
    }

    // ------------------------------------------------------------------ server software

    async function toggleHideServer() {
        const on = hideServer.getAttribute('aria-checked') !== 'true';
        hideServer.setAttribute('aria-checked', String(on));
        await px.busy(hideServer, async () => {
            try {
                await px.api('/api/security/hide-server', { method: 'PUT', body: { enabled: on } });
                state.sec.hide_server = on;
                px.toast('success', 'In Caddy übernommen.');
            } catch (e) {
                hideServer.setAttribute('aria-checked', String(!on));
                px.fail(e);
            }
        });
    }

    // ------------------------------------------------------------------ clicks

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-list-toggle]'))) { const l = listOf(el.dataset.listToggle); if (l && !l.included_by) toggleList(el, l); }
        else if ((el = hit('[data-list-delete]'))) { const l = listOf(el.dataset.listDelete); if (l) removeList(l); }
        else if ((el = hit('[data-unban]'))) unban(el.dataset.unban, false);
        else if ((el = hit('[data-exempt]'))) unban(el.dataset.exempt, true);
        else if ((el = hit('[data-ban-first]'))) banForm.elements.ip.focus();
        else if ((el = hit('[data-scan]'))) scan(el, false);
        else if ((el = hit('[data-scan-apply]'))) scan(el, true);
        else if (hit('[data-scan-discard]')) scanPanel.hidden = true;
        else if ((el = hit('[data-hide-server]')) && state.sec) toggleHideServer();
    });

    // ------------------------------------------------------------------ start

    const refresh = px.live(load, 30);
    refresh.now();
    loadCountries();
})();
