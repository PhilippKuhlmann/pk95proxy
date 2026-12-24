/*
 * Hosts (Core: hosts.templ, hostform.templ; API /api/hosts): the list with target, certificate and
 * page views of the last 7 days, every 20 s anew; filter by kind and search (?kind=, ?q=); the host
 * dialog with tabs and the web firewall; switch, maintenance and delete in each row.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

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
    const WAF_MODE_HINTS = {
        off: 'Keine Prüfung.',
        detect: 'Prüft jede Anfrage und protokolliert Treffer, lässt aber alles durch. Gut zum Einstieg.',
        block: 'Weist Anfragen ab, deren Punktzahl die Schwelle erreicht (403).',
    };
    const PENDING = 'Caddy holt das Zertifikat noch. Der Hostname muss per DNS auf diesen Server zeigen und Port 80 muss aus dem Internet erreichbar sein.';
    // the fields of HostInput (the API refuses unknown ones)
    const FIELDS = ['access_list_id', 'tls_min', 'tls_bsi', 'allow_http', 'block_exploits', 'maintenance', 'maintenance_bypass',
        'maintenance_text', 'kind', 'redirect_url', 'redirect_code', 'redirect_keep_path', 'status_title', 'status_hosts',
        'domains', 'scheme', 'upstream_host', 'upstream_port', 'skip_verify', 'upstream_host_header', 'hsts',
        'security_headers', 'enabled', 'notes'];
    // where a message of HostInput.Validate (store.go) belongs
    const ERROR_FIELDS = [
        [/Ziel der Weiterleitung|zeigt auf sich selbst/, 'redirect_url'],
        [/Status für die Weiterleitung/, 'redirect_code'],
        [/Domain|Hostname|Wildcards/, 'domains'],
        [/Ziel-Protokoll/, 'scheme'],
        [/kein gültiges Ziel|Caddy-Admin-API/, 'upstream_host'],
        [/Ziel-Port/, 'upstream_port'],
        [/Wartungstext/, 'maintenance_text'],
        [/Titel darf/, 'status_title'],
        [/Dienst für die Statusseite/, 'status_hosts'],
        [/Sicherheits-Header/, 'security_headers'],
        [/Notiz/, 'notes'],
        [/TLS-Mindestversion/, 'tls_min'],
        [/HSTS/, 'hsts'],
        [/Zugriffsliste/, 'access_list_id'],
        [/Art von Host/, 'kind'],
        [/WAF/, 'mode'],
    ];
    // like qualifiesForPublicCert in caddy.go: no certificate of Let's Encrypt for these names
    const INTERNAL_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];

    const splitDomains = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');
    const isInternal = (d) => INTERNAL_SUFFIXES.some((s) => d.toLowerCase().endsWith(s));
    const strs = (a) => (Array.isArray(a) ? a.map(String) : []);
    const dayLabel = (day) => day.slice(8, 10) + '.' + day.slice(5, 7) + '.';
    const first = (h) => (h.domains || [])[0] || 'Host';

    // ------------------------------------------------------------------ state

    const state = {
        hosts: [], lists: [], checks: {}, daily: {}, wafStatus: null, wafErrors: {},
        kind: KINDS[px.param('kind')] ? px.param('kind') : '', q: px.param('q'), loaded: false,
    };

    const panel = $('[data-hosts]');
    const table = $('#hosts');
    const search = $('[data-host-search]');
    const kinds = $('[data-host-kinds]');
    search.value = state.q;
    $$('button', kinds).forEach((b) => b.setAttribute('aria-pressed', String(b.value === state.kind)));

    async function load() {
        try {
            const [hosts, lists, checks, daily, status] = await Promise.all([
                px.api('/api/hosts'),
                px.api('/api/access-lists').catch(() => []),
                px.api('/api/hosts/checks').catch(() => []),
                px.api('/api/hosts/daily' + px.query({ days: 7, hide_bots: 1 })).catch(() => null),
                px.api('/api/waf/status').catch(() => null),
            ]);
            state.hosts = Array.isArray(hosts) ? hosts : [];
            state.lists = Array.isArray(lists) ? lists : [];
            state.checks = {};
            (Array.isArray(checks) ? checks : []).forEach((c) => { state.checks[c.host_id] = c; });
            // a Caddy without the WAF module: no web firewall (Waf::status)
            state.wafStatus = status && status.module !== false ? status : null;
            state.wafErrors = {};
            ((state.wafStatus && state.wafStatus.hosts) || []).forEach((h) => {
                const e = String(h.error || '').trim();
                if (e) state.wafErrors[h.host_id] = e;
            });
            state.daily = dailyCells(daily);
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            // with hosts on the page, the offline strip says enough; on the first load the note
            if (!state.loaded) {
                px.loadFailed(e.message);
                $('[data-loading]', panel).hidden = true;
            }
            throw e;
        }
    }

    // ------------------------------------------------------------------ list

    const listName = (id) => state.lists.find((l) => String(l.id) === String(id))?.name;
    // matches: every word of the search somewhere in the host (Hosts::matches)
    function matches(h) {
        const words = state.q.trim().toLowerCase().split(/\s+/).filter((w) => w !== '');
        if (!words.length) return true;
        let target = String(h.upstream_host || '');
        if (target !== '' && h.upstream_port) target += ':' + h.upstream_port;
        const hay = [(h.domains || []).join('\n'), target, target !== '' ? (h.scheme || 'http') + '://' + target : '',
            h.redirect_url || '', h.status_title || '', h.notes || '', listName(h.access_list_id || 0) || ''].join('\n').toLowerCase();
        return words.every((w) => hay.includes(w));
    }
    // highlight: the domain with the words of the search marked
    // highlight: a domain with the words of the search marked; it breaks after a dot before anywhere else
    function highlight(text) {
        const words = state.q.trim().split(/\s+/).filter((w) => w !== '');
        if (!words.length) return px.wbr(text);
        const re = new RegExp('(' + words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'iu');
        return text.split(re).map((p, i) => (i % 2 === 1 ? html`<mark>${p}</mark>` : px.wbr(p)));
    }
    const siteURL = (d) => (d && !d.includes('*') ? 'https://' + d : '');
    const target = (x) => {
        const host = String(x.upstream_host).includes(':') ? '[' + x.upstream_host + ']' : x.upstream_host;
        return x.scheme + '://' + host + ':' + x.upstream_port;
    };
    const daysLeft = (notAfter) => Math.floor((notAfter - Date.now() / 1000) / 86400);
    function protection(x) {
        const out = [];
        if (x.access_list_id) out.push(listName(x.access_list_id) || 'Zugriffsliste');
        if (x.block_exploits && x.kind === 'proxy') out.push('Angriffsfilter');
        if (x.hsts) out.push('HSTS');
        if (x.tls_min === '1.3') out.push('TLS 1.3');
        if (x.tls_bsi) out.push('BSI');
        if (x.allow_http) out.push('HTTP erlaubt');
        return out.join(', ');
    }

    // dailyCells: page views per day and host (Daily::forDomains), summed over the domains
    function dailyCells(daily) {
        const out = {};
        if (!daily || !Array.isArray(daily.days) || !daily.days.length) return out;
        const byHost = {};
        (daily.hosts || []).forEach((h) => {
            const series = {};
            (h.series || []).forEach((p) => { series[p.date] = p; });
            byHost[String(h.host || '').trim()] = series;
        });
        const days = [...daily.days].sort();
        state.hosts.forEach((x) => {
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
            out[x.id] = { series, today: series[series.length - 1].p.pages, total: series.reduce((n, s) => n + s.p.pages, 0),
                max: Math.max(1, ...series.map((s) => s.p.pages)) };
        });
        return out;
    }

    function badges(x) {
        const out = [];
        if (x.kind !== 'proxy') out.push(px.tag(KINDS[x.kind] || x.kind));
        if (x.maintenance) out.push(px.badge('yellow', x.maintenance_bypass ? 'Wartung, intern erreichbar' : 'Wartung'));
        if (state.wafErrors[x.id]) out.push(html`<span class="pk-badge pk-badge--red" tabindex="0" data-pk-tip="${state.wafErrors[x.id]}">WAF-Fehler</span>`);
        else if (x.kind === 'proxy' && x.waf_mode === 'block') out.push(px.badge('green', 'WAF blockiert'));
        else if (x.kind === 'proxy' && x.waf_mode === 'detect') out.push(px.tag('WAF erkennt'));
        if (x.kind === 'proxy' && x.waf_inherit === false) out.push(px.tag('Eigene WAF-Einstellungen'));
        return out.length ? html`<span class="pk-actions px-badges">${out}</span>` : '';
    }

    function domainCell(x) {
        return html`<td data-value="${first(x)}">
            ${(x.domains || []).map((d) => html`<span class="px-domain"><a href="${'/log?host=' + encodeURIComponent(d)}" data-pk-tip="Zugriffe ansehen">${highlight(d)}</a>${siteURL(d)
                ? html`<a class="pk-iconbtn" href="${siteURL(d)}" target="_blank" rel="noopener noreferrer" data-pk-tip="${x.enabled ? siteURL(d) + ' in neuem Tab öffnen' : 'Host ist deaktiviert'}" aria-label="${siteURL(d) + ' in neuem Tab öffnen' + (x.enabled ? '' : ' (Host ist deaktiviert)')}">${icon('external')}</a>` : ''}</span>`)}
            ${badges(x)}
            ${x.notes ? html`<small>${x.notes}</small>` : ''}${viewsLine(x)}</td>`;
    }

    // viewsLine: the page views in a line of the domain cell while the column "Aufrufe" gives way (641–1279 px)
    function viewsLine(x) {
        const v = state.daily[x.id];
        return v ? html`<small class="px-alt1280">${'Aufrufe: ' + px.num(v.today) + ' heute, ' + px.num(v.total) + ' in 7 Tagen'}</small>` : '';
    }

    // targetText: the address of a proxy target; it may break after "://", never inside the address
    function targetText(x) {
        const t = target(x);
        const i = t.indexOf('://') + 3;
        return html`<span>${t.slice(0, i)}<wbr><span class="px-nowrap">${t.slice(i)}</span></span>`;
    }

    function targetCell(x) {
        let inner;
        if (x.kind === 'redirect') inner = html`<span class="pk-mono px-url">${px.wbr(x.redirect_url)}</span><small>${'Status ' + x.redirect_code + (x.redirect_keep_path ? ', Pfad bleibt erhalten' : '')}</small>`;
        else if (x.kind === 'dead') inner = html`<span class="pk-muted">Antwortet mit 404</span>`;
        else if (x.kind === 'status') inner = px.plural((x.status_hosts || []).length, 'Dienst', 'Dienste') + ' öffentlich sichtbar';
        else {
            const c = state.checks[x.id];
            const known = x.enabled && c && c.upstream_known;
            inner = known
                ? html`<span class="pk-state pk-state--${c.upstream_up ? 'green' : 'red'} pk-mono" tabindex="0" data-pk-tip="${c.upstream_up ? 'Ziel erreichbar' : 'Ziel nicht erreichbar'}">${targetText(x)}</span>${c.upstream_up ? html`<span class="pk-sr">, erreichbar</span>` : html`<small class="pk-error">${c.upstream_error || 'Ziel nicht erreichbar'}</small>`}`
                : html`<span class="pk-mono">${targetText(x)}</span>`;
        }
        // the certificate below the target while its column gives way (641–1279 px)
        return html`<td data-label="Ziel" data-value="${x.kind === 'proxy' ? target(x) : x.redirect_url || x.kind}">${inner}<div class="px-alt1280 px-certline">${certInner(x)}</div></td>`;
    }

    function certCell(x) {
        const c = state.checks[x.id];
        const sort = !x.enabled ? 'z' : !c ? 'y' : String((c.domains || [])[0]?.not_after || 0).padStart(12, '0');
        return html`<td data-label="Zertifikat" class="px-col1280" data-value="${sort}">${certInner(x)}</td>`;
    }

    function certInner(x) {
        const c = state.checks[x.id];
        let inner;
        if (!x.enabled) inner = px.state('', 'Deaktiviert');
        else if (!c) inner = px.state('blue', 'Wird geprüft');
        else {
            const many = (c.domains || []).length > 1;
            inner = (c.domains || []).map((d) => {
                const name = many ? d.domain + ': ' : '';
                if (d.status === 'ok') {
                    const soon = daysLeft(d.not_after) < 14;
                    return html`<span class="px-line" tabindex="0" data-pk-tip="${'Ausgestellt von ' + (d.issuer || '')}">${px.state(soon ? 'yellow' : 'green', name + (soon ? 'läuft ab am ' : 'gültig bis ') + px.date(d.not_after * 1000))}<span class="pk-sr">${', ausgestellt von ' + (d.issuer || '')}</span></span>`;
                }
                if (d.status === 'http') return html`<span class="px-line" tabindex="0" data-pk-tip="Für interne Domains gibt es kein Zertifikat. Erreichbar über http://, außer unter Zertifikate liegt ein eigenes.">${px.state('', name + 'Nur HTTP (interne Domain)')}</span>`;
                return html`<span class="px-line" tabindex="0" data-pk-tip="${PENDING}">${px.state('yellow', name + 'Zertifikat ausstehend')}<span class="pk-sr">${'. ' + PENDING}</span></span>`;
            });
        }
        return inner;
    }

    function viewsCell(x) {
        const v = state.daily[x.id];
        if (!v) return html`<td data-label="Aufrufe" class="pk-table__num px-col1280" data-value="0"><span class="pk-muted">–</span></td>`;
        const spoken = 'Seitenaufrufe pro Tag: ' + v.series.map((s) => dayLabel(s.day) + ' ' + px.num(s.p.pages)).join(', ');
        return html`<td data-label="Aufrufe" class="pk-table__num px-col1280" data-value="${String(v.total).padStart(12, '0')}">
            <b>${px.num(v.today)}</b> heute<small>${px.num(v.total)} in 7 Tagen</small>
            <span class="px-spark" role="img" aria-label="${spoken}">${v.series.map((s) => html`<span data-height="${s.p.pages > 0 ? Math.max(12, Math.round(100 * s.p.pages / v.max)) : 8}" class="${s.p.pages > 0 ? '' : 'px-spark__none'}${s.p.estimated ? ' px-spark__guess' : ''}" data-pk-tip="${dayLabel(s.day) + ': ' + px.num(s.p.pages) + ' Seitenaufrufe, ' + px.num(s.p.visitors) + ' Besucher, ' + px.num(s.p.requests) + ' Zugriffe' + (s.p.estimated ? '\nGeschätzt, vor Einführung der Seitenzählung' : '')}"></span>`)}</span></td>`;
    }

    function row(x) {
        const name = first(x);
        return html`<tr data-host="${x.id}" class="${x.enabled ? '' : 'pk-table__off'}">
            ${domainCell(x)}${targetCell(x)}${certCell(x)}${viewsCell(x)}
            <td data-label="Zugriff" class="px-wide">${protection(x) || html`<span class="pk-muted">Öffentlich</span>`}</td>
            <td data-label="Aktiv" data-value="${x.enabled ? 1 : 0}"><button type="button" class="pk-switch" role="switch" data-pk-remote aria-checked="${String(!!x.enabled)}" aria-label="${name + ' aktiv'}" data-pk-tip="${x.enabled ? 'Ausschalten' : 'Einschalten'}" data-host-toggle="${x.id}"></button></td>
            <td class="pk-table__act">
                ${x.kind === 'proxy' ? html`<button type="button" class="pk-iconbtn" aria-pressed="${String(!!x.maintenance)}" aria-label="${name + ': ' + (x.maintenance ? 'Wartung beenden' : 'Wartung starten')}" data-pk-tip="${x.maintenance ? 'Wartung beenden' : 'Wartung starten'}" data-host-maintenance="${x.id}">${icon('warn')}</button>` : ''}
                <button type="button" class="pk-iconbtn" aria-label="${name + ' bearbeiten'}" data-pk-tip="Bearbeiten" data-host-edit="${x.id}">${icon('pencil')}</button>
                <button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${name + ' löschen'}" data-pk-tip="Löschen" data-host-delete="${x.id}">${icon('trash')}</button>
            </td></tr>`;
    }

    function render() {
        const found = state.hosts.filter(matches);
        const shown = state.kind === '' ? found : found.filter((h) => h.kind === state.kind);
        const active = state.hosts.filter((h) => h.enabled).length;
        $('[data-hosts-sub]').textContent = px.plural(state.hosts.length, 'Host', 'Hosts') + ', davon ' + px.num(active) + ' aktiv';
        $$('[data-count]', kinds).forEach((s) => {
            const k = s.dataset.count;
            s.textContent = '(' + (k === '' ? found.length : found.filter((h) => h.kind === k).length) + ')';
        });
        $('[data-loading]', panel).hidden = true;
        $('[data-hosts-table]').hidden = shown.length === 0;
        $('[data-hosts-foot]').hidden = shown.length === 0;
        $('[data-hosts-count]').textContent = shown.length === state.hosts.length ? px.plural(shown.length, 'Host', 'Hosts') : px.num(shown.length) + ' von ' + px.num(state.hosts.length);
        px.rows(table, shown.map(row));
        $$('.px-spark > span[data-height]', table).forEach((s) => s.style.setProperty('--px-h', s.dataset.height + '%'));
        const empty = $('[data-hosts-empty]');
        empty.hidden = shown.length > 0;
        if (shown.length > 0) return;
        if (state.q.trim() !== '' && state.hosts.length > 0) {
            px.fill(empty, html`<div class="pk-empty">${icon('search')}<div><b>${'Keine Hosts für „' + state.q.trim() + '“' + (state.kind ? ' (Art: ' + KINDS[state.kind] + ')' : '')}</b><p>Ändere den Suchbegriff oder zeige wieder alle Hosts.</p></div><button type="button" class="pk-btn pk-btn--plain" data-search-reset>Suche zurücksetzen</button></div>`);
        } else {
            const [title, text] = EMPTY[state.kind];
            px.fill(empty, html`<div class="pk-empty">${icon('globe')}<div><b>${title}</b><p>${text}</p></div><button type="button" class="pk-btn" data-host-new>${icon('plus')} Host hinzufügen</button></div>`);
        }
    }

    kinds.addEventListener('pk-change', (e) => {
        state.kind = KINDS[e.detail.value] ? e.detail.value : '';
        px.setParams({ kind: state.kind });
        render();
    });
    let typing = null;
    search.addEventListener('input', () => {
        clearTimeout(typing);
        typing = setTimeout(() => {
            state.q = search.value;
            px.setParams({ q: state.q.trim() });
            render();
        }, 200);
    });
    search.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && search.value !== '') {
            search.value = '';
            state.q = '';
            px.setParams({ q: '' });
            render();
        }
    });

    // ------------------------------------------------------------------ actions in the list

    const hostOf = (id) => state.hosts.find((h) => String(h.id) === String(id));

    // put: a host with single changed fields (the API wants the whole host)
    async function put(x, changes) {
        const body = {};
        FIELDS.forEach((k) => { body[k] = x[k]; });
        Object.assign(body, changes);
        await px.api('/api/hosts/' + x.id, { method: 'PUT', body });
    }

    async function toggle(button, x) {
        const enabled = !x.enabled;
        await px.busy(button, async () => {
            try {
                await put(x, { enabled });
                px.toast('success', first(x) + (enabled ? ' ist aktiv.' : ' ist deaktiviert.'));
                await refresh.now();
            } catch (e) { px.fail(e); }
        });
    }

    async function maintenance(button, x) {
        const on = !x.maintenance;
        await px.busy(button, async () => {
            try {
                await put(x, { maintenance: on });
                px.toast('success', on ? first(x) + ' zeigt jetzt die Wartungsseite.' : 'Wartung von ' + first(x) + ' beendet.');
                await refresh.now();
            } catch (e) { px.fail(e); }
        });
    }

    async function remove(x) {
        const yes = await px.confirm({ title: first(x) + ' löschen?', button: 'Löschen',
            text: 'Die Domain ist danach sofort nicht mehr erreichbar. Bisherige Zugriffsdaten bleiben erhalten.' });
        if (!yes) return;
        try {
            await px.api('/api/hosts/' + x.id, { method: 'DELETE' });
            px.toast('success', first(x) + ' wurde gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-host-new]'))) openDialog(null, el);
        else if ((el = hit('[data-host-edit]'))) openDialog(hostOf(el.dataset.hostEdit), el);
        else if ((el = hit('[data-host-toggle]'))) toggle(el, hostOf(el.dataset.hostToggle));
        else if ((el = hit('[data-host-maintenance]'))) maintenance(el, hostOf(el.dataset.hostMaintenance));
        else if ((el = hit('[data-host-delete]'))) remove(hostOf(el.dataset.hostDelete));
        else if ((el = hit('[data-search-reset]'))) {
            search.value = '';
            state.q = '';
            px.setParams({ q: '' });
            render();
            search.focus();
        }
    });

    // ------------------------------------------------------------------ the dialog

    const dialog = $('#host-dialog');
    const form = $('[data-host-form]', dialog);
    const tuning = $('[data-waf-tuning]', form);
    const f = form.elements;
    const dlg = { id: null, waf: false, own: null, effective: null, defaults: null, centralDefaults: null, suggested: {}, exceptions: [] };

    const checks = (name) => $$(`[name="${name}"]`, form).filter((c) => c.checked).map((c) => c.value);
    const set = (name, value) => {
        const c = f[name];
        if (c.type === 'checkbox') c.checked = !!value;
        else c.value = value ?? '';
        c.dispatchEvent(new Event('pk-sync'));
    };
    const enable = (el, on) => {
        el.hidden = !on;
        if (el.tagName === 'FIELDSET') el.disabled = !on;
        else $$('input, select, textarea', el).forEach((c) => { c.disabled = !on; });
    };

    // The arrow keys of pk95-ui.js also step onto tabs hidden for this kind (a redirect has no
    // "Zugriff" and "Web-Firewall"); here they step over them. A click selects as usual.
    $('[role="tablist"]', form).addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        const tabs = $$('[role="tab"]', e.currentTarget).filter((t) => !t.hidden);
        const at = tabs.indexOf(e.target.closest('[role="tab"]'));
        if (at < 0) return;
        e.preventDefault();
        e.stopPropagation();
        const next = tabs[(at + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
        next.click();
        next.focus();
    });

    // layout: what the dialog shows for the kind, scheme and the switches. Hidden fields are disabled:
    // they are neither checked nor sent.
    function layout() {
        const kind = f.kind.value;
        // tabs that do not apply to this kind disappear
        for (const tab of $$('[role="tab"]', form)) {
            const kinds = tab.dataset.tabKinds;
            const on = (!kinds || kinds.split(' ').includes(kind)) && (!tab.hasAttribute('data-tab-waf') || dlg.waf);
            tab.hidden = !on;
            $$('input, select, textarea', $('#' + tab.getAttribute('aria-controls'))).forEach((c) => { c.disabled = !on; });
            if (!on && tab.getAttribute('aria-selected') === 'true') $('[role="tab"]', form).click();
        }
        $('[data-kind-hint]', form).textContent = KIND_HINTS[kind] || '';
        $$('[data-kind-only]', form).forEach((el) => enable(el, el.dataset.kindOnly.split(' ').includes(kind)));
        enable($('[data-scheme-only]', form), kind === 'proxy' && f.scheme.value === 'https');
        enable($('[data-maintenance-only]', form), kind === 'proxy' && f.maintenance.checked);
        f.hsts.disabled = !f.force_https.checked;
        $('[data-http-hint]', form).hidden = f.force_https.checked;
        $('[data-login-note]', form).hidden = !state.lists.some((l) => String(l.id) === f.access_list_id.value && (l.users || []).length > 0);
        const internal = splitDomains(f.domains.value).filter(isInternal);
        const note = $('[data-internal-note]', form);
        note.hidden = internal.length === 0;
        note.firstElementChild.textContent = internal.join(', ') + (internal.length > 1 ? ' sind interne Domains' : ' ist eine interne Domain') +
            '. Dafür gibt es kein Zertifikat, der Host ist darüber nur mit http:// erreichbar. Mit HTTPS geht es nur, wenn du unter Zertifikate ein eigenes hochlädst.';
        if (kind === 'proxy' && dlg.waf) wafLayout();
    }
    function wafLayout() {
        $('[data-waf-mode-hint]', form).textContent = WAF_MODE_HINTS[f.mode.value] || '';
        $('[data-waf-inherited]', form).hidden = !f.inherit.checked;
        pxWaf.lock(tuning, f.inherit.checked, f.inherit.checked ? dlg.defaults ?? dlg.centralDefaults : dlg.defaults);
    }

    // inherit: the tuning shows the central values (read only) or the host's own
    function showTuning() {
        if (f.inherit.checked) {
            pxWaf.fill(tuning, dlg.effective, { defaults: dlg.defaults ?? dlg.centralDefaults, suggested: dlg.suggested, disabled: true });
        } else {
            pxWaf.fill(tuning, dlg.own, { defaults: dlg.defaults, suggested: dlg.suggested });
        }
        wafLayout();
    }
    f.inherit.addEventListener('change', () => {
        if (f.inherit.checked) dlg.own = pxWaf.read(tuning);
        showTuning();
    });

    form.addEventListener('change', (e) => { if (e.target !== f.inherit) layout(); });
    form.addEventListener('input', (e) => { if (e.target === f.domains) layout(); });

    function fillForm(h) {
        h = h || { kind: KINDS[state.kind] ? state.kind : 'proxy', redirect_code: 302, redirect_keep_path: true, tls_min: '1.2',
            security_headers: 'basic', scheme: 'http', enabled: false, domains: [] };
        form.reset();
        set('kind', h.kind);
        set('domains', (h.domains || []).join('\n'));
        set('scheme', h.scheme || 'http');
        set('upstream_host', h.upstream_host || '');
        set('upstream_port', h.upstream_port ? String(h.upstream_port) : '');
        set('skip_verify', h.skip_verify);
        set('redirect_url', h.redirect_url || '');
        set('redirect_code', String(h.redirect_code || 302));
        set('redirect_keep_path', h.redirect_keep_path);
        set('status_title', h.status_title || '');
        px.fill($('[data-status-hosts]', form), state.hosts.filter((x) => x.kind === 'proxy').length
            ? state.hosts.filter((x) => x.kind === 'proxy').map((x) => html`<label class="pk-check"><input type="checkbox" name="status_hosts" value="${x.id}"${(h.status_hosts || []).map(String).includes(String(x.id)) ? px.raw(' checked') : ''}><span>${first(x) + (x.enabled ? '' : ' (deaktiviert)')}</span></label>`)
            : html`<p class="pk-muted">Es gibt noch keinen Reverse Proxy.</p>`);
        set('enabled', h.enabled);
        set('maintenance', h.maintenance);
        set('maintenance_bypass', h.maintenance_bypass);
        set('maintenance_text', h.maintenance_text || '');
        const al = f.access_list_id;
        al.replaceChildren(new Option('Keine: öffentlich erreichbar', '0'), ...state.lists.map((l) => new Option(l.name, String(l.id))));
        set('access_list_id', String(h.access_list_id || 0));
        set('block_exploits', h.block_exploits);
        set('force_https', !h.allow_http);
        set('hsts', h.hsts);
        set('tls_min', h.tls_min || '1.2');
        set('tls_bsi', h.tls_bsi);
        set('security_headers', h.security_headers || 'basic');
        set('notes', h.notes || '');
        set('upstream_host_header', h.upstream_host_header);
    }

    // loadWaf: the web firewall of the host for the dialog (Hosts::loadWaf, Proxy 1.9.0 and later)
    async function loadWaf(host) {
        const W = pxWaf;
        Object.assign(dlg, { own: W.tuningForm({}, {}), effective: W.tuningForm({}, {}), defaults: null, centralDefaults: null, suggested: {}, exceptions: [] });
        dlg.waf = state.wafStatus !== null && (host === null || 'waf_mode' in host);
        if (!dlg.waf) return;
        let mode = 'detect';
        let profiles = [];
        let bypass = [];
        let inherit = true;
        let error = '';
        try {
            const [list, groups, settings] = await Promise.all([
                px.api('/api/waf/profiles').catch(() => []),
                px.api('/api/waf/groups').catch(() => []),
                px.api('/api/waf/settings').catch(() => null),
            ]);
            if (!tuning.dataset.ready) {
                W.setup(tuning, { groups: Array.isArray(groups) ? groups : [] });
                tuning.dataset.ready = '1';
            }
            px.fill($('[data-waf-profiles]', form), (Array.isArray(list) ? list : []).map((p) => html`<label class="pk-check"><input type="checkbox" name="profiles" value="${p.id}"><span>${p.label || p.id}${p.description ? html`<small>${p.description}</small>` : ''}</span></label>`));
            $('[data-waf-profiles-box]', form).hidden = !(Array.isArray(list) && list.length);
            if (settings) {
                dlg.centralDefaults = settings.defaults || {};
                dlg.suggested = settings.suggested || {};
                dlg.effective = W.tuningForm(settings.central || {}, dlg.centralDefaults);
                // a new host starts in the mode of the central settings
                if (host === null && WAF_MODE_HINTS[settings.new_host_mode]) mode = settings.new_host_mode;
            }
            if (host !== null && host.kind === 'proxy') {
                const w = await px.api('/api/hosts/' + host.id + '/waf');
                mode = WAF_MODE_HINTS[w.mode] ? w.mode : 'detect';
                profiles = strs(w.profiles);
                bypass = w.bypass_cidrs || [];
                dlg.own = W.tuningForm(w, w.defaults || {});
                if ('limits' in w) {
                    dlg.defaults = w.defaults || {};
                    dlg.suggested = w.suggested || dlg.suggested;
                    inherit = !!w.inherit;
                    if (w.effective) dlg.effective = W.tuningForm(w.effective, dlg.defaults);
                }
                dlg.exceptions = Array.isArray(w.exceptions) ? w.exceptions : [];
                error = String(w.error || '').trim() || state.wafErrors[host.id] || '';
            }
        } catch {
            dlg.waf = false;
            return;
        }
        set('mode', mode);
        $$('[name="profiles"]', form).forEach((c) => { c.checked = profiles.includes(c.value); });
        set('inherit', inherit);
        set('bypass_cidrs', bypass.join('\n'));
        const note = $('[data-waf-error]', form);
        note.hidden = !error;
        $('span', note).textContent = 'Der Host läuft gerade ohne Web-Firewall: ' + error;
        showTuning();
        exceptions();
    }

    function exceptions() {
        $('[data-waf-exceptions-box]', form).hidden = dlg.id === null;
        $('[data-waf-no-exceptions]', form).hidden = dlg.exceptions.length > 0;
        const list = $('[data-waf-exceptions]', form);
        list.hidden = dlg.exceptions.length === 0;
        px.fill(list, dlg.exceptions.map((e) => html`<li><div><span class="pk-mono">${'Regel ' + e.rule_id}</span> ${e.path_prefix ? 'unter ' + e.path_prefix : 'überall'}${e.target ? html` <span class="pk-mono pk-muted">${'· nur ' + e.target}</span>` : ''}${e.note ? html`<small>${e.note}</small>` : ''}</div>
            <button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${'Ausnahme für Regel ' + e.rule_id + ' löschen'}" data-pk-tip="Löschen" data-exception-delete="${e.id}">${icon('trash')}</button></li>`));
    }

    $('[data-waf-exceptions]', form).addEventListener('click', async (ev) => {
        const button = ev.target.closest('[data-exception-delete]');
        const e = dlg.exceptions.find((x) => String(x.id) === button?.dataset.exceptionDelete);
        if (!e) return;
        const where = e.path_prefix ? 'unter ' + e.path_prefix : 'überall';
        if (!(await px.confirm({ title: 'Ausnahme für Regel ' + e.rule_id + ' löschen?', text: 'Regel ' + e.rule_id + ' prüft dann wieder ' + where + '.', button: 'Löschen' }))) return;
        try {
            await px.api('/api/hosts/' + dlg.id + '/waf/exceptions/' + encodeURIComponent(e.id), { method: 'DELETE' });
            dlg.exceptions = dlg.exceptions.filter((x) => x !== e);
            exceptions();
            px.toast('success', 'Ausnahme für Regel ' + e.rule_id + ' gelöscht.');
        } catch (err) { px.fail(err); }
    });

    async function openDialog(host, button) {
        await px.busy(button, async () => {
            dlg.id = host ? host.id : null;
            fillForm(host);
            await loadWaf(host);
            $('#host-dialog-title').textContent = host ? first(host) + ' bearbeiten' : 'Host hinzufügen';
            $('[role="tab"]', form).click();
            layout();
            delete dialog.dataset.dirty;
            dialog.showModal();
            dialog.querySelector('.pk-dialog__body').scrollTop = 0;
        });
    }

    // payload: the form as HostInput, with the rules of Hosts::payload
    function payload() {
        const kind = f.kind.value;
        const https = f.scheme.value === 'https';
        const force = f.force_https.checked;
        return {
            kind, domains: splitDomains(f.domains.value), scheme: https ? 'https' : 'http',
            upstream_host: f.upstream_host.value.trim(), upstream_port: parseInt(f.upstream_port.value, 10) || 0,
            skip_verify: https && f.skip_verify.checked, upstream_host_header: f.upstream_host_header.checked,
            hsts: force && f.hsts.checked, tls_min: f.tls_min.value === '1.3' ? '1.3' : '1.2', tls_bsi: f.tls_bsi.checked, allow_http: !force,
            block_exploits: f.block_exploits.checked, security_headers: f.security_headers.value || 'basic',
            enabled: f.enabled.checked, notes: f.notes.value,
            access_list_id: kind === 'redirect' || kind === 'dead' ? 0 : (parseInt(f.access_list_id.value, 10) || 0),
            redirect_url: f.redirect_url.value.trim(), redirect_code: parseInt(f.redirect_code.value, 10) || 302,
            redirect_keep_path: f.redirect_keep_path.checked, status_title: f.status_title.value,
            status_hosts: checks('status_hosts').map((v) => parseInt(v, 10)).filter((v) => v > 0),
            maintenance: f.maintenance.checked, maintenance_bypass: f.maintenance_bypass.checked, maintenance_text: f.maintenance_text.value,
        };
    }

    // wafPayload: PUT /api/hosts/{id}/waf (partial, never the exceptions), like Waf::payload
    function wafPayload() {
        const inherit = f.inherit.checked;
        const body = { mode: f.mode.value || 'detect', profiles: checks('profiles'), bypass_cidrs: px.lines(f.bypass_cidrs.value), inherit };
        return inherit ? body : Object.assign(body, pxWaf.tuningPayload(pxWaf.read(tuning), dlg.defaults));
    }

    px.submit(form, async () => {
        const body = payload();
        const saved = dlg.id === null
            ? await px.api('/api/hosts', { method: 'POST', body })
            : await px.api('/api/hosts/' + dlg.id, { method: 'PUT', body });
        // the host exists now: saving again changes it instead of adding a second one
        if (dlg.id === null && saved?.id) dlg.id = saved.id;
        if (dlg.id !== null && dlg.waf && body.kind === 'proxy') {
            try {
                const w = await px.api('/api/hosts/' + dlg.id + '/waf', { method: 'PUT', body: wafPayload() });
                if (Array.isArray(w?.exceptions)) dlg.exceptions = w.exceptions;
            } catch (e) {
                refresh.now();
                throw e;
            }
        }
        delete dialog.dataset.dirty;
        dialog.close();
        px.toast('success', first(body) + ' gespeichert und in Caddy übernommen.');
        await refresh.now();
    }, ERROR_FIELDS);

    // ------------------------------------------------------------------ start

    const refresh = px.live(load, 20);
    refresh.now();
})();
