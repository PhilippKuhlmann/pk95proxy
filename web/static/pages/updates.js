/*
 * Wartung (Core: maintenance.templ; API /api/updates): components, vulnerabilities of PK95 Proxy and
 * Caddy, the runs of the update service. Without Core also as in the earlier interface: install
 * packages, Caddy and the panel, and set the automatic updates; under Core PK95 Core takes these over
 * (core_mode, the API refuses them). Every 30 s anew, every 3 s while a job runs.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const ACTIONS = {
        check: 'Prüfung', security: 'Sicherheitsupdates', all: 'Alle Updates', caddy: 'Caddy',
        panel: 'PK95 Proxy', geoip: 'Länder-Datenbank', firewall: 'Ländersperre',
    };
    const APPLY_TEXTS = {
        security: (n) => px.plural(n, 'Sicherheitsupdate wird', 'Sicherheitsupdates werden') + ' installiert. Dienste können dabei kurz neu starten.',
        all: (n) => px.plural(n, 'Update wird', 'Updates werden') + ' installiert. Caddy und andere Dienste können dabei kurz neu starten, bestehende Verbindungen brechen dann ab.',
        caddy: () => 'Caddy startet dabei kurz neu, bestehende Verbindungen brechen ab. Startet die neue Version nicht, wird die alte wiederhergestellt.',
        panel: () => 'Das Panel wird mit der neuesten Go-Version und aktuellen Bibliotheken neu gebaut. Das dauert etwa eine Minute und erzeugt kurz hohe Last. Der Proxy läuft dabei weiter, nur diese Oberfläche ist kurz weg.',
    };
    const SLOW = 30000;
    const label = (a) => ACTIONS[a] || a;

    const state = { d: null, busy: false, lastLoad: 0, loaded: false };
    const policyForm = $('[data-policy-form]');

    const agent = () => (state.d ? state.d.agent : null);
    const components = () => (agent() && agent().components) || [];
    const upgrades = () => (agent() && agent().upgrades) || [];
    const runs = () => (agent() && agent().runs) || [];
    const securityCount = () => upgrades().filter((u) => u.security).length;
    // the vulnerabilities per binary: pk95proxy (the panel, also without the field in older reports) or caddy
    const vulns = (component) => ((state.d && state.d.vulns && state.d.vulns.vulns) || []).filter((x) => (x.component || 'pk95proxy') === component);
    const core = () => !!(state.d && state.d.core_mode);

    async function load() {
        state.lastLoad = Date.now();
        const wasBusy = state.busy;
        try {
            const d = await px.api('/api/updates');
            state.d = d;
            state.busy = !!((d.agent && d.agent.running) || d.queued);
            const first = !state.loaded;
            state.loaded = true;
            px.loaded();
            // the automatic updates only on the first load and never over unsaved input
            if (first || !policyForm.dataset.dirty) fillPolicy(d.policy);
            render();
            if (wasBusy && !state.busy) finished();
        } catch (e) {
            // a rebuild restarts the panel; then simply keep trying
            if (!state.loaded) {
                px.loadFailed(e.message);
                $('[data-loading]').hidden = true;
            }
            throw e;
        }
    }

    // finished: the result of the newest run, when a job is done
    function finished() {
        const r = runs()[0];
        if (r && !r.ok) px.toast('error', label(r.action) + ' fehlgeschlagen.');
        else px.toast('success', r ? label(r.action) + ' erledigt.' : 'Fertig.');
    }

    // ------------------------------------------------------------------ components

    function componentRow(c) {
        const status = c.available ? px.badge(c.security ? 'red' : 'yellow', c.security ? 'Sicherheitsupdate' : 'Update verfügbar') : px.badge('green', 'Aktuell');
        const act = c.action && !core()
            ? html`<button type="button" class="pk-iconbtn" aria-label="${c.name + (c.action === 'panel' ? ' neu bauen' : ' aktualisieren')}" data-pk-tip="${c.action === 'panel' ? 'Neu bauen' : 'Aktualisieren'}" data-apply="${c.action}"${state.busy ? px.raw(' disabled') : ''}>${icon('refresh')}</button>` : '';
        return html`<tr><td><b>${c.name}</b></td>
            <td data-label="Version" class="pk-mono">${c.installed || '–'}</td>
            <td data-label="Status">${status}${c.available ? html`<small class="pk-mono">${'→ ' + c.available}</small>` : ''}</td>
            <td class="pk-table__act">${act}</td></tr>`;
    }
    function geoipRow(d) {
        return html`<tr><td><b>Länder-Datenbank</b></td>
            <td data-label="Version" class="pk-mono">${d.geoip_date ? px.date(d.geoip_date) : '–'}</td>
            <td data-label="Status">${d.geoip_date ? px.badge('green', 'Monatlich automatisch') : px.badge('yellow', 'Fehlt')}</td>
            <td class="pk-table__act"><button type="button" class="pk-iconbtn" aria-label="Länder-Datenbank aktualisieren" data-pk-tip="Aktualisieren" data-geoip${state.busy ? px.raw(' disabled') : ''}>${icon('refresh')}</button></td></tr>`;
    }

    // ------------------------------------------------------------------ vulnerabilities

    function vulnState(component) {
        const v = (state.d && state.d.vulns) || {};
        const error = component === 'caddy' ? v.caddy_error : v.error;
        if (error) return px.state('yellow', error);
        if (!v.checked_at || (component === 'caddy' && !v.caddy_checked)) return px.state('blue', 'Schwachstellenprüfung steht noch aus');
        const n = vulns(component).length;
        if (n) return px.state('red', px.plural(n, 'bekannte Schwachstelle', 'bekannte Schwachstellen') + ' laut OSV');
        return px.state('green', 'Keine bekannten Schwachstellen laut OSV (' + px.stamp(v.checked_at) + ')');
    }
    function renderVulns(component, goVersion, modules) {
        const box = $(`[data-vulns="${component}"]`);
        box.hidden = component === 'caddy' && !goVersion;
        if (box.hidden) return;
        const list = vulns(component);
        px.fill($('[data-vuln-state]', box), vulnState(component));
        $('[data-vuln-list]', box).hidden = list.length === 0;
        $('[data-vuln-fix]', box).hidden = list.length === 0;
        px.fill($('[data-vuln-list]', box), list.map((x) => html`<li><a href="${'https://osv.dev/vulnerability/' + encodeURIComponent(x.id)}" target="_blank" rel="noopener noreferrer" class="pk-mono">${x.id}</a> ${'in ' + x.module + ' ' + x.version}</li>`));
        px.fill($('[data-modules-sum]', box), html`${icon('chevron-down')} ${'Gebaut mit ' + goVersion + ', ' + px.plural((modules || []).length, 'Bibliothek', 'Bibliotheken')}`);
        px.fill($('[data-modules] tbody', box), (modules || []).map((m) => html`<tr><td class="px-url">${px.wbr(m.path)}</td><td class="pk-mono px-nowrap" data-label="Version">${m.version}</td></tr>`));
    }

    // ------------------------------------------------------------------ packages

    function packagesState() {
        const sec = securityCount();
        const other = upgrades().length - sec;
        const parts = [];
        if (sec) parts.push(px.plural(sec, 'Sicherheitsupdate', 'Sicherheitsupdates'));
        if (other) parts.push(px.plural(other, 'weiteres Update', 'weitere Updates'));
        if (!parts.length) return px.state('green', 'Alle Pakete sind aktuell');
        return px.state(sec ? 'red' : 'yellow', parts.join(', ') + ' verfügbar');
    }

    // ------------------------------------------------------------------ runs

    function runResult(r) {
        if (!r.ok) return 'Fehlgeschlagen';
        const n = (r.changes || []).length;
        return n ? px.plural(n, 'Paket', 'Pakete') : 'Erledigt';
    }
    function runItem(r) {
        const details = (r.changes || []).length || r.log;
        return html`<li><time>${px.stamp(r.started)}</time>
            <div><b>${label(r.action)}</b> <span class="pk-tag">${r.trigger}</span>
                <small>${runResult(r)}${r.rolled_back ? ', alte Version wiederhergestellt' : ''}</small>
                ${r.error ? html`<small class="pk-error">${r.error}</small>` : ''}
                ${details ? html`<details class="px-more"><summary>${icon('chevron-down')} Details</summary><div>
                    ${(r.changes || []).length ? html`<ul class="pk-bullets">${r.changes.map((c) => html`<li class="pk-mono">${c.package + ': ' + (c.from || 'neu') + ' → ' + c.to}</li>`)}</ul>` : ''}
                    ${r.log ? html`<pre class="px-joblog">${r.log}</pre>` : ''}</div></details>` : ''}
            </div>${px.badge(r.ok ? 'green' : 'red', r.ok ? 'Erfolgreich' : 'Fehlgeschlagen')}</li>`;
    }

    // ------------------------------------------------------------------ render

    // open "Details" stay open across a refresh
    const openDetails = () => $$('[data-runs] details[open]').map((d) => d.closest('li') && [...d.closest('ul').children].indexOf(d.closest('li')));

    function render() {
        const d = state.d;
        const a = agent();
        $('[data-loading]').hidden = true;
        $('[data-updates]').hidden = false;

        const err = $('[data-agent-error]');
        err.hidden = !d.agent_error;
        $('span', err).textContent = d.agent_error || '';
        $('[data-busy]').hidden = !state.busy;
        const running = a && a.running;
        $('[data-busy-text]').textContent = running ? label(running) + (a.running_since ? ', seit ' + px.time(a.running_since) + ' Uhr' : '') : 'Auftrag wartet auf den Update-Dienst …';
        $('[data-core-mode]').hidden = !core();
        $$('[data-update-check]').forEach((b) => { b.disabled = state.busy; });
        $('[data-no-agent]').hidden = !!a;

        $('[data-checked]').textContent = a && a.checked_at
            ? 'Zuletzt geprüft: ' + px.stamp(a.checked_at) + ' · Debian ' + a.debian + ' · Kernel ' + a.kernel + ' (kommt vom Proxmox-Host)' : '';
        const checkError = $('[data-check-error]');
        checkError.hidden = !(a && a.check_error);
        $('span', checkError).textContent = (a && a.check_error) || '';
        px.fill($('#components').tBodies[0], [...components().map(componentRow), geoipRow(d)]);

        renderVulns('pk95proxy', d.go_version, d.modules);
        renderVulns('caddy', d.caddy_go_version, d.caddy_modules);

        // packages and the automatic updates: only without Core
        $('[data-own-updates]').hidden = core();
        $('[data-packages]').hidden = !a;
        if (a) {
            px.fill($('[data-packages-state]'), packagesState());
            $('[data-reboot]').hidden = !a.reboot_required;
            const list = upgrades();
            $('[data-packages-pending]').hidden = list.length === 0;
            const sec = $('[data-apply="security"]', $('[data-packages]'));
            sec.hidden = securityCount() === 0;
            sec.textContent = 'Sicherheitsupdates installieren (' + securityCount() + ')';
            sec.disabled = state.busy;
            const all = $('[data-apply="all"]', $('[data-packages]'));
            all.textContent = 'Alle installieren (' + list.length + ')';
            all.disabled = state.busy;
            px.fill($('[data-packages-sum]'), html`${icon('chevron-down')} ${'Alle ' + list.length + ' ausstehenden Pakete'}`);
            const sorted = [...list].sort((x, y) => (y.security - x.security) || x.package.localeCompare(y.package));
            px.fill($('#upgrades').tBodies[0], sorted.map((u) => html`<tr><td>${u.package}</td><td class="pk-mono" data-label="Von">${u.from || 'neu'}</td><td class="pk-mono" data-label="Auf">${u.to}</td><td data-label="Art">${u.security ? px.badge('red', 'Sicherheit') : px.tag('Update')}</td></tr>`));
        }

        const open = openDetails();
        const items = runs();
        $('[data-no-runs]').hidden = items.length > 0;
        px.fill($('[data-runs]'), items.map(runItem));
        $('[data-runs]').hidden = items.length === 0;
        open.forEach((i) => { const d = $$('[data-runs] > li')[i]?.querySelector('details'); if (d) d.open = true; });
    }

    function fillPolicy(p) {
        if (!p) return;
        const f = policyForm.elements;
        f.os.value = p.os;
        f.os.dispatchEvent(new Event('pk-sync'));
        f.caddy.checked = !!p.caddy;
        f.panel.checked = !!p.panel;
        px.saved(policyForm);
    }

    // ------------------------------------------------------------------ actions

    async function request(action, button) {
        await px.busy(button, async () => {
            try {
                await px.api('/api/updates/request', { method: 'POST', body: { action } });
                px.toast('success', label(action) + ' angestoßen.');
                state.busy = true;
                await refresh.now();
            } catch (e) { px.fail(e); }
        });
    }

    async function askApply(action, button) {
        const count = action === 'security' ? securityCount() : upgrades().length;
        const yes = await px.confirm({ title: label(action) + ' installieren?', text: APPLY_TEXTS[action](count), button: 'Installieren', tone: 'blue' });
        if (yes) request(action, button);
    }
    async function askGeoip(button) {
        const yes = await px.confirm({ title: 'Länder-Datenbank aktualisieren?', text: 'Die aktuelle Länder-Datenbank wird geladen, das Panel startet dafür kurz neu.', button: 'Aktualisieren', tone: 'blue' });
        if (yes) request('geoip', button);
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-update-check]'))) request('check', el);
        else if ((el = hit('[data-apply]'))) askApply(el.dataset.apply, el);
        else if ((el = hit('[data-geoip]'))) askGeoip(el);
    });

    px.submit(policyForm, async () => {
        const f = policyForm.elements;
        const p = await px.api('/api/updates/policy', { method: 'PUT', body: { os: f.os.value, caddy: f.caddy.checked, panel: f.panel.checked } });
        fillPolicy(p);
        px.toast('success', 'Automatische Updates gespeichert.');
    });

    // ------------------------------------------------------------------ start

    // one beat of 3 s; without a running job only every 30 s (wire:poll in Core)
    const refresh = px.live(async () => {
        if (state.busy || Date.now() - state.lastLoad >= SLOW) await load();
    }, 3);
    load().catch(() => {});
})();
