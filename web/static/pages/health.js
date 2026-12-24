/*
 * Erreichbarkeit (Core: health.templ; API /api/health): the targets of the hosts with the last
 * 24 hours as pk-history, uptime and answer time, then outages and recoveries; every 20 s anew.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const { html } = px;

    // order as Health::rank: down, uncertain, up or maintenance, unknown, disabled
    function rank(x) {
        if (!x.enabled) return 4;
        if (x.maintenance) return 2;
        if (!x.known) return 3;
        if (!x.up) return 0;
        return x.fails > 0 ? 1 : 2;
    }
    const first = (x) => (x.domains && x.domains[0]) || '';

    const state = { hosts: [], events: [], now: Date.now(), loaded: false };
    const panel = $('[data-health]');
    const table = $('#health');

    // the key of the history: one stroke per state (pk-history), filled here for its plain class names
    const KEYS = [['green', 'Alle Prüfungen ok'], ['yellow', 'Teilweise fehlgeschlagen'], ['red', 'Ausgefallen'], ['', 'Keine Messung']];
    px.fill($('[data-health-keys]'), KEYS.map(([tone, text]) => html`<li><span class="pk-history" aria-hidden="true"><span class="${tone}"></span></span>${text}</li>`));

    async function load() {
        try {
            const d = await px.api('/api/health');
            const hosts = (d && d.hosts) || [];
            // the next event of a host ends its outage (list: newest first)
            const events = ((d && d.events) || []).map((e) => ({ ...e }));
            const start = {};
            for (let i = events.length - 1; i >= 0; i--) {
                const e = events[i];
                if (!e.up) start[e.host_id] = e.ts;
                else if (start[e.host_id] !== undefined) {
                    e.lasted = e.ts - start[e.host_id];
                    delete start[e.host_id];
                }
            }
            state.now = (d && d.now) || Date.now();
            state.hosts = hosts;
            state.events = events;
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            if (!state.loaded) {
                px.loadFailed('Die Erreichbarkeit konnte nicht geladen werden: ' + e.message);
                $('[data-loading]', panel).hidden = true;
            }
            throw e;
        }
    }

    // ------------------------------------------------------------------ words

    function summary(hosts) {
        const active = hosts.filter((x) => x.enabled);
        if (!active.length) return 'PK95 Proxy prüft das Ziel jedes aktiven Hosts jede Minute.';
        const down = active.filter((x) => x.known && !x.up).length;
        const open = active.filter((x) => !x.known || (x.up && x.fails > 0)).length;
        const parts = [];
        if (down) parts.push(down + ' von ' + active.length + ' Hosts ausgefallen');
        if (open) parts.push(open + ' ' + (open === 1 ? 'wird' : 'werden') + ' gerade geprüft');
        return parts.length ? parts.join(', ') + '.' : 'Alle ' + active.length + ' Hosts erreichbar. Prüfung jede Minute.';
    }

    // label: tone, word and detail as Health::label (the words of badges.html)
    function label(x) {
        if (!x.enabled) return { tone: '', text: 'Deaktiviert', sub: '' };
        if (x.maintenance) return { tone: 'yellow', text: 'Wartung', sub: 'Keine Prüfung während der Wartung' };
        if (!x.known) return { tone: 'blue', text: 'Wird geprüft', sub: '' };
        if (!x.up) return { tone: 'red', text: 'Ausgefallen', sub: (x.error || 'Fehler') + ', seit ' + px.duration(state.now - x.since) };
        if (x.fails > 0) return { tone: 'yellow', text: 'Unsicher', sub: (x.error || 'Fehler') + ', wird nachgeprüft' };
        return { tone: 'green', text: 'Erreichbar', sub: 'HTTP ' + x.status + ', ' + px.ms(x.latency_ms) };
    }

    // one stroke per half hour: the worse, the higher (pk-history)
    function stroke(b) {
        const failed = b.total - b.ok;
        const tone = b.total <= 0 ? '' : failed === 0 ? 'green' : b.ok === 0 ? 'red' : 'yellow';
        const text = b.total <= 0 ? 'keine Messung'
            : failed === 0 ? 'alle ' + b.total + ' Prüfungen ok' : failed + ' von ' + b.total + ' Prüfungen fehlgeschlagen';
        return html`<span class="${tone}" data-pk-tip="${px.time(b.ts) + ' Uhr: ' + text}"></span>`;
    }
    function spoken(x) {
        const t = x.timeline || [];
        const measured = t.filter((b) => b.total > 0).length;
        const bad = t.filter((b) => b.total > 0 && b.ok < b.total).length;
        return measured ? 'Letzte 24 Stunden: ' + bad + ' von ' + measured + ' Abschnitten mit Fehlern' : 'Noch keine Messwerte';
    }

    const pad = (v) => (v === null || v === undefined ? '-1' : String(Math.round(v * 1000)).padStart(9, '0'));

    // targetText: the target may break after "://", never inside the address
    function targetText(t) {
        const i = String(t).indexOf('://') + 3;
        return i > 2 ? html`${t.slice(0, i)}<wbr><span class="px-nowrap">${t.slice(i)}</span>` : html`<span class="px-nowrap">${t}</span>`;
    }

    function row(x) {
        const l = label(x);
        return html`<tr class="${x.enabled ? '' : 'pk-table__off'}">
            <td data-value="${first(x)}">${(x.domains || []).map((d) => html`<span class="px-line"><a href="${'/log' + px.query({ host: d })}" data-pk-tip="Zugriffe ansehen">${px.wbr(d)}</a></span>`)}<small class="pk-mono">${targetText(x.target || '')}</small></td>
            <td data-label="Status" data-value="${rank(x) + first(x)}">${px.state(l.tone, l.text)}${l.sub ? html`<small>${l.sub}</small>` : ''}</td>
            <td data-label="24 Stunden">${x.enabled ? html`<div class="pk-history px-history" role="img" tabindex="0" aria-label="${spoken(x)}">${(x.timeline || []).map(stroke)}</div>` : html`<span class="pk-muted">–</span>`}</td>
            <td data-label="24 Std." class="pk-table__num" data-value="${pad(x.uptime_24h)}">${px.uptime(x.uptime_24h)}
                <small class="px-alt1280">${'7 Tage: ' + px.uptime(x.uptime_7d)}</small><small class="px-alt1280">${'30 Tage: ' + px.uptime(x.uptime_30d)}</small><small class="px-alt800">${'Ø ' + px.ms(x.avg_ms)}</small></td>
            <td data-label="7 Tage" class="pk-table__num px-col1280" data-value="${pad(x.uptime_7d)}">${px.uptime(x.uptime_7d)}</td>
            <td data-label="30 Tage" class="pk-table__num px-col1280" data-value="${pad(x.uptime_30d)}">${px.uptime(x.uptime_30d)}</td>
            <td data-label="Ø Antwort" class="pk-table__num px-col800" data-value="${pad(x.avg_ms)}">${px.ms(x.avg_ms)}</td></tr>`;
    }

    function eventItem(e) {
        const detail = e.up ? (e.lasted !== undefined ? 'nach ' + px.duration(e.lasted) : '') : e.detail;
        return html`<li><time>${px.stamp(e.ts)}</time><div><b>${e.domain || 'gelöschter Host'}</b>${detail ? html`<small>${detail}</small>` : ''}</div>${px.badge(e.up ? 'green' : 'red', e.up ? 'Wieder erreichbar' : 'Ausgefallen')}</li>`;
    }

    function render() {
        const hosts = state.hosts;
        const any = hosts.length > 0;
        $('[data-health-sub]').textContent = summary(hosts);
        $('[data-loading]', panel).hidden = true;
        $('[data-health-table]').hidden = !any;
        $('[data-health-foot]').hidden = !any;
        $('[data-health-empty]').hidden = any;
        px.rows(table, hosts.map(row));

        const down = hosts.filter((x) => x.enabled && !x.maintenance && x.known && !x.up);
        $('[data-health-down]').hidden = down.length === 0;
        $('[data-health-down-title]').textContent = down.length === 1 ? first(down[0]) + ' ist ausgefallen' : px.num(down.length) + ' Hosts sind ausgefallen';
        $('[data-health-down-text]').textContent = down.map((x) => first(x) + ': ' + (x.error || 'Fehler')).join(' · ');

        $('[data-events]').hidden = !any;
        $('[data-events-none]').hidden = state.events.length > 0;
        px.fill($('[data-events-list]'), state.events.map(eventItem));
        $('[data-events-list]').hidden = state.events.length === 0;
    }

    const refresh = px.live(load, 20);
    refresh.now();
})();
