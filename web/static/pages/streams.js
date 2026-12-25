/*
 * Streams (Core: streams.templ; API /api/streams): TCP and UDP ports forwarded to a machine in the
 * network, with their counters and the last connections, every 5 s anew; search (?q=); the stream
 * dialog; switch and delete in each row.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const { html, icon } = px;

    const PROTOS = { tcp: 'TCP', udp: 'UDP', both: 'TCP und UDP' };
    const ACCESS_HINTS = {
        internal: 'Verbindungen von anderswo werden sofort getrennt.',
        public: 'Der Dienst steht ohne Anmeldung durch das Panel im Internet. Das Ziel muss sich selbst absichern.',
        custom: 'Verbindungen von anderswo werden sofort getrennt.',
    };
    // the fields of Stream (the API wants the whole stream)
    const FIELDS = ['name', 'protocol', 'listen_port', 'target_host', 'target_port', 'access_mode', 'ip_allow', 'enabled', 'notes'];
    // where a message of Stream.Validate (streams.go) belongs
    const ERROR_FIELDS = [
        [/Namen/, 'name'],
        [/Protokoll/, 'protocol'],
        [/Ziel-Port/, 'target_port'],
        [/^Der Port|^Port \d+/, 'listen_port'],
        [/gültiges Ziel|dieser Server selbst/, 'target_host'],
        [/IP-Bereich|gültige IP-Adresse/, 'ip_allow'],
        [/Erreichbarkeit/, 'access_mode'],
        [/Notiz/, 'notes'],
    ];

    const state = { streams: [], recent: [], serviceOk: true, q: px.param('q'), loaded: false };

    const panel = $('[data-streams]');
    const table = $('#streams');
    const search = $('[data-stream-search]');
    search.value = state.q;
    $('[data-server-name]').textContent = location.hostname;

    async function load() {
        try {
            const d = await px.api('/api/streams');
            state.streams = (d && d.streams) || [];
            state.recent = ((d && d.recent) || []).slice(0, 30);
            state.serviceOk = !!(d && d.service_ok);
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            if (!state.loaded) {
                px.loadFailed(e.message);
                $('[data-loading]', panel).hidden = true;
            }
            throw e;
        }
    }

    // ------------------------------------------------------------------ list

    const st = (x) => x.status || {};
    const failure = (x) => st(x).tcp_error || st(x).udp_error || '';
    const target = (x) => (String(x.target_host).includes(':') ? '[' + x.target_host + ']' : x.target_host) + ':' + x.target_port;
    function accessText(x) {
        if (x.access_mode === 'internal') return 'Nur intern';
        if (x.access_mode === 'custom') return (x.ip_allow || []).join(', ');
        return 'Öffentlich';
    }
    // access: the IP addresses of a custom list one by one, a break only between them
    const access = (x) => (x.access_mode === 'custom'
        ? (x.ip_allow || []).map((v, i) => html`${i ? ', ' : ''}<span class="pk-mono px-nowrap">${v}</span>`)
        : accessText(x));
    // ipText: an IPv4 address never breaks, an IPv6 address may after a colon
    const ipText = (ip) => (String(ip).includes(':') ? px.raw(String(ip).split(':').map(px.esc).join(':<wbr>')) : html`<span class="px-nowrap">${ip}</span>`);
    function matches(x) {
        const words = state.q.trim().toLowerCase().split(/\s+/).filter((w) => w !== '');
        if (!words.length) return true;
        const hay = [x.name, x.notes, String(x.listen_port), PROTOS[x.protocol] || x.protocol, target(x), accessText(x)].join('\n').toLowerCase();
        return words.every((w) => hay.includes(w));
    }

    const connections = (n) => px.num(n.active || 0) + ' offen, ' + px.num(n.total || 0) + ' gesamt';
    const traffic = (n) => '↑ ' + px.bytes(n.bytes_in || 0) + ' ↓ ' + px.bytes(n.bytes_out || 0);

    function statusCell(x) {
        let inner;
        let sort;
        if (!x.enabled) { inner = px.state('', 'Deaktiviert'); sort = 'd'; }
        else if (!x.status) { inner = px.state('blue', 'Wird gestartet'); sort = 'b'; }
        else if (failure(x)) { inner = px.state('red', failure(x)); sort = 'a'; }
        else { inner = px.state('green', 'Läuft'); sort = 'c'; }
        // connections and data below the state while their columns give way (641–799 px)
        const n = st(x);
        return html`<td data-label="Status" data-value="${sort}">${inner}<small class="px-alt800">${connections(n) + ', ' + px.num(n.denied || 0) + ' abgewiesen'}</small><small class="px-alt800">${traffic(n)}</small></td>`;
    }

    function row(x) {
        const n = st(x);
        return html`<tr data-stream="${x.id}" class="${x.enabled ? '' : 'pk-table__off'}">
            <td class="pk-table__switch" data-value="${x.enabled ? 1 : 0}"><button type="button" class="pk-switch" role="switch" data-pk-remote aria-checked="${String(!!x.enabled)}" aria-label="${x.name + ' aktiv'}" data-pk-tip="${x.enabled ? 'Ausschalten' : 'Einschalten'}" data-stream-toggle="${x.id}"></button></td>
            <td data-value="${x.name}" class="px-break px-hyph"><b>${x.name}</b>${x.notes ? html`<small>${x.notes}</small>` : ''}</td>
            <td data-label="Port" data-value="${String(x.listen_port).padStart(5, '0')}">${x.listen_port}<small>${PROTOS[x.protocol] || x.protocol}</small></td>
            <td data-label="Ziel"><span class="pk-mono px-nowrap">${target(x)}</span><small class="px-alt1280">${'Zugriff: '}${access(x)}</small></td>
            <td data-label="Zugriff" class="px-col1280">${access(x)}</td>
            ${statusCell(x)}
            <td data-label="Verbindungen" class="pk-table__num px-wrap px-col800" data-value="${String(n.active || 0).padStart(9, '0')}"><span class="px-nowrap">${px.num(n.active || 0) + ' offen,'}</span> <span class="px-nowrap">${px.num(n.total || 0) + ' gesamt'}</span><small>${px.num(n.denied || 0)} abgewiesen</small><small class="px-alt1440">${traffic(n)}</small></td>
            <td data-label="Daten" class="pk-table__num px-wide" data-value="${String((n.bytes_in || 0) + (n.bytes_out || 0)).padStart(15, '0')}">↑ ${px.bytes(n.bytes_in || 0)}<small>↓ ${px.bytes(n.bytes_out || 0)}</small></td>
            <td class="pk-table__act">
                <button type="button" class="pk-iconbtn" aria-label="${x.name + ' bearbeiten'}" data-pk-tip="Bearbeiten" data-stream-edit="${x.id}">${icon('pencil')}</button>
                <button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${x.name + ' löschen'}" data-pk-tip="Löschen" data-stream-delete="${x.id}">${icon('trash')}</button>
            </td></tr>`;
    }

    function recentRow(e) {
        const proto = String(e.protocol || '').toUpperCase();
        return html`<tr>
            <td class="px-nowrap">${px.stamp(e.ts)}</td>
            <td data-label="Stream" class="px-break">${e.name + ' (' + proto + ')'}</td>
            <td data-label="Adresse" class="pk-mono"><span class="px-nowrap"><span tabindex="0" data-pk-tip="${px.country(e.country)}" aria-label="${px.country(e.country)}">${px.flag(e.country)}</span> </span>${ipText(e.ip)}</td>
            <td data-label="Ergebnis">${e.denied ? html`${px.state('red', 'Abgewiesen')}<small>${e.denied}</small>` : html`${px.state('green', 'Verbunden')}<small class="px-alt800">${'Dauer: ' + px.num(e.seconds) + ' s'}</small>`}</td>
            <td data-label="Dauer" class="pk-table__num px-col800">${e.denied ? '–' : px.num(e.seconds) + ' s'}</td>
            <td data-label="Daten" class="pk-table__num">${e.denied ? '–' : html`${'↑ ' + px.bytes(e.bytes_in)}<small>${'↓ ' + px.bytes(e.bytes_out)}</small>`}</td></tr>`;
    }

    function render() {
        const shown = state.streams.filter(matches);
        const active = state.streams.filter((x) => x.enabled).length;
        $('[data-streams-sub]').textContent = state.streams.length
            ? px.plural(state.streams.length, 'Stream', 'Streams') + ', davon ' + px.num(active) + ' aktiv'
            : 'Leitet TCP- und UDP-Ports an Rechner in deinem Netz weiter, ohne Domain und ohne Zertifikat.';
        $('[data-service-down]').hidden = state.serviceOk || state.streams.length === 0;
        $('[data-loading]', panel).hidden = true;
        $('[data-streams-table]').hidden = shown.length === 0;
        $('[data-streams-foot]').hidden = shown.length === 0;
        $('[data-streams-count]').textContent = shown.length === state.streams.length ? px.plural(shown.length, 'Stream', 'Streams') : px.num(shown.length) + ' von ' + px.num(state.streams.length);
        px.rows(table, shown.map(row));

        const empty = $('[data-streams-empty]');
        empty.hidden = shown.length > 0;
        if (shown.length === 0 && state.q.trim() !== '' && state.streams.length > 0) {
            px.fill(empty, html`<div class="pk-empty">${icon('search')}<div><b>${'Keine Streams für „' + state.q.trim() + '“'}</b><p>Ändere den Suchbegriff oder zeige wieder alle Streams.</p></div><button type="button" class="pk-btn pk-btn--plain" data-search-reset>Suche zurücksetzen</button></div>`);
        } else if (shown.length === 0) {
            px.fill(empty, html`<div class="pk-empty">${icon('arrow-right')}<div><b>Noch keine Streams</b><p>Ein Stream leitet einen TCP- oder UDP-Port an einen anderen Rechner weiter, zum Beispiel für einen Spieleserver oder SSH. Anders als ein Host funktioniert das ohne Domain und ohne Zertifikat.</p></div><button type="button" class="pk-btn" data-stream-new>${icon('plus')} Stream hinzufügen</button></div>`);
        }

        $('[data-recent]').hidden = state.streams.length === 0 || state.recent.length === 0;
        px.fill($('#stream-recent').tBodies[0], state.recent.map(recentRow));
    }

    let typing = null;
    const setQuery = (q) => {
        state.q = q;
        px.setParams({ q: q.trim() });
        render();
    };
    search.addEventListener('input', () => {
        clearTimeout(typing);
        typing = setTimeout(() => setQuery(search.value), 200);
    });
    search.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && search.value !== '') {
            search.value = '';
            setQuery('');
        }
    });

    // ------------------------------------------------------------------ actions in the list

    const streamOf = (id) => state.streams.find((x) => String(x.id) === String(id));

    async function toggle(button, x) {
        const body = {};
        FIELDS.forEach((k) => { body[k] = x[k]; });
        body.enabled = !x.enabled;
        await px.busy(button, async () => {
            try {
                await px.api('/api/streams/' + x.id, { method: 'PUT', body });
                px.toast('success', x.name + (body.enabled ? ' ist aktiv.' : ' ist deaktiviert.'));
                await refresh.now();
            } catch (e) { px.fail(e); }
        });
    }

    async function remove(x) {
        const yes = await px.confirm({ title: x.name + ' löschen?', button: 'Löschen',
            text: x.name + ' auf Port ' + x.listen_port + ' wird geschlossen, laufende Verbindungen werden getrennt.' });
        if (!yes) return;
        try {
            await px.api('/api/streams/' + x.id, { method: 'DELETE' });
            px.toast('success', x.name + ' wurde gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-stream-new]'))) openDialog(null);
        else if ((el = hit('[data-stream-edit]'))) openDialog(streamOf(el.dataset.streamEdit));
        else if ((el = hit('[data-stream-toggle]'))) toggle(el, streamOf(el.dataset.streamToggle));
        else if ((el = hit('[data-stream-delete]'))) remove(streamOf(el.dataset.streamDelete));
        else if (hit('[data-search-reset]')) {
            search.value = '';
            setQuery('');
            search.focus();
        }
    });

    // ------------------------------------------------------------------ the dialog

    const dialog = $('#stream-dialog');
    const form = $('[data-stream-form]', dialog);
    const f = form.elements;
    let editing = null;

    const set = (name, value) => {
        const c = f[name];
        if (c.type === 'checkbox') c.checked = !!value;
        else c.value = value ?? '';
        c.dispatchEvent(new Event('pk-sync'));
    };

    // layout: the allowed ranges only for "Eigene IP-Bereiche"; hidden fields are disabled (not checked, not sent)
    function layout() {
        const custom = f.access_mode.value === 'custom';
        const box = $('[data-custom-only]', form);
        box.hidden = !custom;
        f.ip_allow.disabled = !custom;
        $('[data-access-hint]', form).textContent = ACCESS_HINTS[f.access_mode.value] || '';
    }
    form.addEventListener('change', layout);

    function openDialog(x) {
        editing = x ? x.id : null;
        form.reset();
        x = x || { protocol: 'tcp', access_mode: 'internal', enabled: true };
        set('name', x.name || '');
        set('protocol', x.protocol || 'tcp');
        set('listen_port', x.listen_port ? String(x.listen_port) : '');
        set('target_host', x.target_host || '');
        set('target_port', x.target_port ? String(x.target_port) : '');
        set('access_mode', x.access_mode || 'internal');
        set('ip_allow', (x.ip_allow || []).join('\n'));
        set('notes', x.notes || '');
        set('enabled', x.enabled);
        $('#stream-dialog-title').textContent = editing === null ? 'Stream hinzufügen' : x.name + ' bearbeiten';
        layout();
        delete dialog.dataset.dirty;
        dialog.showModal();
    }

    px.submit(form, async () => {
        const custom = f.access_mode.value === 'custom';
        const body = {
            name: f.name.value, protocol: f.protocol.value, listen_port: parseInt(f.listen_port.value, 10) || 0,
            target_host: f.target_host.value.trim(), target_port: parseInt(f.target_port.value, 10) || 0,
            access_mode: f.access_mode.value, ip_allow: custom ? px.lines(f.ip_allow.value.replace(/,/g, '\n')) : [],
            enabled: f.enabled.checked, notes: f.notes.value,
        };
        if (editing === null) await px.api('/api/streams', { method: 'POST', body });
        else await px.api('/api/streams/' + editing, { method: 'PUT', body });
        delete dialog.dataset.dirty;
        dialog.close();
        px.toast('success', body.name.trim() + ' gespeichert.');
        await refresh.now();
    }, ERROR_FIELDS);

    // ------------------------------------------------------------------ start

    const refresh = px.live(load, 5);
    refresh.now();
})();
