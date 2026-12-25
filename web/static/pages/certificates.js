/*
 * Zertifikate (Core: certificates.templ; API /api/certificates, /api/acme-certs): the certificates
 * of the hosts, Let's Encrypt for other applications (download of the full chain and the private key)
 * and uploaded certificates; every 30 s anew. The private key of an uploaded certificate only goes
 * there, never back.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const KINDS = { proxy: 'Reverse Proxy', redirect: 'Weiterleitung', dead: '404-Host', status: 'Statusseite' };
    const ACME_ERRORS = [[/Notiz/, 'note'], [/Domain|Hostname|IP-Adressen|Wildcards|öffentliche Domains/, 'domain']];
    const UPLOAD_ERRORS = [[/Name darf/, 'name'], [/Schlüssel|PRIVATE KEY|passen nicht/, 'key'], [/Zertifikat|CERTIFICATE|Domains/, 'certificate']];

    // whole days until notAfter (Unix seconds), negative after it (Certificates::daysLeft)
    const daysLeft = (notAfter) => Math.floor((notAfter - Date.now() / 1000) / 86400);
    const sortDate = (notAfter) => String(notAfter || 0).padStart(12, '0');

    const state = { hosts: [], custom: [], acme: [], q: px.param('q'), loaded: false };
    const search = $('[data-cert-search]');
    search.value = state.q;

    async function load() {
        try {
            const [d, acme] = await Promise.all([px.api('/api/certificates'), px.api('/api/acme-certs')]);
            state.hosts = (d && d.hosts) || [];
            state.custom = (d && d.custom) || [];
            state.acme = Array.isArray(acme) ? acme : [];
            state.loaded = true;
            px.loaded();
            render();
        } catch (e) {
            if (!state.loaded) {
                px.loadFailed(e.message);
                $('[data-loading]').hidden = true;
            }
            throw e;
        }
    }

    // ------------------------------------------------------------------ words

    // validity: red after expiry, yellow within warnDays (Certificates::validity)
    function validity(notAfter, warnDays = 14) {
        const days = daysLeft(notAfter);
        const tone = days < 0 ? 'red' : days <= warnDays ? 'yellow' : 'green';
        // the date and the days left never break inside, a narrow column puts the days below the date
        return px.state(tone, html`<span><span class="px-nowrap">${px.date(notAfter * 1000)}</span> <span class="px-nowrap">${'(' + (days < 0 ? 'abgelaufen' : px.plural(days, 'Tag', 'Tage')) + ')'}</span></span>`);
    }
    function source(x) {
        if (!x.enabled) return px.state('', 'Host deaktiviert');
        if (x.status === 'http') return px.state('', 'Nur HTTP (interne Domain)');
        if (x.status !== 'ok') return html`<span tabindex="0" data-pk-tip="Der Hostname muss per DNS auf diesen Server zeigen und Port 80 muss aus dem Internet erreichbar sein.">${px.state('yellow', 'Wird noch geholt')}</span>`;
        return x.source === 'custom' ? 'Eigenes: ' + (x.cert_name || '') : 'Automatisch';
    }
    // longer than 10 minutes without a certificate: probably DNS or port 80
    const waiting = (c) => Date.now() - c.created_at > 600000;
    const fileURL = (c, file) => '/api/acme-certs/' + encodeURIComponent(c.id) + '/' + file;

    // ------------------------------------------------------------------ the certificates of the hosts

    function matches(x) {
        const words = state.q.trim().toLowerCase().split(/\s+/).filter((w) => w !== '');
        const hay = [x.domain, x.issuer, x.cert_name, KINDS[x.kind]].join('\n').toLowerCase();
        return words.every((w) => hay.includes(w));
    }

    function hostRow(x) {
        return html`<tr class="${x.enabled ? '' : 'pk-table__off'}">
            <td data-value="${x.domain}"><b class="px-url">${px.wbr(x.domain)}</b>${x.kind !== 'proxy' ? html` <span class="pk-tag">${KINDS[x.kind] || x.kind}</span>` : ''}</td>
            <td data-label="Quelle">${source(x)}</td>
            <td data-label="Aussteller">${x.issuer || html`<span class="pk-muted">–</span>`}</td>
            <td data-label="Gültig bis" data-value="${sortDate(x.not_after)}">${x.not_after ? validity(x.not_after) : html`<span class="pk-muted">–</span>`}</td></tr>`;
    }

    // ------------------------------------------------------------------ Let's Encrypt for other applications

    // copy: a path to copy (site/bausteine/hinweise.html → Wert zum Kopieren)
    const copy = (value) => html`<span class="pk-copyvalue"><span class="pk-mono">${px.wbr(value)}</span><button type="button" class="pk-iconbtn" data-pk-copy="${value}" data-pk-tip="Kopieren" aria-label="${value + ' kopieren'}">${icon('copy')}</button></span>`;

    function acmeRow(c) {
        const s = c.status;
        const pending = waiting(c)
            ? px.state('red', 'Noch nicht ausgestellt: DNS und Port 80 prüfen')
            : px.state('blue', 'Wird geholt');
        return html`<tr data-acme="${c.id}">
            <td data-value="${c.domain}"><b class="px-url">${px.wbr(c.domain)}</b>${c.note ? html`<small>${c.note}</small>` : ''}
                ${s && c.path ? html`<small class="px-line">${copy(c.path + '/fullchain.pem')}</small><small class="px-line">${copy(c.path + '/privkey.pem')}</small>` : ''}</td>
            <td data-label="Aussteller" class="px-nowrap">${s ? s.issuer : html`<span class="pk-muted">–</span>`}</td>
            <td data-label="Gültig bis" data-value="${sortDate(s && s.not_after)}">${s ? validity(s.not_after)
                : html`<span tabindex="0" data-pk-tip="Caddy versucht es automatisch weiter.">${pending}<span class="pk-sr">. Caddy versucht es automatisch weiter.</span></span>`}</td>
            <td class="pk-table__act">
                ${s ? html`<a class="pk-iconbtn" href="${fileURL(c, 'fullchain.pem')}" download="${c.domain + '.fullchain.pem'}" aria-label="${'Zertifikat mit Zwischenzertifikaten von ' + c.domain + ' herunterladen'}" data-pk-tip="Zertifikat herunterladen (fullchain.pem)">${icon('download')}</a>
                    <button type="button" class="pk-iconbtn" aria-label="${'Privaten Schlüssel von ' + c.domain + ' herunterladen'}" data-pk-tip="Schlüssel herunterladen (privkey.pem)" data-acme-key="${c.id}">${icon('key')}</button>` : ''}
                <button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${c.domain + ' löschen'}" data-pk-tip="Löschen" data-acme-delete="${c.id}">${icon('trash')}</button>
            </td></tr>`;
    }

    // ------------------------------------------------------------------ uploaded certificates

    function customRow(c) {
        const tip = 'Browser zeigen dafür eine Warnung, zum Beispiel bei selbstsignierten Zertifikaten.';
        return html`<tr data-custom="${c.id}">
            <td data-value="${c.name}"><b>${c.name}</b></td>
            <td data-label="Domains">${(c.domains || []).map((d) => html`<span class="px-line pk-mono">${px.wbr(d)}</span>`)}</td>
            <td data-label="Aussteller">${c.issuer}${c.trusted ? '' : html` <span class="pk-badge pk-badge--yellow" tabindex="0" data-pk-tip="${tip}">Nicht öffentlich vertraut<span class="pk-sr">${': ' + tip}</span></span>`}</td>
            <td data-label="Gültig bis" data-value="${sortDate(c.not_after)}">${validity(c.not_after, 30)}</td>
            <td class="pk-table__act"><button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${c.name + ' löschen'}" data-pk-tip="Löschen" data-custom-delete="${c.id}">${icon('trash')}</button></td></tr>`;
    }

    // ------------------------------------------------------------------ render

    function render() {
        $('[data-loading]').hidden = true;
        const shown = state.hosts.filter(matches);
        $('[data-hosts-table]').hidden = shown.length === 0;
        $('[data-hosts-foot]').hidden = state.hosts.length === 0;
        $('[data-hosts-count]').textContent = shown.length === state.hosts.length ? px.plural(shown.length, 'Domain', 'Domains') : px.num(shown.length) + ' von ' + px.num(state.hosts.length);
        px.rows($('#cert-hosts'), shown.map(hostRow));
        const empty = $('[data-hosts-empty]');
        empty.hidden = shown.length > 0;
        if (shown.length === 0 && state.hosts.length > 0) {
            px.fill(empty, html`<div class="pk-empty">${icon('search')}<div><b>${'Keine Domains für „' + state.q.trim() + '“'}</b><p>Ändere den Suchbegriff oder zeige wieder alle Domains.</p></div><button type="button" class="pk-btn pk-btn--plain" data-search-reset>Suche zurücksetzen</button></div>`);
        } else if (shown.length === 0) {
            px.fill(empty, html`<div class="pk-empty">${icon('lock')}<div><b>Es gibt noch keine Hosts</b><p>Sobald ein Host eingerichtet ist, steht hier, welches Zertifikat jede seiner Domains bekommt.</p></div><a class="pk-btn" href="/hosts">Host einrichten</a></div>`);
        }

        $('[data-acme-table]').hidden = state.acme.length === 0;
        $('[data-acme-files]').hidden = !state.acme.some((c) => c.status);
        px.rows($('#cert-acme'), state.acme.map(acmeRow));

        $('[data-custom-table]').hidden = state.custom.length === 0;
        px.rows($('#cert-custom'), state.custom.map(customRow));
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

    // ------------------------------------------------------------------ actions

    const acmeOf = (id) => state.acme.find((c) => String(c.id) === String(id));
    const customOf = (id) => state.custom.find((c) => String(c.id) === String(id));

    // the browser downloads through a real link, so the sign-in goes along as a cookie
    function download(c, file) {
        const a = document.createElement('a');
        a.href = fileURL(c, file);
        a.download = c.domain + '.' + file;
        document.body.append(a);
        a.click();
        a.remove();
    }

    async function askKey(c) {
        const insecure = location.protocol !== 'https:';
        const yes = await px.confirm({
            title: 'Privaten Schlüssel von ' + c.domain + ' herunterladen?', tone: 'blue', button: 'Herunterladen',
            text: 'Wer den Schlüssel hat, kann sich als ' + c.domain + ' ausgeben. Speichere ihn nur dort, wo er gebraucht wird.'
                + (insecure ? ' Das Panel läuft über HTTP: Der Schlüssel geht unverschlüsselt durch dein Netz. Lade ihn nur aus einem Netz herunter, dem du vertraust, nicht über öffentliches WLAN.' : ''),
        });
        if (yes) download(c, 'privkey.pem');
    }

    async function removeAcme(c) {
        const yes = await px.confirm({
            title: c.domain + ' löschen?', button: 'Löschen',
            text: 'Die Dateien für ' + c.domain + ' verschwinden hier, und Caddy erneuert das Zertifikat nicht mehr, außer ein Host nutzt dieselbe Domain. Anwendungen, die es schon nutzen, laufen damit bis zum Ablauf weiter.',
        });
        if (!yes) return;
        try {
            await px.api('/api/acme-certs/' + encodeURIComponent(c.id), { method: 'DELETE' });
            px.toast('success', c.domain + ' wurde gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    async function removeCustom(c) {
        const yes = await px.confirm({
            title: c.name + ' löschen?', button: 'Löschen',
            text: c.name + ' wird entfernt. Für öffentliche Domains holt Caddy dann automatisch ein Zertifikat, das dauert einen Moment.',
        });
        if (!yes) return;
        try {
            await px.api('/api/certificates/' + encodeURIComponent(c.id), { method: 'DELETE' });
            px.toast('success', c.name + ' wurde gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-acme-key]'))) askKey(acmeOf(el.dataset.acmeKey));
        else if ((el = hit('[data-acme-delete]'))) removeAcme(acmeOf(el.dataset.acmeDelete));
        else if ((el = hit('[data-custom-delete]'))) removeCustom(customOf(el.dataset.customDelete));
        else if (hit('[data-search-reset]')) {
            search.value = '';
            setQuery('');
            search.focus();
        }
    });

    // a new certificate of Let's Encrypt: asked first, the name lands in the public logs
    const acmeForm = $('[data-acme-form]');
    px.submit(acmeForm, async () => {
        const domain = acmeForm.elements.domain.value.trim();
        const yes = await px.confirm({
            title: 'Zertifikat für ' + domain + ' holen?', tone: 'blue', button: 'Zertifikat holen',
            text: "Let's Encrypt stellt das Zertifikat für " + domain + ' sofort aus. Bitte prüfe die Schreibweise: Der Name steht danach dauerhaft in den öffentlichen Zertifikatslogs, auch wenn du den Eintrag später löschst.',
        });
        if (!yes) return;
        const c = await px.api('/api/acme-certs', { method: 'POST', body: { domain, note: acmeForm.elements.note.value } });
        acmeForm.reset();
        px.saved(acmeForm);
        px.toast('success', 'Zertifikat für ' + (c?.domain || domain) + ' wird geholt.');
        await refresh.now();
    }, ACME_ERRORS);

    // an uploaded certificate; a file only fills its field, the content stays in the browser until "Hochladen"
    const upload = $('[data-upload-form]');
    $$('[data-load-into]', upload).forEach((input) => input.addEventListener('change', () => {
        const file = input.files && input.files[0];
        if (!file) return;
        file.text().then((text) => {
            const area = upload.elements[input.dataset.loadInto];
            area.value = text;
            area.dispatchEvent(new Event('input', { bubbles: true }));
            upload.dataset.dirty = '1';
        });
    }));
    px.submit(upload, async () => {
        const f = upload.elements;
        const c = await px.api('/api/certificates', { method: 'POST', body: { name: f.name.value, certificate: f.certificate.value, key: f.key.value } });
        // the key does not stay in the form
        upload.reset();
        px.saved(upload);
        px.toast('success', (c?.name || 'Zertifikat') + ' ist aktiv.');
        await refresh.now();
    }, UPLOAD_ERRORS);

    // ------------------------------------------------------------------ start

    const refresh = px.live(load, 30);
    refresh.now();
})();
