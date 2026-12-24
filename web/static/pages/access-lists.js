/*
 * Zugriffslisten (Core: access_lists.templ; API /api/access-lists): lists with users and IP rules,
 * and the built-in list "Intern" with the internal networks. Passwords are write-only: the panel
 * never sends them back, an empty field keeps the stored one.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const MODES = { all: 'Beides nötig', any: 'Eine Bedingung genügt' };
    const HOURS = [['1', '1 Stunde'], ['12', '12 Stunden'], ['24', '1 Tag'], ['168', '7 Tage'], ['720', '30 Tage']];
    const lines = (text) => String(text || '').split(/\r\n|\r|\n|,/).map((v) => v.trim()).filter((v) => v !== '');

    const state = { lists: [], loaded: false };
    const panel = $('[data-lists]');
    const table = $('#access-lists');

    async function load() {
        try {
            const d = await px.api('/api/access-lists');
            state.lists = Array.isArray(d) ? d : [];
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

    const names = (a) => (a || []).join(', ');
    // domains: the hosts that use a list, a domain may break after a dot
    const domains = (a) => (a || []).map((v, i) => html`${i ? ', ' : ''}${px.wbr(v)}`);
    // addresses: one by one without a break inside an address, a break only between them
    const addresses = (a) => a.map((v, i) => html`${i ? ', ' : ''}<span class="pk-mono px-nowrap">${v}</span>`);
    function rules(l) {
        const out = [];
        if ((l.allow || []).length) out.push(html`<div>${l.is_internal ? 'Netze' : 'Erlaubt'}: ${addresses(l.allow)}</div>`);
        if ((l.deny || []).length) out.push(html`<div>Gesperrt: ${addresses(l.deny)}</div>`);
        return out.length ? out : html`<span class="pk-muted">Keine</span>`;
    }

    const condition = (l) => (l.is_internal ? 'Nur IP-Regeln' : MODES[l.mode] || l.mode);

    function row(l) {
        const users = (l.users || []).map((u) => u.username);
        // "Intern" stays on top
        return html`<tr data-list="${l.id}">
            <td data-value="${(l.is_internal ? '0' : '1') + l.name}" class="px-break px-hyph"><b>${l.name}</b>${l.is_internal ? html`<small>Legt deine internen Netze fest</small>` : ''}<small class="px-alt800">${condition(l)}</small></td>
            <td data-label="Bedingung" class="px-col800">${condition(l)}</td>
            <td data-label="Benutzer" class="px-break" data-value="${String(users.length).padStart(4, '0')}">${users.length ? names(users) : html`<span class="pk-muted">Keine</span>`}</td>
            <td data-label="IP-Regeln">${rules(l)}</td>
            <td data-label="Verwendet von" class="px-break" data-value="${String((l.used_by || []).length).padStart(4, '0')}">${(l.used_by || []).length ? domains(l.used_by) : html`<span class="pk-muted">Noch kein Host</span>`}</td>
            <td class="pk-table__act">
                <button type="button" class="pk-iconbtn" aria-label="${l.name + ' bearbeiten'}" data-pk-tip="Bearbeiten" data-list-edit="${l.id}">${icon('pencil')}</button>
                ${l.is_internal ? html`<button type="button" class="pk-iconbtn" aria-disabled="true" aria-label="${l.name + ' lässt sich nicht löschen'}" data-pk-tip="Die eingebaute Liste lässt sich nicht löschen">${icon('trash')}</button>` : html`<button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${l.name + ' löschen'}" data-pk-tip="Löschen" data-list-delete="${l.id}">${icon('trash')}</button>`}
            </td></tr>`;
    }

    function render() {
        $('[data-loading]', panel).hidden = true;
        const any = state.lists.length > 0;
        $('[data-lists-table]').hidden = !any;
        $('[data-lists-foot]').hidden = !any;
        $('[data-lists-empty]').hidden = any;
        $('[data-lists-count]').textContent = px.plural(state.lists.length, 'Liste', 'Listen');
        px.rows(table, state.lists.map(row));
    }

    // ------------------------------------------------------------------ actions in the list

    const listOf = (id) => state.lists.find((l) => String(l.id) === String(id));

    async function remove(l) {
        const yes = await px.confirm({ title: l.name + ' löschen?', button: 'Löschen',
            text: 'Die Zugriffsliste wird mit ihren Benutzern und IP-Regeln gelöscht.' });
        if (!yes) return;
        try {
            await px.api('/api/access-lists/' + l.id, { method: 'DELETE' });
            px.toast('success', l.name + ' wurde gelöscht.');
            await refresh.now();
        } catch (e) { px.fail(e); }
    }

    // ------------------------------------------------------------------ the dialog

    const dialog = $('#list-dialog');
    const form = $('[data-list-form]', dialog);
    const f = form.elements;
    const usersBox = $('[data-users]', form);
    const dlg = { id: null, internal: false };
    let seq = 0;

    const set = (name, value) => {
        const c = f[name];
        c.value = value ?? '';
        c.dispatchEvent(new Event('pk-sync'));
    };

    // userRow: a user with name and password; a stored user keeps its password while the field is empty
    function userRow(username, isNew) {
        const k = ++seq;
        return html`<li class="px-user" data-user="${k}">
            <div class="pk-field">
                <label class="pk-label pk-label--required" for="${'al-u' + k}">Benutzername</label>
                <input class="pk-input" id="${'al-u' + k}" name="user_name" type="text" autocomplete="off" spellcheck="false" maxlength="64" value="${username}" required data-field="${'user-' + k}" data-pk-error="Bitte einen Benutzernamen angeben oder die Zeile entfernen.">
            </div>
            <div class="pk-field">
                <label class="pk-label${isNew ? ' pk-label--required' : ''}" for="${'al-p' + k}">Passwort</label>
                <input class="pk-input" id="${'al-p' + k}" name="user_password" type="password" autocomplete="new-password" maxlength="72" placeholder="${isNew ? 'Mindestens 8 Zeichen' : 'Unverändert lassen'}"${isNew ? px.raw(' required minlength="8"') : ''} data-field="${'pass-' + k}" data-pk-error="Bitte ein Passwort mit mindestens 8 Zeichen angeben.">
            </div>
            <button type="button" class="pk-iconbtn pk-iconbtn--red" aria-label="${username ? username + ' entfernen' : 'Benutzer entfernen'}" data-pk-tip="Entfernen" data-user-remove>${icon('trash')}</button>
        </li>`;
    }
    function usersChanged() {
        $('[data-no-users]', form).hidden = usersBox.children.length > 0;
    }

    $('[data-user-add]', form).addEventListener('click', () => {
        usersBox.insertAdjacentHTML('beforeend', String(userRow('', true)));
        dialog.dataset.dirty = '1';
        usersChanged();
        $$('input[name="user_name"]', usersBox).pop()?.focus();
    });
    usersBox.addEventListener('click', (e) => {
        const button = e.target.closest('[data-user-remove]');
        if (!button) return;
        button.closest('li').remove();
        dialog.dataset.dirty = '1';
        usersChanged();
    });

    // layout: "Intern" is only a list of networks
    function layout() {
        $$('[data-normal-only]', form).forEach((el) => {
            el.hidden = dlg.internal;
            if (el.tagName === 'FIELDSET') el.disabled = dlg.internal;
            else $$('input, select, textarea', el).forEach((c) => { c.disabled = dlg.internal; });
        });
        $('[data-internal-only]', form).hidden = !dlg.internal;
        $('[data-allow-label]', form).textContent = dlg.internal ? 'Interne Netze' : 'Erlaubt';
        f.allow.required = dlg.internal;
        f.allow.dataset.pkError = dlg.internal ? 'Bitte mindestens ein internes Netz angeben, zum Beispiel 192.168.0.0/16.' : '';
    }

    function openDialog(l) {
        dlg.id = l ? l.id : null;
        dlg.internal = !!(l && l.is_internal);
        form.reset();
        l = l || { mode: 'all', session_hours: 12, users: [] };
        set('name', l.name || '');
        $$('[name="mode"]', form).forEach((r) => { r.checked = r.value === (l.mode === 'any' ? 'any' : 'all'); });
        set('allow', (l.allow || []).join('\n'));
        set('deny', (l.deny || []).join('\n'));
        set('title', l.title || '');
        const h = String(l.session_hours || 12);
        const hours = HOURS.some(([v]) => v === h) ? HOURS : [...HOURS, [h, h + ' Stunden']];
        f.session_hours.replaceChildren(...hours.map(([v, label]) => new Option(label, v)));
        set('session_hours', h);
        px.fill(usersBox, (l.users || []).map((u) => userRow(u.username, false)));
        usersChanged();
        $('#list-dialog-title').textContent = dlg.id === null ? 'Zugriffsliste hinzufügen' : l.name + ' bearbeiten';
        layout();
        delete dialog.dataset.dirty;
        dialog.showModal();
    }

    // errorField: where a message of AccessList.Validate (accesslists.go) belongs; a user's message
    // goes to the row of that user
    function errorField(msg) {
        const rows = $$('[data-user]', usersBox);
        const byName = (name) => rows.filter((r) => $('[name="user_name"]', r).value.trim() === name);
        let m;
        if ((m = msg.match(/Benutzername „?"?(.+?)"?“? enthält/))) return byName(m[1])[0] && 'user-' + byName(m[1])[0].dataset.user;
        if ((m = msg.match(/Benutzer (.+) steht doppelt/))) return byName(m[1])[1] && 'user-' + byName(m[1])[1].dataset.user;
        if ((m = msg.match(/^Für (.+) fehlt das Passwort|^Das Passwort von (.+) muss/))) {
            const r = byName(m[1] || m[2])[0];
            return r && 'pass-' + r.dataset.user;
        }
        if ((m = msg.match(/^"(.+)" ist keine gültige IP/))) return !dlg.internal && lines(f.deny.value).includes(m[1]) ? 'deny' : 'allow';
        if (/Namen/.test(msg)) return 'name';
        if (/Titel/.test(msg)) return 'title';
        if (/Anmeldung muss/.test(msg)) return 'session_hours';
        if (/IP-Regeln|erlaubte IP-Adresse|internes Netz/.test(msg)) return 'allow';
        return '';
    }

    px.submit(form, async () => {
        const users = $$('[data-user]', usersBox)
            .map((r) => ({ username: $('[name="user_name"]', r).value.trim(), password: $('[name="user_password"]', r).value }))
            .filter((u) => u.username !== '' || u.password !== '');
        const body = dlg.internal
            ? { name: '', title: '', mode: 'all', allow: lines(f.allow.value), deny: [], session_hours: 0, users: [], used_by: [] }
            : {
                name: f.name.value, title: f.title.value, mode: f.mode.value === 'any' ? 'any' : 'all',
                allow: lines(f.allow.value), deny: lines(f.deny.value), session_hours: parseInt(f.session_hours.value, 10) || 0,
                users, used_by: [],
            };
        const saved = dlg.id === null
            ? await px.api('/api/access-lists', { method: 'POST', body })
            : await px.api('/api/access-lists/' + dlg.id, { method: 'PUT', body });
        delete dialog.dataset.dirty;
        dialog.close();
        // the passwords do not stay in the form
        px.fill(usersBox, '');
        px.toast('success', (saved?.name || body.name.trim() || 'Zugriffsliste') + ' gespeichert.');
        await refresh.now();
    }, errorField);

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if (hit('[data-list-new]')) openDialog(null);
        else if ((el = hit('[data-list-edit]'))) openDialog(listOf(el.dataset.listEdit));
        else if ((el = hit('[data-list-delete]'))) remove(listOf(el.dataset.listDelete));
    });

    // ------------------------------------------------------------------ start

    const refresh = px.live(load, 30);
    refresh.now();
})();
