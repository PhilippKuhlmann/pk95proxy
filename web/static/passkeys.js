/*
 * PK95 Proxy: passkeys (passkeys.go) on the login page ("Mit Passkey anmelden", only below the form)
 * and on /account (list, add after the password when the app asks for it, remove). Plain WebAuthn,
 * no Conditional UI in the user name field. Needs proxy.js (px.api) and pk95-ui.js.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);

    const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0)).buffer;
    const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    const webauthn = () => window.isSecureContext && typeof window.PublicKeyCredential === 'function';
    const aborted = (e) => ['NotAllowedError', 'AbortError'].includes(e?.name);

    async function createCredential(o) {
        const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64(o.challenge), user: { ...o.user, id: b64(o.user.id) },
            excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64(x.id) })) } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { attestationObject: enc(c.response.attestationObject), clientDataJSON: enc(c.response.clientDataJSON),
                transports: c.response.getTransports ? c.response.getTransports() : undefined } };
    }

    async function getCredential(o) {
        const allow = (o.allowCredentials || []).map((x) => ({ ...x, id: b64(x.id) }));
        const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64(o.challenge), allowCredentials: allow.length ? allow : undefined } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON),
                signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : undefined } };
    }

    // explain: what went wrong, in words for the user
    function explain(e, fallback) {
        if (e?.name === 'InvalidStateError') return 'Auf diesem Gerät gibt es schon einen Passkey für dein Konto.';
        if (e instanceof px.ApiError) {
            if (e.status === 403 && e.message) return e.message;
            if (e.status === 401 || e.status === 403) return 'Die Sitzung ist abgelaufen. Bitte lade die Seite neu.';
            if (e.status === 429) return 'Zu viele Versuche. Bitte warte einen Moment.';
            if (e.status === 404 || e.status === 422) return e.message || fallback;
            if (e.status === 0) return e.message;
            return 'Die App hat nicht richtig geantwortet. Bitte versuche es noch einmal.';
        }
        return 'Das hat nicht geklappt. Bitte versuche es noch einmal.';
    }

    function showError(el, text) {
        el.textContent = text;
        el.hidden = !text;
    }

    // ------------------------------------------------------------------ login page

    function passkeyLogin(box) {
        if (!webauthn()) return;
        box.hidden = false;
        const err = $('[data-passkey-error]', box);
        $('[data-passkey-signin]', box).addEventListener('click', (e) => px.busy(e.currentTarget, async () => {
            showError(err, '');
            try {
                const { options } = await px.api('/login/passkey/options');
                const credential = await getCredential(options);
                const { redirect } = await px.api('/login/passkey', { method: 'POST', body: { credential, remember: !!$('#remember_me')?.checked } });
                location.assign(redirect || '/');
            } catch (x) {
                if (!aborted(x)) showError(err, explain(x, 'Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an.'));
            }
        }));
    }

    // ------------------------------------------------------------------ account page

    function passkeyPage(box) {
        const list = $('[data-passkey-list]', box);
        const body = $('[data-passkeys-body]', box);
        const err = $('[data-passkey-error]', box);
        const add = $('[data-passkey-add]', box);
        const confirmForm = $('[data-passkey-confirm]', box);
        const hint = $('[data-passkey-hint]', box);
        let reason = !window.isSecureContext ? 'Passkeys brauchen eine Adresse mit HTTPS. Öffne die App über ihre Domain.'
            : !webauthn() ? 'Dieser Browser unterstützt keine Passkeys.' : '';
        let available = true;
        let pending = null;

        const describe = (p) => [p.authenticator, p.created_at ? 'angelegt ' + px.dateTime(p.created_at * 1000) : '',
            p.last_used_at ? 'zuletzt benutzt ' + px.dateTime(p.last_used_at * 1000) : 'noch nicht benutzt'].filter(Boolean).join(' · ');

        const render = (items) => {
            $('[data-loading]', box).hidden = true;
            px.fill(list, items.map((p) => px.html`<li data-passkey="${p.id}">${px.icon('key')}<div><b>${p.name}</b><small>${describe(p)}</small></div>
                <button type="button" class="pk-iconbtn pk-iconbtn--red" data-passkey-remove="${p.id}" data-pk-tip="Entfernen" aria-label="${'Passkey ' + p.name + ' entfernen'}">${px.icon('trash')}</button></li>`));
            list.hidden = items.length === 0;
            body.hidden = false;
            $('[data-passkey-empty]', box).hidden = items.length > 0 || !available || !!reason;
            hint.hidden = !reason;
            hint.firstElementChild.textContent = reason;
            add.hidden = !available || !!reason || !!pending;
            box.passkeys = items;
        };
        const load = async () => {
            try {
                render(await px.api('/account/passkeys'));
            } catch (e) {
                if (e instanceof px.ApiError && e.status === 404) {
                    available = false;
                    reason = e.message || 'Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL).';
                } else showError(err, explain(e, ''));
                render([]);
            }
        };
        // run: a change that may need the password first (423); then the list again and a message
        const run = async (fn, button) => px.busy(button, async () => {
            showError(err, '');
            try {
                const text = await fn();
                await load();
                px.toast('success', text);
            } catch (e) {
                if (e instanceof px.ApiError && e.status === 423) {
                    pending = fn;
                    add.hidden = true;
                    confirmForm.hidden = false;
                    confirmForm.elements.password.focus();
                } else if (!aborted(e)) showError(err, explain(e, 'Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.'));
            }
        });
        list.addEventListener('click', async (e) => {
            const button = e.target.closest('[data-passkey-remove]');
            const p = (box.passkeys || []).find((x) => x.id === button?.dataset.passkeyRemove);
            if (!p) return;
            const yes = await px.confirm({ title: 'Passkey „' + p.name + '“ entfernen?', button: 'Entfernen',
                text: 'Mit „' + p.name + '“ kannst du dich danach nicht mehr anmelden. Den Eintrag auf deinem Gerät löschst du dort selbst.' });
            if (yes) run(async () => { await px.api('/account/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); return 'Passkey „' + p.name + '“ entfernt.'; }, button);
        });
        add.addEventListener('submit', (e) => {
            e.preventDefault();
            const name = add.elements.name.value.trim();
            run(async () => {
                const { options } = await px.api('/account/passkeys/options');
                const credential = await createCredential(options);
                await px.api('/account/passkeys', { method: 'POST', body: { name, credential } });
                add.reset();
                return 'Passkey „' + name + '“ hinzugefügt. Du kannst dich ab jetzt damit anmelden.';
            }, e.submitter);
        });
        const closeConfirm = () => {
            confirmForm.reset();
            confirmForm.hidden = true;
            pending = null;
            add.hidden = !available || !!reason;
        };
        confirmForm.addEventListener('submit', (e) => {
            e.preventDefault();
            px.busy(e.submitter, async () => {
                showError(err, '');
                try {
                    await px.api('/account/confirm', { method: 'POST', body: { password: confirmForm.elements.password.value } });
                } catch (x) { showError(err, explain(x, 'Das Passwort ist falsch.')); return; }
                const fn = pending;
                closeConfirm();
                await run(fn, null);
            });
        });
        $('[data-passkey-cancel]', box).addEventListener('click', () => { closeConfirm(); showError(err, ''); });
        load();
    }

    document.querySelectorAll('[data-passkey-login]').forEach(passkeyLogin);
    document.querySelectorAll('[data-passkeys]').forEach(passkeyPage);
})();
