/*
 * Einstellungen (Core: settings.templ; API /api/settings, /api/status, /api/notifications,
 * /api/password): general settings with the trusted proxies, the default page, the password (anchor
 * #passwort), notifications by Telegram and e-mail, and the system. Each panel saves on its own.
 * Tokens and passwords are write-only: the server only says whether one is stored; a field that is
 * not opened (pk-secret) is not sent and keeps the stored value.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const { html, icon } = px;

    const DEFAULT_HINTS = {
        drop: 'Die Verbindung wird ohne Antwort getrennt. Scanner sehen so möglichst wenig.',
        other: 'Aufrufe über https:// mit unbekanntem Namen erscheinen nicht in den Zugriffen.',
    };
    const MAIL_PORTS = { starttls: '587', tls: '465', none: '25' };
    const lines = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');

    const GENERAL_ERRORS = [[/E-Mail-Adresse/, 'acme_email'], [/Aufbewahrung/, 'retention_days'], [/IP-Adresse|CIDR/, 'trusted_proxies']];
    const DEFAULT_ERRORS = [[/Inhalt der Standardseite|64 KB/, 'default_html'], [/Ziel der Weiterleitung/, 'default_redirect'], [/Standardseite/, 'default_action']];
    const PASSWORD_ERRORS = [[/aktuelle Passwort/, 'current'], [/neue Passwort/, 'new']];
    const NOTIFY_ERRORS = [
        [/Bot-Token/, 'tg_token'], [/Chat-ID/, 'tg_chat_id'],
        [/Verschlüsselung|unverschlüsselt/, 'mail_security'], [/Port des Mailservers/, 'mail_port'], [/Mailserver ist|fehlen Mailserver/, 'mail_host'],
        [/Benutzername/, 'mail_username'], [/Absender/, 'mail_from'], [/Empfänger/, 'mail_to'],
    ];

    // the settings as the server sent them (PUT sends them back whole)
    let current = {};
    const general = $('[data-general-form]');
    const defaults = $('[data-default-form]');
    const password = $('[data-password-form]');
    const notify = $('[data-notify-form]');

    const set = (form, name, value) => {
        const c = form.elements[name];
        if (c.type === 'checkbox') c.checked = !!value;
        else c.value = value ?? '';
        c.dispatchEvent(new Event('pk-sync'));
    };

    async function load() {
        const [settings, status, channels] = await Promise.allSettled([
            px.api('/api/settings'), px.api('/api/status'), px.api('/api/notifications'),
        ]);
        const failed = [settings, channels].find((r) => r.status === 'rejected' && r.reason.status !== 401);
        if (failed) px.loadFailed(failed.reason.message);
        else px.loaded();
        if (settings.status === 'fulfilled') applyConfig(settings.value);
        renderSystem(status.status === 'fulfilled' ? status.value : null);
        if (channels.status === 'fulfilled') fillNotify(channels.value);
        // the frame links /settings#passwort; after loading the height above it is right
        if (location.hash === '#passwort') document.getElementById('passwort')?.scrollIntoView();
    }

    // ------------------------------------------------------------------ general and default page

    function applyConfig(v) {
        current = v || {};
        if (!general.dataset.dirty) {
            set(general, 'acme_email', current.acme_email || '');
            set(general, 'retention_days', String(current.retention_days ?? ''));
            set(general, 'trusted_proxies', (current.trusted_proxies || []).join('\n'));
            px.saved(general);
        }
        if (!defaults.dataset.dirty) {
            set(defaults, 'default_action', String(current.default_action || '404'));
            set(defaults, 'default_html', current.default_html || '');
            set(defaults, 'default_redirect', current.default_redirect || '');
            px.saved(defaults);
        }
        layoutDefault();
    }

    // layoutDefault: the field of the chosen answer; hidden fields are disabled (not checked, not sent)
    function layoutDefault() {
        const action = defaults.elements.default_action.value;
        $$('[data-default-only]', defaults).forEach((el) => {
            const on = el.dataset.defaultOnly === action;
            el.hidden = !on;
            $$('input, textarea', el).forEach((c) => { c.disabled = !on; });
        });
        $('[data-default-hint]', defaults).textContent = action === 'drop' ? DEFAULT_HINTS.drop : DEFAULT_HINTS.other;
    }
    defaults.addEventListener('change', layoutDefault);

    async function put(form, changes, notice) {
        const v = await px.api('/api/settings', { method: 'PUT', body: { ...current, ...changes } });
        px.saved(form);
        applyConfig(v);
        px.toast('success', notice);
    }
    px.submit(general, () => {
        const f = general.elements;
        return put(general, {
            acme_email: f.acme_email.value.trim(),
            retention_days: parseInt(f.retention_days.value, 10) || 0,
            trusted_proxies: lines(f.trusted_proxies.value),
        }, 'Einstellungen gespeichert.');
    }, GENERAL_ERRORS);
    px.submit(defaults, () => {
        const f = defaults.elements;
        return put(defaults, {
            default_action: f.default_action.value,
            default_html: f.default_html.value,
            default_redirect: f.default_redirect.value.trim(),
        }, 'Standardseite gespeichert und in Caddy übernommen.');
    }, DEFAULT_ERRORS);

    // ------------------------------------------------------------------ password

    px.submit(password, async () => {
        const f = password.elements;
        await px.api('/api/password', { method: 'POST', body: { current: f.current.value, new: f.new.value } });
        password.reset();
        px.saved(password);
        $('[data-must-change]', password)?.remove();
        px.toast('success', 'Passwort geändert.');
    }, PASSWORD_ERRORS);

    // ------------------------------------------------------------------ notifications

    // secret: a stored token or password (site/bausteine/formulare.html → Gespeichertes Passwort);
    // without a stored value a plain field
    function secret(name, id, isSet, placeholder) {
        const field = html`<div class="pk-inputwrap"><input class="pk-input" id="${id}" name="${name}" type="password" autocomplete="new-password" spellcheck="false" placeholder="${placeholder}"${isSet ? px.raw(' disabled') : ''}><button type="button" class="pk-iconbtn" data-pk-password aria-pressed="false" aria-label="Eingabe anzeigen">${icon('eye')}</button></div>`;
        if (!isSet) return field;
        return html`<div class="pk-secret" data-state="set">
            <div class="pk-secret__set"><span class="pk-tag pk-tag--green">${icon('check')} gesetzt</span><button type="button" class="pk-link" data-pk-secret="edit">Ändern</button><button type="button" class="pk-link pk-link--red" data-pk-secret="cleared">Entfernen</button></div>
            <div class="pk-secret__edit">${field}<button type="button" class="pk-link" data-pk-secret="set">Gespeicherten Wert behalten</button></div>
            <div class="pk-secret__cleared"><input type="hidden" name="${name + '_clear'}" value="1" disabled><span>Wird beim Speichern entfernt.</span><button type="button" class="pk-link" data-pk-secret="set">Rückgängig</button></div>
        </div>`;
    }

    function channelStatus(s) {
        s = s || {};
        if (s.last_error) return px.state('red', 'Letzter Versand fehlgeschlagen: ' + s.last_error);
        if (s.last_ok) return px.state('green', 'Zuletzt versendet: ' + px.stamp(s.last_ok));
        return html`<span class="pk-muted">Noch keine Nachricht wegen eines Ausfalls versendet.</span>`;
    }

    function fillNotify(v) {
        const t = v.telegram || {};
        const m = v.email || {};
        if (!notify.dataset.dirty) {
            set(notify, 'tg_enabled', t.enabled);
            set(notify, 'tg_chat_id', t.chat_id || '');
            px.fill($('[data-secret="tg_token"]', notify), secret('tg_token', 'n-tg-token', t.token_set, '123456:ABC…'));
            set(notify, 'mail_enabled', m.enabled);
            set(notify, 'mail_host', m.host || '');
            set(notify, 'mail_security', m.security || 'starttls');
            set(notify, 'mail_port', m.port ? String(m.port) : '');
            set(notify, 'mail_username', m.username || '');
            set(notify, 'mail_from', m.from || '');
            set(notify, 'mail_to', m.to || '');
            px.fill($('[data-secret="mail_password"]', notify), secret('mail_password', 'n-mail-pass', m.password_set, ''));
            px.saved(notify);
        }
        px.fill($('[data-channel-status="telegram"]', notify), channelStatus(v.telegram_status));
        px.fill($('[data-channel-status="email"]', notify), channelStatus(v.email_status));
    }

    // the value of a secret: a new one, cleared, or nothing (keeps the stored one)
    function secretValue(name) {
        const clear = notify.elements[name + '_clear'];
        if (clear && !clear.disabled) return { clear: true };
        const input = notify.elements[name];
        return input && !input.disabled ? { value: input.value } : {};
    }

    function payload() {
        const f = notify.elements;
        const token = secretValue('tg_token');
        const tg = { enabled: f.tg_enabled.checked, chat_id: f.tg_chat_id.value.trim(), token: '' };
        if (token.clear) tg.clear_token = true;
        else if (token.value !== undefined) tg.token = token.value.trim();
        const pass = secretValue('mail_password');
        const email = {
            enabled: f.mail_enabled.checked, host: f.mail_host.value.trim(), port: parseInt(f.mail_port.value, 10) || 0, security: f.mail_security.value,
            username: f.mail_username.value.trim(), password: '', from: f.mail_from.value.trim(), to: f.mail_to.value.trim(),
        };
        if (pass.clear) email.clear_password = true;
        else if (pass.value !== undefined) email.password = pass.value;
        return { telegram: tg, email };
    }

    async function putNotify() {
        const v = await px.api('/api/notifications', { method: 'PUT', body: payload() });
        px.saved(notify);
        fillNotify(v);
    }

    px.submit(notify, async () => {
        await putNotify();
        px.toast('success', 'Benachrichtigungen gespeichert.');
    }, NOTIFY_ERRORS);

    // test: save, then send a test message over the channel
    async function test(button) {
        const channel = button.dataset.test;
        const result = $(`[data-test-result="${channel}"]`, notify);
        const show = (text, error) => {
            result.textContent = text;
            result.className = error ? 'pk-error' : 'pk-help';
        };
        await px.busy(button, async () => {
            show('Wird gesendet …', false);
            try {
                await putNotify();
                await px.api('/api/notifications/test', { method: 'POST', body: { channel } });
                show(channel === 'telegram' ? 'Gesendet. Prüfe jetzt Telegram.' : 'Gesendet. Prüfe jetzt dein Postfach, auch den Spam-Ordner.', false);
            } catch (e) {
                if (e.status === 401) return;
                show(e.message, true);
                px.fail(e, notify, NOTIFY_ERRORS);
            }
        });
    }

    // findChats: the chats that wrote to the bot; one is taken at once, several are offered
    async function findChats(button) {
        const msg = $('[data-chats-msg]', notify);
        const box = $('[data-chats]', notify);
        const say = (text, error) => {
            msg.hidden = false;
            msg.textContent = text;
            msg.className = error ? 'pk-error' : 'pk-help';
        };
        box.hidden = true;
        await px.busy(button, async () => {
            say('Wird gesucht …', false);
            try {
                const token = secretValue('tg_token');
                const chats = await px.api('/api/notifications/telegram/chats', { method: 'POST', body: { token: token.clear ? '' : String(token.value || '').trim() } });
                if (!chats || !chats.length) {
                    say('Noch keine Nachricht gefunden. Schreibe deinem Bot in Telegram etwas und versuche es erneut.', false);
                    return;
                }
                if (chats.length === 1) {
                    set(notify, 'tg_chat_id', String(chats[0].id));
                    notify.dataset.dirty = '1';
                    say('Gefunden: ' + (chats[0].title || 'Chat') + ' (' + chats[0].id + ')', false);
                    return;
                }
                say('Bitte wählen:', false);
                box.hidden = false;
                px.fill(box, chats.map((c) => html`<button type="button" class="pk-btn pk-btn--plain pk-btn--small" aria-pressed="${String(notify.elements.tg_chat_id.value === String(c.id))}" data-chat="${c.id}">${(c.title || 'Chat') + ' (' + c.id + ')'}</button>`));
            } catch (e) {
                if (e.status === 401) return;
                say(e.message, true);
            }
        });
    }

    notify.addEventListener('click', (e) => {
        let el;
        if ((el = e.target.closest('[data-test]'))) test(el);
        else if ((el = e.target.closest('[data-find-chats]'))) findChats(el);
        else if ((el = e.target.closest('[data-chat]'))) {
            set(notify, 'tg_chat_id', el.dataset.chat);
            notify.dataset.dirty = '1';
            $$('[data-chat]', notify).forEach((b) => b.setAttribute('aria-pressed', String(b === el)));
        } else if (e.target.closest('[data-secret="tg_token"] [data-pk-secret="cleared"]')) {
            // without a token Telegram cannot stay on
            set(notify, 'tg_enabled', false);
        }
    });
    // a changed encryption takes the port along while it is still one of the standard ports
    notify.elements.mail_security.addEventListener('change', () => {
        const port = notify.elements.mail_port;
        if (port.value === '' || Object.values(MAIL_PORTS).includes(port.value)) set(notify, 'mail_port', MAIL_PORTS[notify.elements.mail_security.value]);
    });

    // ------------------------------------------------------------------ system

    function renderSystem(s) {
        $('[data-section="system"] [data-loading]').hidden = true;
        $('[data-system]').hidden = !s;
        $('[data-system-none]').hidden = !!s;
        if (!s) return;
        px.fill($('[data-system]'), html`
            <div><dt>Caddy</dt><dd>${s.caddy_ok ? px.state('green', 'Läuft') : px.state('red', 'Nicht erreichbar')}</dd></div>
            <div><dt>Länder-Erkennung</dt><dd>${s.geoip ? px.state('green', 'Aktiv') : px.state('yellow', 'Datenbank fehlt')}</dd></div>
            <div><dt>Gespeicherte Zugriffe</dt><dd>${px.num(s.rows)}</dd></div>
            <div><dt>Ältester Eintrag</dt><dd>${s.oldest_ts ? px.date(s.oldest_ts) : html`<span class="pk-muted">–</span>`}</dd></div>
            <div><dt>Datenbankgröße</dt><dd>${px.bytes(s.db_bytes)}</dd></div>`);
    }

    load();
})();
