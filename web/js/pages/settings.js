/*
 * Seite Einstellungen wie in Core (app/Modules/Proxy/Settings.php): Standardseite, Allgemein, System.
 * Ohne Core zusätzlich Passwort (Anker #passwort) und Benachrichtigungen per Telegram und E-Mail
 * wie in der früheren Oberfläche. Tokens und Passwörter sind write-only: Der Server meldet nur,
 * ob einer gespeichert ist; ein leeres Feld lässt den gespeicherten Wert unverändert.
 */
document.addEventListener('alpine:init', () => {
    const HINTS = {
        drop: 'Auf Port 80 wird die Verbindung getrennt, auf Port 443 scheitert schon der Verbindungsaufbau. Scanner sehen so möglichst wenig. Anfragen auf Port 443 erscheinen dann nicht in den Zugriffen.',
        other: 'Auf Port 443 zeigt der Browser zuerst eine Zertifikatswarnung, weil es für unbekannte Namen kein gültiges Zertifikat geben kann. Auf Port 80 erscheint die Antwort direkt.',
    };
    const MAIL_PORTS = { starttls: '587', tls: '465', none: '25' };
    const lines = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');
    const secret = (isSet) => ({ set: !!isSet, open: false, cleared: false, value: '' });

    Alpine.data('settings', () => ({
        hints: HINTS,
        loaded: false,
        loadError: '',
        busy: false,

        // Einstellungen, wie der Server sie geliefert hat (PUT schickt sie ganz zurück).
        current: {},
        acmeEmail: '',
        retentionDays: '',
        trustedProxies: '',
        defaultAction: '404',
        defaultHtml: '',
        defaultRedirect: '',
        status: null,

        mustChange: false,
        pwCurrent: '',
        pwNew: '',
        pwBusy: false,

        notifyLoaded: false,
        tg: { enabled: false, chat_id: '' },
        mail: { enabled: false, host: '', port: '587', security: 'starttls', username: '', from: '', to: '' },
        tgToken: secret(false),
        mailPass: secret(false),
        tgStatus: {},
        mailStatus: {},
        tgResult: { text: '', error: false },
        mailResult: { text: '', error: false },
        testing: false,
        chats: [],
        chatsMsg: '',
        chatsMsgError: false,
        chatsBusy: false,

        init() {
            this.mustChange = this.$el.dataset.mustChange === 'true';
            this.load();
        },

        async load() {
            const [settings, status, notify] = await Promise.allSettled([
                pk95.api('/api/settings'), pk95.api('/api/status'), pk95.api('/api/notifications'),
            ]);
            const errors = [settings, notify].filter((r) => r.status === 'rejected' && r.reason.status !== 401);
            this.loadError = errors.length ? errors[0].reason.message : '';
            if (settings.status === 'fulfilled') this.applyConfig(settings.value);
            this.status = status.status === 'fulfilled' ? status.value : null;
            if (notify.status === 'fulfilled') {
                this.fillNotify(notify.value);
                this.notifyLoaded = true;
            }
            this.loaded = true;
            // Der Seitenrahmen verlinkt /settings#passwort; nach dem Laden stimmt die Höhe darüber.
            if (location.hash === '#passwort') this.$nextTick(() => document.getElementById('passwort')?.scrollIntoView());
        },

        applyConfig(v) {
            this.current = v;
            this.acmeEmail = String(v.acme_email || '');
            this.retentionDays = String(v.retention_days ?? '');
            this.trustedProxies = (v.trusted_proxies || []).join('\n');
            this.defaultAction = String(v.default_action || '404');
            this.defaultHtml = String(v.default_html || '');
            this.defaultRedirect = String(v.default_redirect || '');
        },

        async put(changes, notice) {
            this.busy = true;
            try {
                const v = await pk95.api('/api/settings', { method: 'PUT', body: { ...this.current, ...changes } });
                this.applyConfig(v);
                pk95.notice('success', notice);
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },
        saveGeneral() {
            return this.put({
                acme_email: String(this.acmeEmail).trim(),
                retention_days: parseInt(this.retentionDays, 10) || 0,
                trusted_proxies: lines(this.trustedProxies),
            }, 'Einstellungen gespeichert.');
        },
        saveDefault() {
            return this.put({
                default_action: this.defaultAction,
                default_html: this.defaultHtml,
                default_redirect: String(this.defaultRedirect).trim(),
            }, 'Standardseite gespeichert und in Caddy übernommen.');
        },

        async savePassword() {
            if (!this.pwCurrent || !this.pwNew) {
                pk95.notice('error', 'Bitte das aktuelle und das neue Passwort eingeben.');
                return;
            }
            this.pwBusy = true;
            try {
                await pk95.api('/api/password', { method: 'POST', body: { current: this.pwCurrent, new: this.pwNew } });
                this.pwCurrent = '';
                this.pwNew = '';
                this.mustChange = false;
                pk95.notice('success', 'Passwort geändert.');
            } catch (err) {
                pf.fail(err);
            } finally {
                this.pwBusy = false;
            }
        },

        // --- Benachrichtigungen ---------------------------------------------

        fillNotify(v) {
            const t = v.telegram || {};
            const m = v.email || {};
            this.tg = { enabled: !!t.enabled, chat_id: String(t.chat_id || '') };
            this.mail = {
                enabled: !!m.enabled, host: String(m.host || ''), port: String(m.port || ''), security: m.security || 'starttls',
                username: String(m.username || ''), from: String(m.from || ''), to: String(m.to || ''),
            };
            this.tgToken = secret(t.token_set);
            this.mailPass = secret(m.password_set);
            this.tgStatus = v.telegram_status || {};
            this.mailStatus = v.email_status || {};
        },

        payload() {
            const tg = { enabled: !!this.tg.enabled, chat_id: String(this.tg.chat_id).trim(), token: '' };
            if (this.tgToken.cleared) tg.clear_token = true;
            else if (!this.tgToken.set || this.tgToken.open) tg.token = String(this.tgToken.value).trim();
            const m = this.mail;
            const email = {
                enabled: !!m.enabled, host: String(m.host).trim(), port: parseInt(m.port, 10) || 0, security: m.security,
                username: String(m.username).trim(), password: '', from: String(m.from).trim(), to: String(m.to).trim(),
            };
            if (this.mailPass.cleared) email.clear_password = true;
            else if (!this.mailPass.set || this.mailPass.open) email.password = this.mailPass.value;
            return { telegram: tg, email };
        },

        async putNotify() {
            this.fillNotify(await pk95.api('/api/notifications', { method: 'PUT', body: this.payload() }));
        },

        async saveNotify() {
            this.busy = true;
            try {
                await this.putNotify();
                pk95.notice('success', 'Benachrichtigungen gespeichert.');
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },

        async test(channel) {
            const result = channel === 'telegram' ? this.tgResult : this.mailResult;
            result.text = 'Wird gesendet …';
            result.error = false;
            this.testing = true;
            try {
                await this.putNotify();
                await pk95.api('/api/notifications/test', { method: 'POST', body: { channel } });
                result.text = channel === 'telegram' ? 'Gesendet. Prüfe jetzt Telegram.' : 'Gesendet. Prüfe jetzt dein Postfach, auch den Spam-Ordner.';
            } catch (err) {
                if (err.status === 401) return;
                result.text = err.message;
                result.error = true;
            } finally {
                this.testing = false;
            }
        },

        // Ändert jemand die Verschlüsselung, folgt der Port, solange er noch auf einem Standardwert steht.
        securityChanged() {
            if (Object.values(MAIL_PORTS).includes(String(this.mail.port))) this.mail.port = MAIL_PORTS[this.mail.security];
        },

        async findChats() {
            this.chatsBusy = true;
            this.chats = [];
            this.chatsMsg = 'Wird gesucht …';
            this.chatsMsgError = false;
            try {
                const token = this.tgToken.cleared ? '' : String(this.tgToken.value).trim();
                const chats = await pk95.api('/api/notifications/telegram/chats', { method: 'POST', body: { token } });
                if (!chats || !chats.length) {
                    this.chatsMsg = 'Noch keine Nachricht gefunden. Schreibe deinem Bot in Telegram etwas und versuche es erneut.';
                    return;
                }
                this.chats = chats;
                if (chats.length === 1) {
                    this.tg.chat_id = String(chats[0].id);
                    this.chatsMsg = 'Gefunden: ' + (chats[0].title || 'Chat') + ' (' + chats[0].id + ')';
                } else {
                    this.chatsMsg = 'Bitte wählen:';
                }
            } catch (err) {
                if (err.status === 401) return;
                this.chatsMsg = err.message;
                this.chatsMsgError = true;
            } finally {
                this.chatsBusy = false;
            }
        },
    }));
});
