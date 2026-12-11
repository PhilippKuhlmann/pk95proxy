/*
 * Seite Zugriffslisten wie in Core (app/Modules/Proxy/AccessLists.php): Listen mit Benutzern und
 * IP-Regeln, dazu die eingebaute Liste „Intern“ mit den internen Netzen. Passwörter sind
 * write-only: Das Panel schickt sie nie zurück, ein leeres Feld lässt das bisherige unverändert.
 */
document.addEventListener('alpine:init', () => {
    const MODES = { all: 'Beides nötig', any: 'Eine Bedingung genügt' };
    const HOURS = [['1', '1 Stunde'], ['12', '12 Stunden'], ['24', '1 Tag'], ['168', '7 Tage'], ['720', '30 Tage']];
    const lines = (text) => String(text || '').split(/\r\n|\r|\n|,/).map((v) => v.trim()).filter((v) => v !== '');
    let seq = 0;
    const user = (username, isNew) => ({ key: ++seq, username, password: '', new: isNew });

    Alpine.data('accessLists', () => ({
        modes: MODES,
        lists: [],
        loaded: false,
        loadError: '',
        open: false,
        editing: null,
        internal: false,
        busy: false,
        form: {},

        init() {
            this.load();
        },

        async load() {
            try {
                const d = await pk95.api('/api/access-lists');
                this.lists = Array.isArray(d) ? d : [];
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            this.loaded = true;
        },

        /** Die festen Dauern, dazu ein anderer gespeicherter Wert. */
        hourOptions() {
            const h = String(this.form.session_hours || '12');
            return HOURS.some(([v]) => v === h) ? HOURS : [...HOURS, [h, h + ' Stunden']];
        },

        create() {
            this.form = { name: '', title: '', mode: 'all', allow: '', deny: '', session_hours: '12', users: [] };
            this.internal = false;
            this.editing = 'new';
            this.open = true;
        },
        edit(l) {
            this.form = {
                name: l.name, title: String(l.title || ''), mode: l.mode || 'all',
                allow: (l.allow || []).join('\n'), deny: (l.deny || []).join('\n'),
                session_hours: String(l.session_hours || 12),
                users: (l.users || []).map((u) => user(u.username, false)),
            };
            this.internal = !!l.is_internal;
            this.editing = l.id;
            this.open = true;
        },
        addUser() {
            this.form.users.push(user('', true));
        },
        removeUser(i) {
            this.form.users.splice(i, 1);
        },

        async save() {
            const f = this.form;
            const users = (f.users || [])
                .map((u) => ({ username: String(u.username || '').trim(), password: String(u.password || '') }))
                .filter((u) => u.username !== '' || u.password !== '');
            const body = {
                name: String(f.name || ''), title: String(f.title || ''), mode: f.mode === 'any' ? 'any' : 'all',
                allow: lines(f.allow), deny: lines(f.deny), session_hours: parseInt(f.session_hours, 10) || 0,
                users, used_by: [],
            };
            this.busy = true;
            try {
                if (this.editing === 'new') await pk95.api('/api/access-lists', { method: 'POST', body });
                else await pk95.api('/api/access-lists/' + this.editing, { method: 'PUT', body });
                pk95.notice('success', 'Gespeichert.');
                this.open = false;
                this.editing = null;
                this.form = {};
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },

        remove(l) {
            this.$store.confirm.ask({
                title: 'Liste löschen?',
                text: l.name + ' wird gelöscht.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/access-lists/' + l.id, { method: 'DELETE' });
                        pk95.notice('success', 'Gelöscht.');
                        await this.load();
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },
    }));
});
