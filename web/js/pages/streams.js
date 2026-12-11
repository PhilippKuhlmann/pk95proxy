/*
 * Seite Streams wie in Core (app/Modules/Proxy/Streams.php): Liste mit Zählern, alle 5 s neu,
 * Formular-Dialog zum Anlegen und Bearbeiten, Schalter und Löschen mit Rückfrage.
 */
document.addEventListener('alpine:init', () => {
    const PROTOS = { tcp: 'TCP', udp: 'UDP', both: 'TCP und UDP' };
    const ACCESS = {
        internal: 'Nur intern: aus deinen internen Netzen',
        public: 'Öffentlich: aus dem Internet erreichbar',
        custom: 'Eigene IP-Bereiche',
    };
    const ACCESS_HINTS = {
        internal: 'Verbindungen von anderswo werden sofort getrennt.',
        public: 'Der Dienst steht ohne Anmeldung durch das Panel im Internet. Das Ziel muss sich selbst absichern.',
        custom: 'Verbindungen von anderswo werden sofort getrennt.',
    };
    const FIELDS = ['name', 'protocol', 'listen_port', 'target_host', 'target_port', 'access_mode', 'ip_allow', 'enabled', 'notes'];
    const lines = (text) => String(text || '').split(/[\n,]+/).map((v) => v.trim()).filter((v) => v !== '');

    Alpine.data('streams', () => ({
        protos: PROTOS,
        access: ACCESS,
        accessHints: ACCESS_HINTS,
        streams: [],
        recent: [],
        serviceOk: true,
        loaded: false,
        loadError: '',
        open: false,
        editing: null,
        busy: false,
        form: {},
        timer: null,

        init() {
            this.load();
            this.timer = setInterval(() => this.load(), 5000);
        },
        destroy() {
            clearInterval(this.timer);
        },

        async load() {
            try {
                const d = await pk95.api('/api/streams');
                this.streams = d.streams || [];
                this.recent = (d.recent || []).slice(0, 30);
                this.serviceOk = !!d.service_ok;
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            this.loaded = true;
        },

        st(x) {
            return x.status || {};
        },
        statusError(x) {
            const s = this.st(x);
            return s.tcp_error || s.udp_error || '';
        },
        target(x) {
            const host = String(x.target_host).includes(':') ? '[' + x.target_host + ']' : x.target_host;
            return host + ':' + x.target_port;
        },
        accessText(x) {
            if (x.access_mode === 'internal') return 'Nur intern';
            if (x.access_mode === 'custom') return (x.ip_allow || []).join(', ');
            return 'Öffentlich';
        },

        create() {
            this.form = { name: '', protocol: 'tcp', listen_port: '', target_host: '', target_port: '',
                access_mode: 'internal', ip_allow: '', enabled: true, notes: '' };
            this.editing = 'new';
            this.open = true;
        },
        edit(x) {
            this.form = { name: x.name, protocol: x.protocol, listen_port: String(x.listen_port), target_host: x.target_host,
                target_port: String(x.target_port), access_mode: x.access_mode, ip_allow: (x.ip_allow || []).join('\n'),
                enabled: !!x.enabled, notes: x.notes || '' };
            this.editing = x.id;
            this.open = true;
        },

        async save() {
            const f = this.form;
            const body = {
                name: String(f.name), protocol: String(f.protocol), listen_port: parseInt(f.listen_port, 10) || 0,
                target_host: String(f.target_host).trim(), target_port: parseInt(f.target_port, 10) || 0,
                access_mode: String(f.access_mode), ip_allow: f.access_mode === 'custom' ? lines(f.ip_allow) : [],
                enabled: !!f.enabled, notes: String(f.notes),
            };
            this.busy = true;
            try {
                if (this.editing === 'new') await pk95.api('/api/streams', { method: 'POST', body });
                else await pk95.api('/api/streams/' + this.editing, { method: 'PUT', body });
                pk95.notice('success', 'Gespeichert.');
                this.open = false;
                this.editing = null;
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },

        async toggle(x) {
            const body = {};
            FIELDS.forEach((k) => { body[k] = x[k]; });
            body.enabled = !x.enabled;
            try {
                await pk95.api('/api/streams/' + x.id, { method: 'PUT', body });
                pk95.notice('success', x.name + (body.enabled ? ' ist aktiv.' : ' ist deaktiviert.'));
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },

        remove(x) {
            this.$store.confirm.ask({
                title: 'Stream löschen?',
                text: x.name + ' auf Port ' + x.listen_port + ' wird geschlossen, laufende Verbindungen werden getrennt.',
                button: 'Löschen',
                ok: async () => {
                    try {
                        await pk95.api('/api/streams/' + x.id, { method: 'DELETE' });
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
