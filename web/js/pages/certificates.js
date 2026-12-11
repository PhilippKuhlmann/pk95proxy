/*
 * Seite Zertifikate wie in Core (app/Modules/Proxy/Certificates.php): Zertifikate der Hosts,
 * Let's Encrypt für andere Anwendungen (Herunterladen) und hochgeladene eigene Zertifikate.
 * Alle 30 s neu. Der private Schlüssel eigener Zertifikate geht nur hin, nie zurück.
 */
document.addEventListener('alpine:init', () => {
    const KINDS = { proxy: 'Reverse Proxy', redirect: 'Weiterleitung', dead: '404-Host', status: 'Statusseite' };

    /** Ganze Tage bis notAfter (Unix-Sekunden), negativ nach dem Ablauf (Certificates::daysLeft). */
    const daysLeft = (notAfter) => Math.floor((notAfter - Date.now() / 1000) / 86400);

    Alpine.data('certificates', () => ({
        kinds: KINDS,
        hosts: [],
        custom: [],
        acme: [],
        loaded: false,
        loadError: '',
        busy: false,
        acmeDomain: '',
        acmeNote: '',
        certName: '',
        certPem: '',
        keyPem: '',
        timer: null,

        init() {
            this.load();
            this.timer = setInterval(() => this.load(), 30000);
        },
        destroy() {
            clearInterval(this.timer);
        },

        async load() {
            try {
                const [d, acme] = await Promise.all([pk95.api('/api/certificates'), pk95.api('/api/acme-certs')]);
                this.hosts = (d && d.hosts) || [];
                this.custom = (d && d.custom) || [];
                this.acme = Array.isArray(acme) ? acme : [];
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            this.loaded = true;
        },

        /** Gültigkeit mit Punkt: rot abgelaufen, gelb innerhalb von warnDays (Certificates::validity). */
        validity(notAfter, warnDays = 14) {
            const days = daysLeft(notAfter);
            const tone = days < 0 ? 'bad' : (days <= warnDays ? 'warn' : 'good');
            return { tone, text: pf.date(notAfter * 1000) + ' (' + (days < 0 ? 'abgelaufen' : pf.plural(days, 'Tag', 'Tage')) + ')' };
        },
        sourceText(x) {
            if (x.source === 'custom') return 'Eigenes: ' + (x.cert_name || '');
            if (x.source === 'local') return 'Lokale CA (nur intern gültig)';
            return 'Automatisch';
        },
        /** Länger als 10 Minuten ohne Zertifikat: vermutlich DNS oder Port 80. */
        waiting(c) {
            return Date.now() - c.created_at > 600000;
        },
        fileURL(c, file) {
            return '/api/acme-certs/' + encodeURIComponent(c.id) + '/' + file;
        },

        /** Der Browser lädt über einen echten Link, damit die Anmeldung per Cookie mitgeht. */
        download(c, file) {
            const a = document.createElement('a');
            a.href = this.fileURL(c, file);
            a.download = c.domain + '.' + file;
            document.body.append(a);
            a.click();
            a.remove();
        },

        askKey(c) {
            const insecure = location.protocol !== 'https:';
            this.$store.confirm.ask({
                title: 'Privaten Schlüssel herunterladen?',
                tone: 'blue',
                button: 'Herunterladen',
                text: 'Wer den Schlüssel hat, kann sich als ' + c.domain + ' ausgeben. Speichere ihn nur dort, wo er gebraucht wird.'
                    + (insecure ? ' Das Panel läuft über HTTP: Der Schlüssel geht unverschlüsselt durch dein Netz. Lade ihn nur aus einem Netz herunter, dem du vertraust, nicht über öffentliches WLAN.' : ''),
                ok: () => this.download(c, 'privkey.pem'),
            });
        },

        askAcme() {
            const domain = String(this.acmeDomain).trim();
            if (!domain) return;
            this.$store.confirm.ask({
                title: 'Zertifikat holen?',
                tone: 'blue',
                button: 'Zertifikat holen',
                text: "Let's Encrypt stellt das Zertifikat für " + domain + ' sofort aus. Bitte prüfe die Schreibweise: Der Name steht danach dauerhaft in den öffentlichen Zertifikatslogs, auch wenn du den Eintrag später löschst.',
                ok: () => this.createAcme(domain),
            });
        },

        async createAcme(domain) {
            this.busy = true;
            try {
                const c = await pk95.api('/api/acme-certs', { method: 'POST', body: { domain, note: String(this.acmeNote) } });
                pk95.notice('success', 'Zertifikat für ' + c.domain + ' wird geholt.');
                this.acmeDomain = '';
                this.acmeNote = '';
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },

        removeAcme(c) {
            this.$store.confirm.ask({
                title: 'Eintrag löschen?',
                button: 'Löschen',
                text: 'Die Dateien für ' + c.domain + ' verschwinden hier, und Caddy erneuert das Zertifikat nicht mehr, außer ein Host nutzt dieselbe Domain. Anwendungen, die es schon nutzen, laufen damit bis zum Ablauf weiter.',
                ok: async () => {
                    try {
                        await pk95.api('/api/acme-certs/' + encodeURIComponent(c.id), { method: 'DELETE' });
                        pk95.notice('success', 'Gelöscht.');
                        await this.load();
                    } catch (err) {
                        pf.fail(err);
                    }
                },
            });
        },

        /** Datei in ein Feld laden; der Inhalt bleibt im Browser, bis "Hochladen" ihn schickt. */
        loadFile(event, prop) {
            const f = event.target.files && event.target.files[0];
            if (f) f.text().then((t) => { this[prop] = t; });
        },

        async upload() {
            this.busy = true;
            try {
                const c = await pk95.api('/api/certificates', {
                    method: 'POST',
                    body: { name: String(this.certName), certificate: String(this.certPem), key: String(this.keyPem) },
                });
                pk95.notice('success', c.name + ' ist aktiv.');
                // Der Schlüssel bleibt nicht im Formular stehen.
                this.certName = '';
                this.certPem = '';
                this.keyPem = '';
                document.querySelectorAll('input[type="file"]').forEach((i) => { i.value = ''; });
                await this.load();
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },

        removeCert(c) {
            this.$store.confirm.ask({
                title: 'Zertifikat löschen?',
                button: 'Löschen',
                text: c.name + ' wird entfernt. Für öffentliche Domains holt Caddy dann automatisch ein Zertifikat, das dauert einen Moment.',
                ok: async () => {
                    try {
                        await pk95.api('/api/certificates/' + encodeURIComponent(c.id), { method: 'DELETE' });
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
