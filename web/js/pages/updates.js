/*
 * Seite Wartung wie in Core (app/Modules/Proxy/Maintenance.php): Komponenten, Schwachstellen des
 * Panels, Verlauf der Läufe. Ohne Core zusätzlich wie in der früheren Oberfläche: Pakete, Caddy und
 * Panel aktualisieren und die automatischen Updates einstellen. Neu geladen wird alle 30 s, während
 * ein Auftrag läuft alle 3 s.
 */
document.addEventListener('alpine:init', () => {
    const ACTIONS = {
        check: 'Prüfung', security: 'Sicherheitsupdates', all: 'Alle Updates', caddy: 'Caddy',
        panel: 'PK95 Proxy', geoip: 'Länder-Datenbank', firewall: 'Ländersperre',
    };
    const APPLY_TEXTS = {
        security: (n) => pf.plural(n, 'Sicherheitsupdate wird', 'Sicherheitsupdates werden') + ' installiert. Dienste können dabei kurz neu starten.',
        all: (n) => pf.plural(n, 'Update wird', 'Updates werden') + ' installiert. Caddy und andere Dienste können dabei kurz neu starten, bestehende Verbindungen brechen dann ab.',
        caddy: () => 'Caddy startet dabei kurz neu, bestehende Verbindungen brechen ab. Startet die neue Version nicht, wird die alte wiederhergestellt.',
        panel: () => 'Das Panel wird mit der neuesten Go-Version und aktuellen Bibliotheken neu gebaut. Das dauert etwa eine Minute und erzeugt kurz hohe Last. Der Proxy läuft dabei weiter, nur diese Oberfläche ist kurz weg.',
    };
    const FAST = 3000;
    const SLOW = 30000;

    Alpine.data('updates', () => ({
        d: null,
        loadError: '',
        busy: false,
        policy: { os: 'security', caddy: true, panel: true },
        policyLoaded: false,
        policyBusy: false,
        timer: null,
        lastLoad: 0,

        init() {
            this.load();
            // Ein Takt von 3 s; ohne laufenden Auftrag wird nur alle 30 s geladen (wire:poll in Core).
            this.timer = setInterval(() => {
                if (this.busy || Date.now() - this.lastLoad >= SLOW) this.load();
            }, FAST);
        },
        destroy() {
            clearInterval(this.timer);
        },

        get agent() {
            return this.d ? this.d.agent : null;
        },

        async load() {
            this.lastLoad = Date.now();
            const wasBusy = this.busy;
            try {
                const d = await pk95.api('/api/updates');
                this.d = d;
                this.busy = !!((d.agent && d.agent.running) || d.queued);
                this.loadError = '';
                // Die Automatik nur beim ersten Laden übernehmen, damit das Neuladen keine Eingabe überschreibt.
                if (!this.policyLoaded && d.policy) {
                    this.policy = { os: d.policy.os, caddy: !!d.policy.caddy, panel: !!d.policy.panel };
                    this.policyLoaded = true;
                }
                if (wasBusy && !this.busy) this.finished();
            } catch (err) {
                // Beim Neubau startet das Panel neu, dann einfach weiter versuchen.
                if (err.status !== 401 && !wasBusy) this.loadError = err.message;
            }
        },

        // Meldung, wenn ein Auftrag fertig ist: Ergebnis des neuesten Laufs.
        finished() {
            const r = this.runs()[0];
            if (r && !r.ok) pk95.notice('error', this.actionLabel(r.action) + ' fehlgeschlagen.');
            else pk95.notice('success', r ? this.actionLabel(r.action) + ' erledigt.' : 'Fertig.');
        },

        actionLabel(a) {
            return ACTIONS[a] || a;
        },
        busyText() {
            const running = this.agent && this.agent.running;
            return running ? this.actionLabel(running) + ' läuft …' : 'Auftrag wartet auf den Update-Dienst …';
        },

        components() {
            return (this.agent && this.agent.components) || [];
        },
        upgrades() {
            return (this.agent && this.agent.upgrades) || [];
        },
        sortedUpgrades() {
            return [...this.upgrades()].sort((x, y) => (y.security - x.security) || x.package.localeCompare(y.package));
        },
        securityCount() {
            return this.upgrades().filter((u) => u.security).length;
        },
        runs() {
            return (this.agent && this.agent.runs) || [];
        },
        // Schwachstellen je Binary: pk95proxy (Panel, auch ohne Feld in älteren Berichten) oder caddy.
        vulns(component = 'pk95proxy') {
            const all = (this.d && this.d.vulns && this.d.vulns.vulns) || [];
            return all.filter((x) => (x.component || 'pk95proxy') === component);
        },

        vulnTone(component = 'pk95proxy') {
            const v = (this.d && this.d.vulns) || {};
            const error = component === 'caddy' ? v.caddy_error : v.error;
            if (error) return 'warn';
            if (this.vulns(component).length) return 'bad';
            if (component === 'caddy' && !v.caddy_checked) return 'warn';
            return v.checked_at ? 'good' : 'warn';
        },
        vulnText(component = 'pk95proxy') {
            const v = (this.d && this.d.vulns) || {};
            const error = component === 'caddy' ? v.caddy_error : v.error;
            if (error) return error;
            if (!v.checked_at || (component === 'caddy' && !v.caddy_checked)) return 'Schwachstellenprüfung steht noch aus';
            const n = this.vulns(component).length;
            if (n) return pf.plural(n, 'bekannte Schwachstelle', 'bekannte Schwachstellen') + ' laut OSV';
            return 'Keine bekannten Schwachstellen laut OSV (' + pf.stamp(v.checked_at) + ')';
        },

        summaryTone() {
            if (this.securityCount()) return 'bad';
            return this.upgrades().length ? 'warn' : 'good';
        },
        summaryText() {
            const sec = this.securityCount();
            const other = this.upgrades().length - sec;
            const parts = [];
            if (sec) parts.push(pf.plural(sec, 'Sicherheitsupdate', 'Sicherheitsupdates'));
            if (other) parts.push(pf.plural(other, 'weiteres Update', 'weitere Updates'));
            return parts.length ? parts.join(', ') + ' verfügbar' : 'Alle Pakete sind aktuell';
        },

        runResult(r) {
            if (!r.ok) return 'Fehlgeschlagen';
            const n = (r.changes || []).length;
            return n ? pf.plural(n, 'Paket', 'Pakete') : 'Erledigt';
        },

        async request(action) {
            try {
                await pk95.api('/api/updates/request', { method: 'POST', body: { action } });
                pk95.notice('success', this.actionLabel(action) + ' angestoßen.');
                this.busy = true;
                await this.load();
            } catch (err) {
                pf.fail(err);
            }
        },

        askApply(action, count) {
            this.$store.confirm.ask({
                title: this.actionLabel(action) + ' installieren?',
                text: APPLY_TEXTS[action](count),
                button: 'Installieren',
                tone: 'blue',
                ok: () => this.request(action),
            });
        },
        askGeoip() {
            this.$store.confirm.ask({
                title: 'Länder-Datenbank aktualisieren?',
                text: 'Die aktuelle Länder-Datenbank wird geladen, das Panel startet dafür kurz neu.',
                button: 'Aktualisieren',
                tone: 'blue',
                ok: () => this.request('geoip'),
            });
        },

        async savePolicy() {
            this.policyBusy = true;
            try {
                const p = await pk95.api('/api/updates/policy', { method: 'PUT', body: { os: this.policy.os, caddy: !!this.policy.caddy, panel: !!this.policy.panel } });
                this.policy = { os: p.os, caddy: !!p.caddy, panel: !!p.panel };
                pk95.notice('success', 'Automatische Updates gespeichert.');
            } catch (err) {
                pf.fail(err);
            } finally {
                this.policyBusy = false;
            }
        },
    }));
});
