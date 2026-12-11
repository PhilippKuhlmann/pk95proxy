/*
 * Seite Erreichbarkeit wie in Core (app/Modules/Proxy/Health.php): Ziele der Hosts mit
 * 24-Stunden-Verlauf, Verfügbarkeit und den Ausfällen und Erholungen, alle 20 s neu.
 */
document.addEventListener('alpine:init', () => {
    /** Reihenfolge wie Health::rank: ausgefallen, unsicher, erreichbar/Wartung, unbekannt, deaktiviert. */
    function rank(x) {
        if (!x.enabled) return 4;
        if (x.maintenance) return 2;
        if (!x.known) return 3;
        if (!x.up) return 0;
        return x.fails > 0 ? 1 : 2;
    }

    const first = (x) => (x.domains && x.domains[0]) || '';

    Alpine.data('health', () => ({
        hosts: [],
        events: [],
        now: Date.now(),
        summary: '',
        loaded: false,
        loadError: '',
        timer: null,

        init() {
            this.load();
            this.timer = setInterval(() => this.load(), 20000);
        },
        destroy() {
            clearInterval(this.timer);
        },

        async load() {
            try {
                const d = await pk95.api('/api/health');
                const hosts = (d && d.hosts) || [];
                hosts.sort((a, b) => (rank(a) - rank(b)) || first(a).localeCompare(first(b)));
                // Das nächste Ereignis eines Hosts beendet seinen Ausfall (Liste: neueste zuerst).
                const events = ((d && d.events) || []).map((e) => ({ ...e }));
                const start = {};
                for (let i = events.length - 1; i >= 0; i--) {
                    const e = events[i];
                    if (!e.up) start[e.host_id] = e.ts;
                    else if (start[e.host_id] !== undefined) {
                        e.lasted = e.ts - start[e.host_id];
                        delete start[e.host_id];
                    }
                }
                this.now = (d && d.now) || Date.now();
                this.hosts = hosts;
                this.events = events;
                this.summary = this.summarize(hosts);
                this.loadError = '';
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
            this.loaded = true;
        },

        summarize(hosts) {
            const active = hosts.filter((x) => x.enabled);
            if (!active.length) return '';
            const down = active.filter((x) => x.known && !x.up).length;
            const open = active.filter((x) => !x.known || (x.up && x.fails > 0)).length;
            const parts = [];
            if (down) parts.push(down + ' von ' + active.length + ' Hosts ausgefallen');
            if (open) parts.push(open + ' ' + (open === 1 ? 'wird' : 'werden') + ' gerade geprüft');
            return parts.length ? parts.join(', ') + '.' : 'Alle ' + active.length + ' Hosts erreichbar. Prüfung jede Minute.';
        },

        /** Ton, Text und Zusatz wie Health::label. */
        label(x) {
            if (!x.enabled) return { tone: 'none', text: 'Deaktiviert', sub: '' };
            if (x.maintenance) return { tone: 'maint', text: 'Wartung', sub: 'Keine Prüfung während der Wartung' };
            if (!x.known) return { tone: 'warn', text: 'Wird geprüft', sub: '' };
            if (!x.up) return { tone: 'bad', text: 'Ausgefallen', sub: (x.error || 'Fehler') + ', seit ' + pf.duration(this.now - x.since) };
            if (x.fails > 0) return { tone: 'warn', text: 'Unsicher', sub: (x.error || 'Fehler') + ', wird nachgeprüft' };
            return { tone: 'good', text: 'Erreichbar', sub: 'HTTP ' + x.status + ', ' + pf.ms(x.latency_ms) };
        },

        logUrl(domain) {
            return '/log' + pf.query({ host: domain });
        },

        cell(b) {
            if (b.total <= 0) return 'bg-gray-200 dark:bg-gray-700';
            if (b.ok === b.total) return 'bg-green-500';
            return b.ok === 0 ? 'bg-rose-500' : 'bg-amber-500';
        },
        cellTip(b) {
            const failed = b.total - b.ok;
            const text = b.total <= 0 ? 'keine Messung'
                : (failed === 0 ? 'alle ' + b.total + ' Prüfungen ok' : failed + ' von ' + b.total + ' Prüfungen fehlgeschlagen');
            return pf.time(b.ts) + ' Uhr: ' + text;
        },
        timelineLabel(x) {
            const t = x.timeline || [];
            const measured = t.filter((b) => b.total > 0).length;
            const bad = t.filter((b) => b.total > 0 && b.ok < b.total).length;
            return measured ? 'Letzte 24 Stunden: ' + bad + ' von ' + measured + ' Abschnitten mit Fehlern' : 'Noch keine Messwerte';
        },
    }));
});
