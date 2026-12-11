/*
 * Seite Fehlerseiten wie in Core (app/Modules/Proxy/ErrorPages.php): Seiten, die Caddy selbst zeigt
 * (Ziel ausgefallen, kein Zugriff, nicht gefunden, Sonstiges, Wartung), mit Titel und Text oder
 * eigenem HTML. Die Vorschau öffnet die gespeicherte Seite in einem neuen Tab: Die API schickt sie
 * mit eigener CSP (sandbox) und verbietet das Einbetten, ein Rahmen im Panel ginge nicht.
 */
document.addEventListener('alpine:init', () => {
    const GROUPS = [
        ['unavailable', 'Dienst nicht erreichbar', '502, 503 und 504: Das Ziel ist ausgefallen oder antwortet nicht. Die Seite lädt sich alle 30 Sekunden neu.'],
        ['forbidden', 'Kein Zugriff', '401 und 403: Die Zugriffsliste des Hosts lässt die Adresse nicht zu.'],
        ['not_found', 'Nicht gefunden', '404: 404-Hosts und, wenn als Standardseite „Fehlerseite 404“ gewählt ist, unbekannte Domains.'],
        ['other', 'Sonstige Fehler', 'Alle anderen Fehler, die Caddy selbst erzeugt.'],
        ['maintenance', 'Wartung', 'Für Hosts im Wartungsmodus, auch wenn eigene Fehlerseiten ausgeschaltet sind. Pro Host lässt sich ein eigener Text festlegen.'],
    ];
    const empty = () => Object.fromEntries(GROUPS.map(([k]) => [k, { title: '', text: '', html: '' }]));

    Alpine.data('errorPages', () => ({
        groups: GROUPS,
        htmlHint: 'Schreibe {{code}} für den Fehlercode und {{text}} für den Text. Bis zu 64 KB. Besucher sehen die Seite ohne Einschränkung, Skripte laufen also.',
        enabled: false,
        pages: empty(),
        defaults: {},
        openHtml: {},
        loaded: false,
        loadError: '',
        busy: false,

        async init() {
            try {
                const d = await pk95.api('/api/error-pages');
                this.defaults = d.defaults || {};
                this.apply(d.config || {});
                this.loaded = true;
            } catch (err) {
                if (err.status !== 401) this.loadError = err.message;
            }
        },

        apply(config) {
            this.enabled = !!config.enabled;
            const pages = empty();
            GROUPS.forEach(([k]) => {
                const p = (config.pages || {})[k] || {};
                pages[k] = { title: String(p.title || ''), text: String(p.text || ''), html: String(p.html || '') };
                // Eigenes HTML: der Bereich steht offen, wie in Core beim Laden.
                if (this.openHtml[k] === undefined || pages[k].html !== '') this.openHtml[k] = pages[k].html !== '';
            });
            this.pages = pages;
        },

        resetGroup(key) {
            const d = this.defaults[key];
            if (d) this.pages[key] = { title: d.title, text: d.text, html: '' };
        },

        async save() {
            const pages = {};
            GROUPS.forEach(([k]) => {
                const p = this.pages[k] || {};
                pages[k] = { title: String(p.title || ''), text: String(p.text || ''), html: String(p.html || '') };
            });
            this.busy = true;
            try {
                this.apply(await pk95.api('/api/error-pages', { method: 'PUT', body: { enabled: !!this.enabled, pages } }));
                pk95.notice('success', 'Gespeichert und in Caddy übernommen.');
            } catch (err) {
                pf.fail(err);
            } finally {
                this.busy = false;
            }
        },
    }));
});
