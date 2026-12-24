/*
 * Fehlerseiten (Core: error_pages.templ; API /api/error-pages): the pages Caddy itself shows to the
 * visitors of the hosts, each with title and text or an own HTML page. The preview opens the saved
 * page in a new tab: the API sends it with its own CSP (sandbox) and forbids framing it, so it cannot
 * stand inside the panel. What the user writes is sent back exactly as typed.
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);

    const GROUPS = ['unavailable', 'forbidden', 'not_found', 'other', 'maintenance'];
    const PARTS = ['title', 'text', 'html'];

    const form = $('[data-error-pages]');
    const groups = $('[data-error-groups]');
    const save = $('[data-save]', form);
    let defaults = {};
    let loaded = false;

    const field = (key, part) => form.elements.namedItem(key + '.' + part);
    const set = (control, value) => {
        if (control.type === 'checkbox') control.checked = !!value;
        else control.value = value ?? '';
        control.dispatchEvent(new Event('pk-sync'));
    };
    const show = () => { groups.hidden = !form.elements.enabled.checked; };

    // apply: the saved state into the form; a page with own HTML shows that part open (as Core on loading)
    function apply(config) {
        set(form.elements.enabled, config.enabled);
        GROUPS.forEach((key) => {
            const p = (config.pages || {})[key] || {};
            PARTS.forEach((part) => set(field(key, part), String(p[part] || '')));
            if (String(p.html || '') !== '') $(`[data-error-group="${key}"] [data-error-html]`, form).open = true;
        });
        show();
        px.saved(form);
    }

    async function load() {
        try {
            const d = await px.api('/api/error-pages');
            defaults = d.defaults || {};
            apply(d.config || {});
            loaded = true;
            px.loaded();
            form.elements.enabled.disabled = false;
            save.disabled = false;
            $('[data-error-loading]').hidden = true;
        } catch (e) {
            px.loadFailed(e.message);
            $('[data-error-loading]').hidden = true;
        }
    }

    form.elements.enabled.addEventListener('change', show);

    // Zurücksetzen: the standard title and text of the group, no own HTML (saved only with "Speichern")
    form.addEventListener('click', (e) => {
        const button = e.target.closest('[data-error-reset]');
        const d = button && defaults[button.dataset.errorReset];
        if (!d) return;
        const key = button.dataset.errorReset;
        set(field(key, 'title'), d.title);
        set(field(key, 'text'), d.text);
        set(field(key, 'html'), '');
        form.dataset.dirty = '1';
    });

    px.submit(form, async () => {
        if (!loaded) return;
        const pages = {};
        GROUPS.forEach((key) => {
            pages[key] = {};
            PARTS.forEach((part) => { pages[key][part] = String(field(key, part).value); });
        });
        apply(await px.api('/api/error-pages', { method: 'PUT', body: { enabled: form.elements.enabled.checked, pages } }));
        px.toast('success', 'Gespeichert und in Caddy übernommen.');
    });

    load();
})();
