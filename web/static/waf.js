/*
 * PK95 Proxy: the six settings of the web firewall a host can take over from the central ones
 * (Core: Waf::tuningForm, Waf::payload). Used by the host dialog (pages/hosts.js) and the central
 * settings of the page Web-Firewall. The markup is partials/waf-tuning.html; window.pxWaf:
 *
 *   pxWaf.tuningForm(w, defaults)        API values → form values (texts)
 *   pxWaf.tuningPayload(f, defaults)     form values → API body (limits only with defaults)
 *   pxWaf.setup(root, { groups })        builds the lists of the partial (groups, methods, numbers)
 *   pxWaf.fill(root, form, { defaults, suggested, disabled })   form values into the partial
 *   pxWaf.read(root)                     the partial → form values
 *   pxWaf.lock(root, disabled, defaults) disables what is not sent (inherited, limits without defaults)
 */
(() => {
    'use strict';

    const METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE',
        'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH', 'MKCALENDAR', 'ACL'];
    const LIMIT_NUMBERS = [
        ['max_args', 'Parameter je Anfrage', 'Anzahl'],
        ['arg_name_length', 'Länge eines Parameternamens (Zeichen)', 'Zeichen'],
        ['arg_length', 'Länge eines Parameterwerts (Zeichen)', 'Zeichen'],
        ['total_arg_length', 'Länge aller Parameter zusammen (Zeichen)', 'Zeichen'],
        ['max_file_size_kb', 'Größe einer hochgeladenen Datei (KB)', 'KB'],
        ['combined_file_sizes_kb', 'Größe aller Dateien einer Anfrage (KB)', 'KB'],
    ];
    const PARANOIA = [['1', 'Stufe 1: Standard, kaum Fehlalarme'], ['2', 'Stufe 2: streng, gelegentlich Fehlalarme'],
        ['3', 'Stufe 3: sehr streng, Ausnahmen nötig'], ['4', 'Stufe 4: maximal, viele Fehlalarme']];
    const GROUP_KINDS = [['technology', 'Technik'], ['attack', 'Angriffsart']];
    const DEFAULTS = { paranoia: 1, anomaly_threshold: 5, body_limit_kb: 1024 };

    const strs = (a) => (Array.isArray(a) ? a.map(String) : []);
    const intOr = (v) => (/^\d+$/.test(String(v ?? '').trim()) ? parseInt(String(v).trim(), 10) : String(v ?? '').trim());
    const sameSet = (a, b) => Array.isArray(b) && a.every((x) => b.includes(x)) && b.every((x) => a.includes(x));

    function tuningForm(w, defaults) {
        w = Object.assign({}, DEFAULTS, w || {});
        defaults = defaults || {};
        const limits = w.limits || {};
        const list = (k) => strs(limits[k] ?? defaults[k] ?? []);
        const form = {
            paranoia: String(w.paranoia), anomaly_threshold: String(w.anomaly_threshold), body_limit_kb: String(w.body_limit_kb),
            detection_paranoia: String(w.detection_paranoia ?? w.paranoia), disabled_groups: strs(w.disabled_groups),
            limits: {
                allowed_methods: list('allowed_methods'),
                allowed_content_types: list('allowed_content_types').join('\n'),
                restricted_extensions: list('restricted_extensions').join('\n'),
            },
        };
        LIMIT_NUMBERS.forEach(([k]) => { form.limits[k] = limits[k] !== null && limits[k] !== undefined ? String(limits[k]) : ''; });
        return form;
    }

    // limitsPayload: what equals the CRS standard stays null, so the host follows later changes of it
    function limitsPayload(l, defaults) {
        const methods = METHODS.filter((m) => (l.allowed_methods || []).map((x) => String(x).toUpperCase()).includes(m));
        const types = [...new Set(px.lines(l.allowed_content_types).map((t) => t.split(';')[0].trim().toLowerCase()))];
        const ext = [...new Set(px.lines(String(l.restricted_extensions || '').replace(/[, ]/g, '\n')).map((e) => '.' + e.toLowerCase().replace(/^\.+/, '')))];
        const out = {
            allowed_methods: sameSet(methods, defaults.allowed_methods) ? null : methods,
            allowed_content_types: !types.length || sameSet(types, defaults.allowed_content_types) ? null : types,
            restricted_extensions: sameSet(ext, defaults.restricted_extensions) ? null : ext,
        };
        LIMIT_NUMBERS.forEach(([k]) => {
            const v = String(l[k] ?? '').trim();
            out[k] = v === '' ? null : (/^\d+$/.test(v) ? parseInt(v, 10) : v);
        });
        return out;
    }

    function tuningPayload(f, defaults) {
        const body = {
            paranoia: intOr(f.paranoia), detection_paranoia: intOr(f.detection_paranoia ?? f.paranoia),
            anomaly_threshold: intOr(f.anomaly_threshold), body_limit_kb: intOr(f.body_limit_kb),
            disabled_groups: strs(f.disabled_groups),
        };
        if (defaults) body.limits = limitsPayload(f.limits || {}, defaults);
        return body;
    }

    // adjusted: how many advanced settings differ from the standard (Waf::adjusted)
    function adjusted(f, defaults) {
        const t = tuningPayload(f, defaults);
        let n = Number(String(t.detection_paranoia) !== String(t.paranoia)) + Number(t.disabled_groups.length > 0)
            + Number(String(t.anomaly_threshold) !== String(DEFAULTS.anomaly_threshold))
            + Number(String(t.body_limit_kb) !== String(DEFAULTS.body_limit_kb));
        if (t.limits) n += Object.values(t.limits).filter((v) => v !== null).length;
        return n;
    }

    // ------------------------------------------------------------------ the partial

    const $ = (sel, root) => root.querySelector(sel);
    const $$ = (sel, root) => [...root.querySelectorAll(sel)];
    const check = (name, value, label, small) => px.html`<label class="pk-check"><input type="checkbox" name="${name}" value="${value}"><span>${label}${small ? px.html`<small>${small}</small>` : ''}</span></label>`;
    const sync = (c) => c.dispatchEvent(new Event('pk-sync'));

    // setup builds what is the same each time: methods and number fields; the groups come from the API.
    function setup(root, { groups = [] } = {}) {
        const id = root.dataset.wafTuning;
        px.fill($('[data-waf-methods]', root), METHODS.map((m) => check('limits.allowed_methods', m, m)));
        px.fill($('[data-waf-numbers]', root), LIMIT_NUMBERS.map(([k, label]) => px.html`<div class="pk-field">
            <label class="pk-label" for="${id}-${k}">${label}</label>
            <input class="pk-input" id="${id}-${k}" name="${'limits.' + k}" type="number" min="1" placeholder="kein Limit">
            <span class="pk-help" data-limit-hint="${k}"></span></div>`));
        groupList(root, groups);
        $('[name="paranoia"]', root).addEventListener('change', () => levels(root, true));
        root.addEventListener('input', () => count(root));
        root.addEventListener('change', () => count(root));
    }

    function groupList(root, groups) {
        $('[data-waf-groups-box]', root).hidden = groups.length === 0;
        px.fill($('[data-waf-groups]', root), GROUP_KINDS.filter(([k]) => groups.some((g) => g.kind === k)).map(([k, label]) => px.html`<div class="pk-stack">
            <span class="pk-help">${label}</span>
            ${groups.filter((g) => g.kind === k).map((g) => check('disabled_groups', g.id, g.label || g.id, g.description))}</div>`));
    }

    // levels: "Zusätzlich nur erkennen bis" never below the level of blocking
    function levels(root, raise, want) {
        const level = parseInt($('[name="paranoia"]', root).value, 10) || 1;
        const select = $('[name="detection_paranoia"]', root);
        const now = parseInt(want ?? select.value, 10) || level;
        select.replaceChildren(...PARANOIA.filter(([v]) => parseInt(v, 10) >= level)
            .map(([v]) => new Option(parseInt(v, 10) === level ? 'Stufe ' + v + ' (wie Blockieren)' : 'Stufe ' + v, v)));
        select.value = String(raise ? Math.max(now, level) : Math.max(now, level));
        sync(select);
    }

    function count(root) {
        const n = adjusted(read(root), root.wafDefaults);
        $('[data-waf-adjusted]', root).textContent = n ? '· ' + n + ' angepasst' : '';
    }

    function setValue(control, value) {
        control.value = value;
        sync(control);
    }

    // fill: the values of a tuningForm into the partial. defaults null: limits only after saving the host.
    function fill(root, f, { defaults = null, suggested = {}, disabled = false, groups } = {}) {
        if (groups) groupList(root, groups);
        root.wafDefaults = defaults;
        setValue($('[name="paranoia"]', root), f.paranoia);
        levels(root, false, f.detection_paranoia);
        setValue($('[name="anomaly_threshold"]', root), f.anomaly_threshold);
        setValue($('[name="body_limit_kb"]', root), f.body_limit_kb);
        $$('[name="disabled_groups"]', root).forEach((c) => { c.checked = f.disabled_groups.includes(c.value); });
        $$('[name="limits.allowed_methods"]', root).forEach((c) => { c.checked = f.limits.allowed_methods.includes(c.value); });
        setValue($('[name="limits.allowed_content_types"]', root), f.limits.allowed_content_types);
        setValue($('[name="limits.restricted_extensions"]', root), f.limits.restricted_extensions);
        LIMIT_NUMBERS.forEach(([k, , unit]) => {
            setValue($(`[name="limits.${k}"]`, root), f.limits[k]);
            const s = suggested?.[k];
            $(`[data-limit-hint="${k}"]`, root).textContent = unit + '. Leer = kein Limit (Standard)' + (s !== undefined && s !== null ? ', Vorschlag: ' + px.num(s) : '') + '.';
        });
        $('[data-waf-limits-later]', root).hidden = defaults !== null;
        $('[data-waf-limits-form]', root).hidden = defaults === null;
        lock(root, disabled, defaults);
        count(root);
    }

    // lock: disabled fields are neither sent nor checked: inherited values, limits before the host exists
    function lock(root, disabled, defaults) {
        $$('input, select, textarea', root).forEach((c) => {
            c.disabled = disabled || (defaults === null && !!c.closest('[data-waf-limits-form]'));
        });
    }

    function read(root) {
        const v = (name) => $(`[name="${name}"]`, root).value;
        const checked = (name) => $$(`[name="${name}"]`, root).filter((c) => c.checked).map((c) => c.value);
        const f = {
            paranoia: v('paranoia'), detection_paranoia: v('detection_paranoia'), anomaly_threshold: v('anomaly_threshold'),
            body_limit_kb: v('body_limit_kb'), disabled_groups: checked('disabled_groups'),
            limits: { allowed_methods: checked('limits.allowed_methods'), allowed_content_types: v('limits.allowed_content_types'),
                restricted_extensions: v('limits.restricted_extensions') },
        };
        LIMIT_NUMBERS.forEach(([k]) => { f.limits[k] = v('limits.' + k); });
        return f;
    }

    // A wrong field under the closed "Erweitert" (a check of the browser or an error of the API):
    // it opens first, so that the message can stand at the field and the field takes the focus.
    window.addEventListener('invalid', (e) => {
        if (!e.target.closest?.('[data-waf-tuning]')) return;
        for (let d = e.target.closest('details:not([open])'); d; d = d.parentElement?.closest('details:not([open])')) d.open = true;
    }, true);

    window.pxWaf = { METHODS, LIMIT_NUMBERS, PARANOIA, DEFAULTS, tuningForm, tuningPayload, limitsPayload, adjusted, setup, fill, read, lock };
})();
