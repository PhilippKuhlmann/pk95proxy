/*
 * PK95 Proxy: what only Proxy does, in plain JS on top of pk95-ui.js (PK95 Design), which brings
 * dialogs, confirm, toast, tabs, tables, charts, dropdowns, field checks and the connection notice.
 * The frame renders on the server; each page script (web/static/pages/<page>.js) loads its data
 * from /api/… with px.api() and renders it with px.html``. Everything is in window.px:
 *
 *   px.api(path, { method, body })     JSON in and out, CSRF header; throws px.ApiError
 *   px.html`…${v}…`, px.raw(s), px.fill(el, html), px.esc(s), px.icon(name), px.wbr(url)
 *   px.num, dec, compact, bytes, ms, pct, uptime, duration, stamp, date, time, dateTime, plural,
 *   px.country, flag, label, statusTone, query, lines           formats as in Core (Fmt.php)
 *   px.badge(tone, text), px.state(tone, text), px.tag(text)    the state words of badges.html
 *   px.live(load, seconds)             live refresh that waits while px.pageBusy()
 *   px.submit(form, fn, rules)         a form that saves through the API, errors at the fields
 *   px.fail(err, form, rules)          an API error at its field (and its tab), else as a toast
 *   px.rows(table, html)               new rows for a table, its sorting stays
 *   px.loaded(), px.loadFailed(text)   the note "PK95 Proxy antwortet nicht" of a page
 *   px.busy(button, fn), px.saved(form), px.unsaved(), px.pageBusy(), px.param(name), px.setParams(obj)
 */
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const ui = () => window.pk95ui;
    const toast = (kind, text) => ui().toast(kind, text);
    const MSG_DEMO = 'In der Demo nicht möglich.';

    // ------------------------------------------------------------------ HTML

    const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ESC[c]);

    // Raw: HTML that html`` inserts as it is (made by html`` itself, icon() or raw()).
    class Raw {
        constructor(s) { this.s = s; }
        toString() { return this.s; }
    }
    const raw = (s) => new Raw(String(s ?? ''));
    // part: one value in html``: Raw as it is, arrays joined, null/undefined/false empty, the rest escaped
    const part = (v) => (v instanceof Raw ? v.s : Array.isArray(v) ? v.map(part).join('')
        : v === null || v === undefined || v === false ? '' : esc(v));
    // html`<td>${name}</td>`: every value from the API is escaped, nested html`` stays HTML
    function html(strings, ...values) {
        let out = strings[0];
        values.forEach((v, i) => { out += part(v) + strings[i + 1]; });
        return new Raw(out);
    }
    // wbr: a long web address or path that may break after / . ? & = (never inside a number)
    const wbr = (text) => raw(String(text ?? '').split(/(?<=[/?&=]|(?<!\d)\.|\.(?!\d))(?=.)/).map(esc).join('<wbr>'));
    const fill = (el, content) => { if (el) el.innerHTML = part(content); };
    const sprite = () => $('meta[name="pk-icons"]')?.content || '/ui/icons.svg';
    const icon = (name) => raw('<svg class="pk-icon" aria-hidden="true"><use href="' + esc(sprite()) + '#' + esc(name) + '"/></svg>');

    // the state words and colours of site/bausteine/badges.html; tone: green, yellow, red, blue or '' (grey)
    const badge = (tone, text) => html`<span class="pk-badge${tone ? ' pk-badge--' + tone : ''}">${text}</span>`;
    const state = (tone, text) => html`<span class="pk-state${tone ? ' pk-state--' + tone : ''}">${text}</span>`;
    const tag = (text) => html`<span class="pk-tag">${text}</span>`;

    // ------------------------------------------------------------------ formats (as Core's Fmt.php)

    const de = 'de-DE';
    const pad = (n) => String(n).padStart(2, '0');
    const num = (n, decimals = 0) => Number(n || 0).toLocaleString(de, { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
    // dec: up to max decimals, without trailing zeros
    const dec = (n, max = 1) => Number(n || 0).toLocaleString(de, { maximumFractionDigits: max });
    function compact(n) {
        if (n >= 1e6) return dec(n / 1e6) + ' Mio.';
        if (n >= 10000) return dec(n / 1e3) + ' Tsd.';
        return num(n);
    }
    function bytes(b) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0;
        b = Number(b || 0);
        while (b >= 1000 && i < units.length - 1) {
            b /= 1000;
            i++;
        }
        return dec(b, i === 0 ? 0 : (b < 100 ? 1 : 0)) + ' ' + units[i];
    }
    function ms(v) {
        if (v === null || v === undefined) return '–';
        if (v < 1) return '<1 ms';
        if (v < 1000) return Math.round(v) + ' ms';
        return dec(v / 1000, 2) + ' s';
    }
    function pct(p) {
        if (p == 0) return '0 %';
        if (p < 0.1) return '<0,1 %';
        return dec(p) + ' %';
    }
    // uptime rounds down, so an outage never shows as 100 %
    function uptime(v) {
        if (v === null || v === undefined) return '–';
        if (v >= 100) return '100 %';
        return dec(Math.floor(v * 100) / 100, 2) + ' %';
    }
    function duration(msValue) {
        const min = Math.max(1, Math.round(msValue / 60000));
        if (min < 60) return min + ' Min.';
        const hours = Math.floor(min / 60);
        if (hours < 48) return hours + ' Std. ' + (min % 60) + ' Min.';
        return Math.floor(hours / 24) + ' Tage ' + (hours % 24) + ' Std.';
    }
    // the panel's time stamps are milliseconds
    const at = (v) => new Date(v);
    const stamp = (v) => { const d = at(v); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '. ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
    const date = (v) => { const d = at(v); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear(); };
    const time = (v) => { const d = at(v); return pad(d.getHours()) + ':' + pad(d.getMinutes()); };
    const dateTime = (v) => date(v) + ', ' + time(v);
    const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : many);

    let regions = null;
    // country: the German name; empty = Unbekannt, LAN = Lokales Netz
    function country(code) {
        if (!code) return 'Unbekannt';
        if (code === 'LAN') return 'Lokales Netz';
        try {
            regions = regions || new Intl.DisplayNames(['de'], { type: 'region' });
            return regions.of(String(code).toUpperCase()) || code;
        } catch {
            return code;
        }
    }
    // flag: the flag as an emoji, only decoration beside the name
    function flag(code) {
        code = typeof code === 'string' ? code.toUpperCase() : '';
        if (!/^[A-Z]{2}$/.test(code)) return '';
        return String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65, 0x1F1E6 + code.charCodeAt(1) - 65);
    }
    const label = (code) => (flag(code) + ' ' + country(code)).trim();
    // statusTone: the colour of an HTTP status for badge() or state(), always shown with the number
    const statusTone = (code) => (code >= 500 ? 'red' : code >= 400 ? 'yellow' : code >= 300 ? 'blue' : code >= 200 ? 'green' : '');
    // query: a query string without empty values; arrays become repeated parameters
    function query(params) {
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(params || {})) {
            if (v === undefined || v === null || v === '' || v === false) continue;
            if (Array.isArray(v)) v.forEach((x) => q.append(k, x));
            else q.append(k, v === true ? '1' : v);
        }
        const s = q.toString();
        return s ? '?' + s : '';
    }
    // lines: the lines of a text field without empty ones
    const lines = (text) => String(text || '').split(/\r\n|\r|\n/).map((v) => v.trim()).filter((v) => v !== '');

    // the address of a filtered page: ?kind=…&q=… stay in the URL, so a reload or a link shows the same
    const param = (name) => new URLSearchParams(location.search).get(name) || '';
    function setParams(values) {
        const u = new URL(location.href);
        for (const [k, v] of Object.entries(values)) {
            if (v === '' || v === null || v === undefined) u.searchParams.delete(k);
            else u.searchParams.set(k, v);
        }
        history.replaceState(null, '', u.pathname + u.search + u.hash);
    }

    // ------------------------------------------------------------------ the API

    class ApiError extends Error {
        constructor(status, message, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const csrf = () => $('meta[name="csrf-token"]')?.content || '';

    // api: JSON in and out. Without a connection the design's notice appears; an expired session
    // (401) goes to the login, or with unsaved input shows a notice (loggedOut). Signed in again in
    // another tab, a refused write fetches the new CSRF token and is sent once more. The demo answers
    // writes with 403 "In der Demo nicht möglich." (thrown like any other error).
    async function api(path, { method = 'GET', body, again = false } = {}) {
        const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        let res;
        try {
            res = await fetch(path, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            ui().checkConnection();
            throw new ApiError(0, 'PK95 Proxy ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.');
        }
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = text; }
        const message = (data && typeof data === 'object' && (data.error || data.message)) || 'Fehler ' + res.status + '.';
        if (res.status === 401 && !path.startsWith('/login')) loggedOut();
        if (res.status === 403 && method !== 'GET' && !again && message !== MSG_DEMO && !path.startsWith('/login') && await freshToken()) {
            return api(path, { method, body, again: true });
        }
        if (res.ok) $('[data-logged-out]')?.remove();
        if (!res.ok) throw new ApiError(res.status, message, data);
        return data;
    }

    // freshToken: the CSRF token of the current session (after signing in again in another tab); true when it changed
    async function freshToken() {
        try {
            const res = await fetch(location.pathname, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            if (!res.ok || res.redirected) return false;
            const token = new DOMParser().parseFromString(await res.text(), 'text/html').querySelector('meta[name="csrf-token"]')?.content;
            const meta = $('meta[name="csrf-token"]');
            if (!token || !meta || token === meta.content) return false;
            meta.content = token;
            $$('input[name="csrf_token"]').forEach((i) => { i.value = token; });
            return true;
        } catch {
            return false;
        }
    }

    // ------------------------------------------------------------------ unsaved input

    // A form on the page with data-dirty-track notes its changes in data-dirty (a dialog notes its own,
    // pk95-ui.js). Only real input counts, not the events the scripts send themselves.
    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            if (!e.isTrusted) return;
            const form = e.target.closest?.('form[data-dirty-track]');
            if (form) form.dataset.dirty = '1';
        });
    }
    document.addEventListener('reset', (e) => { if (e.target.dataset) delete e.target.dataset.dirty; });
    const saved = (form) => { delete form.dataset.dirty; };
    const unsaved = () => !!$('form[data-dirty], dialog[open][data-dirty]');

    // loggedOut: the session is gone (a restart, idle too long). With unsaved input the page stays and
    // says so, the login opens beside it; otherwise straight to the login.
    function loggedOut() {
        if (!unsaved()) {
            location.href = '/login';
            return;
        }
        if ($('[data-logged-out]')) return;
        const note = document.createElement('div');
        note.className = 'pk-note pk-note--red';
        note.setAttribute('role', 'alert');
        note.dataset.loggedOut = '';
        note.innerHTML = '<div><b>Du bist abgemeldet</b>Kopiere deine Eingaben und melde dich neu an.</div>' +
            '<a class="pk-btn pk-btn--plain pk-btn--small" href="/login" target="_blank" rel="noopener">Neu anmelden</a>';
        ($('dialog[open] .pk-dialog__body') || $('[data-page]'))?.prepend(note);
    }

    // busy: the button turns busy while fn runs (site/bausteine/knoepfe.html → Beschäftigt)
    async function busy(button, fn) {
        if (button?.disabled) return undefined;
        button?.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        try {
            return await fn();
        } finally {
            button?.removeAttribute('aria-busy');
            if (button) button.disabled = false;
        }
    }

    // ------------------------------------------------------------------ live refresh

    // pageBusy: a dialog, unsaved input, a hidden tab or a focused field: no refresh by itself now
    function pageBusy() {
        if (document.hidden || $('dialog[open]') || unsaved()) return true;
        const a = document.activeElement;
        return !!(a && a.closest('[data-page]') && a.matches('input:not([type="search"]), select, textarea, .pk-combo *'));
    }

    // live: calls load() every seconds while nothing is busy, at once when the connection is back or
    // the tab is shown again. load() may throw; a failed request has called checkConnection() already.
    // Returns { now() } to load at once (after saving).
    function live(load, seconds) {
        let timer = null;
        let due = false;
        const run = async () => {
            clearTimeout(timer);
            due = false;
            try { await load(); } catch { /* the page shows its own error */ }
            timer = setTimeout(tick, seconds * 1000);
        };
        const tick = () => {
            if (pageBusy()) {
                due = true;
                timer = setTimeout(tick, Math.min(seconds, 5) * 1000);
                return;
            }
            run();
        };
        document.addEventListener('pk-online', () => { if (!pageBusy()) run(); else due = true; });
        document.addEventListener('visibilitychange', () => { if (!document.hidden && due) tick(); });
        timer = setTimeout(tick, seconds * 1000);
        return { now: run };
    }

    // the note "PK95 Proxy antwortet nicht" (partials/common.html → load-error)
    function loadFailed(text) {
        const note = $('[data-load-error]');
        if (!note) { toast('error', text); return; }
        $('[data-load-error-text]', note).textContent = ' ' + text;
        note.hidden = false;
    }
    const loaded = () => { const note = $('[data-load-error]'); if (note) note.hidden = true; };

    // ------------------------------------------------------------------ tables

    // rows: new rows for the table; a column the user sorted stays sorted (pk95ui.sort)
    function rows(table, content) {
        const th = $$('th', table.tHead).find((c) => c.hasAttribute('aria-sort'));
        const dir = th?.getAttribute('aria-sort');
        fill(table.tBodies[0], content);
        if (th && th.querySelector('button')) ui().sort(table, th.cellIndex, dir);
    }

    // ------------------------------------------------------------------ field errors

    // The API answers a wrong input with 400 {"error": "…"} (one message) or, the web firewall, with
    // 422 {"error": …, "fields": {"limits.max_args": "…"}}. The message goes to its field as a custom
    // validity: pk95-ui.js shows it under the field like its own checks. Typing in the field or the
    // next click on "Speichern" takes it away again.
    function serverError(control, msg) {
        control.setCustomValidity(msg);
        control.dataset.serverError = '1';
    }
    function clearServerErrors(form) {
        for (const c of form.elements) {
            if (!c.dataset?.serverError) continue;
            c.setCustomValidity('');
            delete c.dataset.serverError;
            c.dispatchEvent(new Event('change', { bubbles: true })); // pk95-ui.js removes its message
        }
    }
    window.addEventListener('input', (e) => {
        const c = e.target;
        if (c?.dataset?.serverError) { c.setCustomValidity(''); delete c.dataset.serverError; }
    }, true);
    window.addEventListener('change', (e) => {
        const c = e.target;
        if (e.isTrusted && c?.dataset?.serverError) { c.setCustomValidity(''); delete c.dataset.serverError; }
    }, true);
    window.addEventListener('click', (e) => {
        const button = e.target.closest?.('button[type="submit"], input[type="submit"]');
        if (button?.form) clearServerErrors(button.form);
    }, true);

    // showTabOf: the tab that holds control (site/bausteine/navigation.html → Reiter) comes to the front
    function showTabOf(control) {
        const panel = control?.closest?.('[role="tabpanel"]');
        if (!panel || !panel.hidden) return;
        $(`[role="tab"][aria-controls="${CSS.escape(panel.id)}"]`)?.click();
    }
    // A wrong field in a hidden tab: its tab opens first, then pk95-ui.js shows the message and focuses it.
    let tabbing = false;
    window.addEventListener('invalid', (e) => {
        if (tabbing) return;
        tabbing = true;
        setTimeout(() => { tabbing = false; });
        showTabOf(e.target);
    }, true);

    // control: the field for an API field name, [name] or [data-field] (a group of checkboxes)
    function control(form, name) {
        const c = form.querySelector(`[data-field="${CSS.escape(name)}"]`) || form.elements.namedItem(name);
        if (!c) return null;
        const one = c instanceof RadioNodeList ? c[0] : c;
        return one && !one.disabled && !one.closest('fieldset:disabled') ? one : null;
    }

    // fail: the error of an API call. rules finds the field of a message: a function (message → field
    // name) or a list of [RegExp, field name]. Fields of a 422 find theirs by name ("bypass_cidrs.2" →
    // "bypass_cidrs", "Zeile 3: …"). Without a field it is a toast, and so is the demo's "nicht möglich".
    // Returns true when the error stands at a field.
    function fail(err, form, rules) {
        if (err?.status === 401) return false;
        const message = err?.message || 'PK95 Proxy antwortet nicht.';
        const find = typeof rules === 'function' ? rules : (msg) => (rules || []).find(([re]) => re.test(msg))?.[1];
        const shown = [];
        if (form && err?.status !== 403) {
            const fields = err?.data && typeof err.data === 'object' ? err.data.fields : null;
            if (fields && Object.keys(fields).length > 0) {
                for (const [key, msg] of Object.entries(fields)) {
                    const m = String(key).match(/^(.+)\.(\d+)$/);
                    const text = m ? 'Zeile ' + (Number(m[2]) + 1) + ': ' + msg : String(msg);
                    const c = control(form, find(key) || key) || (m && control(form, find(m[1]) || m[1]));
                    if (c) { serverError(c, text); shown.push(c); }
                }
            } else {
                const name = find(message);
                const c = name && control(form, name);
                if (c) { serverError(c, message.replace(/\.?$/, '.')); shown.push(c); }
            }
        }
        if (shown.length === 0) {
            toast('error', message);
            return false;
        }
        form.reportValidity();
        return true;
    }

    // submit: form saves through fn(submitter) (an async function calling px.api). On an error the
    // dialog keeps its "unsaved" mark (pk95-ui.js drops it on submit), the message goes to its field.
    function submit(form, fn, rules) {
        form.addEventListener('submit', (e) => {
            e.preventDefault();
            const dialog = form.closest('dialog');
            const wasDirty = !!dialog?.dataset.dirty || !!form.dataset.dirty;
            busy(e.submitter, async () => {
                try {
                    await fn(e.submitter);
                } catch (err) {
                    if (dialog && wasDirty) dialog.dataset.dirty = '1';
                    fail(err, form, rules);
                }
            });
        });
    }

    window.px = {
        api, ApiError, esc, raw, html, fill, wbr, icon, badge, state, tag,
        num, dec, compact, bytes, ms, pct, uptime, duration, stamp, date, time, dateTime, plural,
        country, flag, label, statusTone, query, lines, param, setParams,
        saved, unsaved, loggedOut, busy, pageBusy, live, loadFailed, loaded, rows,
        fail, submit, showTabOf, clearServerErrors,
        toast, confirm: (options) => ui().confirm(options),
    };
})();
