/*
 * Gemeinsame Helfer aller Seiten, vor pk95.js geladen. Zahlen- und Datumsformate wie in Core
 * (app/Modules/Proxy/Fmt.php), damit die eigene Oberfläche dieselben Texte zeigt.
 * Zeitstempel des Panels sind Millisekunden.
 */
(function () {
    'use strict';

    const de = 'de-DE';
    const pad = (n) => String(n).padStart(2, '0');

    function num(n, decimals = 0) {
        return Number(n || 0).toLocaleString(de, { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
    }

    /** Bis zu max Nachkommastellen, ohne Nullen am Ende. */
    function dec(n, max = 1) {
        return Number(n || 0).toLocaleString(de, { maximumFractionDigits: max });
    }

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

    /** Rundet ab, damit ein Ausfall nie als 100 % erscheint. */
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

    const at = (v) => new Date(v);
    /** 08.11. 14:03:12 */
    const stamp = (v) => { const d = at(v); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '. ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
    /** 08.11.2026 */
    const date = (v) => { const d = at(v); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear(); };
    /** 14:03 */
    const time = (v) => { const d = at(v); return pad(d.getHours()) + ':' + pad(d.getMinutes()); };
    /** 08.11.2026, 14:03 */
    const dateTime = (v) => date(v) + ', ' + time(v);

    function plural(n, one, many) {
        return num(n) + ' ' + (n === 1 ? one : many);
    }

    let regions = null;
    /** Deutscher Ländername; leer = Unbekannt, LAN = Lokales Netz. */
    function country(code) {
        if (!code) return 'Unbekannt';
        if (code === 'LAN') return 'Lokales Netz';
        try {
            regions = regions || new Intl.DisplayNames(['de'], { type: 'region' });
            return regions.of(String(code).toUpperCase()) || code;
        } catch (e) {
            return code;
        }
    }

    /** Flagge als Emoji, nur Schmuck neben dem Namen. */
    function flag(code) {
        code = typeof code === 'string' ? code.toUpperCase() : '';
        if (!/^[A-Z]{2}$/.test(code)) return '';
        return String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65, 0x1F1E6 + code.charCodeAt(1) - 65);
    }

    const label = (code) => (flag(code) + ' ' + country(code)).trim();

    /** Tailwind-Klassen für einen HTTP-Status. */
    function statusTone(code) {
        if (code >= 500) return 'text-rose-700 dark:text-rose-300';
        if (code >= 400) return 'text-amber-700 dark:text-amber-300';
        if (code >= 300) return 'text-cerulean-700 dark:text-cerulean-300';
        if (code >= 200) return 'text-green-700 dark:text-green-300';
        return 'text-gray-500';
    }

    /** Punktfarbe für good / warn / bad / maint / none. */
    function dot(tone) {
        return { good: 'bg-green-500', warn: 'bg-amber-500', bad: 'bg-rose-500', maint: 'bg-cerulean-500' }[tone]
            || 'bg-gray-300 dark:bg-gray-600';
    }

    /** Query-String ohne leere Werte; Arrays werden zu wiederholten Parametern. */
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

    /** Schalter (x-proxy.switch in Core): Hintergrund und Knopf. */
    const switchClass = (on) => (on ? 'bg-cerulean-600' : 'bg-gray-300 dark:bg-gray-600');
    const knobClass = (on) => (on ? 'translate-x-5' : 'translate-x-0');

    /** Umschalter (x-segments joined / chips) und Reiter (x-tabs) für Alpine :class. */
    const segment = (active) => (active ? 'bg-cerulean-600 text-white' : 'text-gray-700 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-700');
    const chip = (active) => (active
        ? 'border-cerulean-600 bg-cerulean-600 text-white'
        : 'border-gray-200 bg-white text-gray-700 hover:bg-gray-100 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-300 dark:hover:bg-gray-700');
    const tab = (active) => (active
        ? 'bg-white font-DINPro-bold text-gray-900 shadow-xs dark:bg-gray-700 dark:text-white'
        : 'text-gray-600 hover:text-gray-900 dark:text-gray-300 dark:hover:text-white');

    /** Fehler einer API-Anfrage als Toast (401 leitet pk95.api schon zur Anmeldung). */
    function fail(err) {
        if (err && err.status === 401) return;
        window.pk95.notice('error', (err && err.message) || 'Unbekannter Fehler');
    }

    /** "top:4px;left:8px" → {top: '4px', left: '8px'}: Alpine setzt ein Objekt über CSSOM, style="" verbietet die CSP. */
    const styleObject = (style) => Object.fromEntries(String(style || '').split(';').filter((p) => p.includes(':')).map((p) => {
        const i = p.indexOf(':');
        return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
    }));

    /** Zeilen eines Textfelds ohne Leerzeilen. */
    const lines = (text) => String(text || '').split(/\r\n|\r|\n/).map((v) => v.trim()).filter((v) => v !== '');

    /** 422-Felder der API → Formularschlüssel; ein Index wird zu „Zeile N: …“ ("bypass_cidrs.2"). */
    function fieldErrors(fields) {
        const out = {};
        for (const [field, message] of Object.entries(fields || {})) {
            let key = String(field);
            let msg = String(message);
            const m = key.match(/^(.+)\.(\d+)$/);
            if (m) {
                key = m[1];
                msg = 'Zeile ' + (Number(m[2]) + 1) + ': ' + msg;
            }
            out[key] = out[key] ? out[key] + ' ' + msg : msg;
        }
        return out;
    }

    /**
     * Web-Firewall: die sechs Einstellungen, die ein Host zentral erben kann (Core: Waf::tuningForm,
     * Waf::payload). Gebraucht im Host-Dialog und in den zentralen Einstellungen der Web-Firewall.
     */
    const WAF_METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE',
        'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH', 'MKCALENDAR', 'ACL'];
    const WAF_LIMIT_NUMBERS = [
        ['max_args', 'Parameter je Anfrage', 'Anzahl'],
        ['arg_name_length', 'Länge eines Parameternamens', 'Zeichen'],
        ['arg_length', 'Länge eines Parameterwerts', 'Zeichen'],
        ['total_arg_length', 'Länge aller Parameter zusammen', 'Zeichen'],
        ['max_file_size_kb', 'Größe einer hochgeladenen Datei', 'KB'],
        ['combined_file_sizes_kb', 'Größe aller Dateien einer Anfrage', 'KB'],
    ];
    const WAF_TUNING_DEFAULTS = { paranoia: 1, anomaly_threshold: 5, body_limit_kb: 1024 };
    const strs = (a) => (Array.isArray(a) ? a.map(String) : []);
    const intOr = (v) => (/^\d+$/.test(String(v ?? '').trim()) ? parseInt(String(v).trim(), 10) : String(v ?? '').trim());
    const sameSet = (a, b) => Array.isArray(b) && a.every((x) => b.includes(x)) && b.every((x) => a.includes(x));

    function tuningForm(w, defaults) {
        w = Object.assign({}, WAF_TUNING_DEFAULTS, w || {});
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
        WAF_LIMIT_NUMBERS.forEach(([k]) => { form.limits[k] = limits[k] !== null && limits[k] !== undefined ? String(limits[k]) : ''; });
        return form;
    }

    /** Grenzwerte → API: Was dem CRS-Standard entspricht, bleibt null, so folgt der Host späteren Änderungen. */
    function limitsPayload(l, defaults) {
        const methods = WAF_METHODS.filter((m) => (l.allowed_methods || []).map((x) => String(x).toUpperCase()).includes(m));
        const types = [...new Set(lines(l.allowed_content_types).map((t) => t.split(';')[0].trim().toLowerCase()))];
        const ext = [...new Set(lines(String(l.restricted_extensions || '').replace(/[, ]/g, '\n')).map((e) => '.' + e.toLowerCase().replace(/^\.+/, '')))];
        const out = {
            allowed_methods: sameSet(methods, defaults.allowed_methods) ? null : methods,
            allowed_content_types: !types.length || sameSet(types, defaults.allowed_content_types) ? null : types,
            restricted_extensions: sameSet(ext, defaults.restricted_extensions) ? null : ext,
        };
        WAF_LIMIT_NUMBERS.forEach(([k]) => {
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

    window.pf = {
        num, dec, compact, bytes, ms, pct, uptime, duration, stamp, date, dateTime, time, plural,
        country, flag, label, statusTone, dot, query, switchClass, knobClass, segment, chip, tab, fail, lines, fieldErrors, styleObject,
        waf: { METHODS: WAF_METHODS, LIMIT_NUMBERS: WAF_LIMIT_NUMBERS, tuningForm, limitsPayload, tuningPayload },
    };
})();
