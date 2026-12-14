// Screenshots der Oberfläche für das README, hell und dunkel, 1440 × 900.
//
//   go run . demo -listen 127.0.0.1:8095 &
//   node tools/screenshots.mjs [http://localhost:8095] [docs/screenshots]
//
// Über localhost, nicht 127.0.0.1: Nur dort gelten die Passkeys der Demo (Anmeldeseite, /account).
//
// Meldet sich mit den Demo-Zugangsdaten an und steuert ein Headless-Chrome über das
// DevTools-Protokoll. Braucht nur Node (ab 22) und Chrome, keine Pakete.
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const base = (process.argv[2] || 'http://localhost:8095').replace(/\/$/, '');
const out = process.argv[3] || 'docs/screenshots';
// SHOTS_PAGES="log:/log,health:/health" nimmt andere Seiten auf, etwa zum Durchsehen.
const pages = process.env.SHOTS_PAGES
    ? Object.fromEntries(process.env.SHOTS_PAGES.split(',').map((p) => p.split(':')))
    : { overview: '/', hosts: '/hosts', waf: '/waf', security: '/security', login: '/login', account: '/account' };
const chrome = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const port = 9333;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function cookie(res, name) {
    for (const c of res.headers.getSetCookie()) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        if (pair.slice(0, i) === name) return pair.slice(i + 1);
    }
    return '';
}

async function login() {
    const page = await fetch(base + '/login');
    const csrf = (await page.text()).match(/name="csrf_token" value="([^"]+)"/)[1];
    const res = await fetch(base + '/login', {
        method: 'POST',
        redirect: 'manual',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Cookie: 'pk95proxy_login=' + cookie(page, 'pk95proxy_login'),
            Origin: base,
        },
        body: new URLSearchParams({ username: 'demo', password: 'pk95-demo-2026', csrf_token: csrf }),
    });
    const session = cookie(res, 'pk95proxy_session');
    if (!session) throw new Error('Anmeldung fehlgeschlagen: ' + res.status);
    return session;
}

async function cdp() {
    for (let i = 0; i < 50; i++) {
        try {
            const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
            const target = list.find((t) => t.type === 'page');
            if (target) return target.webSocketDebuggerUrl;
        } catch { /* Chrome startet noch */ }
        await sleep(200);
    }
    throw new Error('Chrome antwortet nicht');
}

const session = await login();
const profile = mkdtempSync(join(tmpdir(), 'pk95-shots-'));
const browser = spawn(chrome, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
    '--hide-scrollbars', '--no-first-run', '--window-size=1440,900', 'about:blank'], { stdio: 'ignore' });
try {
    const ws = new WebSocket(await cdp());
    await new Promise((r, e) => { ws.onopen = r; ws.onerror = e; });
    let id = 0;
    const waiting = new Map();
    ws.onmessage = (m) => {
        const msg = JSON.parse(m.data);
        if (msg.id && waiting.has(msg.id)) {
            const [ok, fail] = waiting.get(msg.id);
            waiting.delete(msg.id);
            msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
        }
    };
    const send = (method, params = {}) => new Promise((ok, fail) => {
        const n = ++id;
        const timer = setTimeout(() => { waiting.delete(n); fail(new Error(method + ': keine Antwort')); }, 20000);
        waiting.set(n, [(v) => { clearTimeout(timer); ok(v); }, (e) => { clearTimeout(timer); fail(e); }]);
        ws.send(JSON.stringify({ id: n, method, params }));
    });
    // Headless-Chrome liefert nach manchen Seitenwechseln kein Bild mehr; dann hilft Neuladen.
    const capture = async (url) => {
        for (let attempt = 0; ; attempt++) {
            try {
                return await send('Page.captureScreenshot', { format: 'png' });
            } catch (err) {
                if (attempt === 2) throw err;
                await open(url);
            }
        }
    };
    const open = async (url) => {
        await send('Page.navigate', { url });
        await sleep(3000); // Daten laden, Diagramme und Karte zeichnen
    };

    await send('Page.enable');
    await send('Network.enable');
    await send('Network.setCookie', { name: 'pk95proxy_session', value: session, url: base, httpOnly: true, sameSite: 'Strict' });
    await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    for (const theme of ['dark', 'light']) {
        await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }] });
        await open(base + '/');
        await send('Runtime.evaluate', { expression: `localStorage.setItem('color-theme', '${theme}')` });
        for (const [name, path] of Object.entries(pages)) {
            // Anmeldeseite abgemeldet, mit Passkey-Knopf.
            const signedOut = path === '/login';
            if (signedOut) await send('Network.deleteCookies', { name: 'pk95proxy_session', url: base });
            await open(base + path);
            const shot = await capture(base + path);
            const file = join(out, `${name}-${theme}.png`);
            writeFileSync(file, Buffer.from(shot.data, 'base64'));
            console.log(file);
            if (signedOut) await send('Network.setCookie', { name: 'pk95proxy_session', value: session, url: base, httpOnly: true, sameSite: 'Strict' });
        }
    }
    ws.close();
} finally {
    browser.kill();
    await sleep(300);
    rmSync(profile, { recursive: true, force: true });
}
