"use strict";
// Alle Werte aus dem Access-Log kommen von fremden Clients. Sie gelangen hier
// ausschließlich über textContent und setAttribute ins DOM, nie als HTML.

const app = document.getElementById("app");
const nf = new Intl.NumberFormat("de-DE");
const SVG_NS = "http://www.w3.org/2000/svg";

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  applyProps(el, props);
  append(el, kids);
  return el;
}

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  applyProps(el, attrs, true);
  append(el, kids);
  return el;
}

function applyProps(el, props, svg) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.setAttribute("class", v);
    else if (svg || k.startsWith("aria-") || k.startsWith("data-") || k === "title" || k === "role" || k === "for") el.setAttribute(k, v);
    else el[k] = v;
  }
}

function append(el, kids) {
  for (const kid of kids.flat()) {
    if (kid === undefined || kid === null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
}

function clear(el) { el.replaceChildren(); }

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, credentials: "same-origin", signal: opts.signal };
  if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    init.headers["Content-Type"] = "application/json";
  }
  const res = await fetch("api/" + path, init);
  let data = null;
  try { data = await res.json(); } catch { /* leere Antwort */ }
  if (res.status === 401 && path !== "login") {
    showLogin();
    throw new Error("Bitte anmelden");
  }
  if (!res.ok) throw new Error((data && data.error) || `Fehler ${res.status}`);
  return data;
}

// --- Formatierung --------------------------------------------------------

function fmtCompact(n) {
  if (n >= 1e6) return (n / 1e6).toLocaleString("de-DE", { maximumFractionDigits: 1 }) + " Mio.";
  if (n >= 10000) return (n / 1e3).toLocaleString("de-DE", { maximumFractionDigits: 1 }) + " Tsd.";
  return nf.format(n);
}

function fmtAxis(n) {
  if (n >= 1e6) return (n / 1e6).toLocaleString("de-DE", { maximumFractionDigits: 1 }) + " M";
  if (n >= 10000) return (n / 1e3).toLocaleString("de-DE", { maximumFractionDigits: 1 }) + " T";
  return nf.format(n);
}

function fmtBytes(b) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = b, i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return v.toLocaleString("de-DE", { maximumFractionDigits: i === 0 ? 0 : v < 100 ? 1 : 0 }) + " " + units[i];
}

function fmtMs(ms) {
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return Math.round(ms) + " ms";
  return (ms / 1000).toLocaleString("de-DE", { maximumFractionDigits: 2 }) + " s";
}

function fmtPct(p) {
  if (p === 0) return "0 %";
  if (p < 0.1) return "<0,1 %";
  return p.toLocaleString("de-DE", { maximumFractionDigits: 1 }) + " %";
}

const fmtTime = new Intl.DateTimeFormat("de-DE", { hour: "2-digit", minute: "2-digit" });
const fmtDate = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit" });
const fmtFull = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" });
const fmtStamp = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });

let regionNames = null;
try { regionNames = new Intl.DisplayNames(["de"], { type: "region" }); } catch { /* optional */ }

function countryName(code) {
  if (!code) return "Unbekannt";
  if (code === "LAN") return "Lokales Netz";
  try { return (regionNames && regionNames.of(code)) || code; } catch { return code; }
}

// Die Grafik steht immer neben Name oder Code, die Flagge allein trägt keine Information.
function flag(code) {
  if (!/^[A-Z]{2}$/.test(code || "")) return null;
  const img = h("img", { class: "flag", src: `flags/${code.toLowerCase()}.svg`, alt: "", loading: "lazy", width: 20, height: 15 });
  img.addEventListener("error", () => img.remove());
  return img;
}

function statusClass(code) {
  if (code >= 500) return "s5xx";
  if (code >= 400) return "s4xx";
  if (code >= 300) return "s3xx";
  if (code >= 200) return "s2xx";
  return "";
}

function toast(msg) {
  document.querySelectorAll(".toast").forEach((t) => t.remove());
  const t = h("div", { class: "toast", role: "status" }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 3500);
}

// --- Rahmen und Navigation -----------------------------------------------

const logo = () => s("svg", { viewBox: "0 0 16 16", "aria-hidden": "true" },
  s("rect", { width: 16, height: 16, rx: 3.6, fill: "#0071e3" }),
  s("path", { d: "M3 12V8m4 4V4m4 8V6", stroke: "#fff", "stroke-width": 2, "stroke-linecap": "round" }));

// Eigene Liniensymbole im Raster 24 × 24, die Seite lädt bewusst nichts von außen.
const icon = (d) => s("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, s("path", { d }));
const ICONS = {
  overview: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  log: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
  health: "M3 12h4l3-8 4 16 3-8h4",
  hosts: "M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",
  security: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z",
  updates: "M20 11a8 8 0 0 0-14.3-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14.3 4L20 15M20 20v-5h-5",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h9",
  menu: "M4 7h16M4 12h16M4 17h16",
  cone: "M10.2 2.5h3.6l1.5 6.5H8.7zM8.1 11.5h7.8l1.5 6.5H6.6zM3.5 19h17a1.25 1.25 0 0 1 0 2.5h-17a1.25 1.25 0 0 1 0-2.5z",
  streams: "M4 8h15l-4-4M20 16H5l4 4",
  access: "M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM17 11l2 2 3.5-4",
  certs: "M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6zM12 15v1.5",
  errors: "M12 4 3 20h18zM12 10v4.5M12 17.5h.01",
  down: "M12 5v14M6 13l6 6 6-6",
  up: "M12 19V5M6 11l6-6 6 6",
};

const NAV = [
  ["Überblick", [["overview", "Übersicht"], ["log", "Zugriffe"], ["health", "Verfügbarkeit"]]],
  ["Verwaltung", [["hosts", "Hosts"], ["streams", "Streams"], ["access", "Zugriffslisten"], ["certs", "Zertifikate"], ["errors", "Fehlerseiten"], ["security", "Sicherheit"], ["updates", "Updates"], ["settings", "Einstellungen"]]],
];

let cleanup = null;
let me = null;
let mainEl = null;
let navLinks = {};

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [name, query] = raw.split("?");
  return { name: name || "overview", params: new URLSearchParams(query || "") };
}

function setHashParams(name, params) {
  const q = params.toString();
  history.replaceState(null, "", "#/" + name + (q ? "?" + q : ""));
}

let menuButton = null;

function openMenu() {
  document.body.classList.add("menu-open");
  menuButton.setAttribute("aria-expanded", "true");
  const current = document.querySelector('.sidebar a[aria-current="page"]');
  if (current) current.focus();
}

function closeMenu() {
  if (!document.body.classList.contains("menu-open")) return;
  document.body.classList.remove("menu-open");
  if (menuButton) {
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.focus();
  }
}

window.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenu(); });

// Dialoge schließen sich beim Klick daneben. Der Klick muss auch daneben beginnen, sonst ginge ein
// Dialog zu, wenn man beim Markieren von Text aus dem Dialog herauszieht.
let backdropPress = null;
const isBackdrop = (e) => {
  if (!(e.target instanceof HTMLDialogElement)) return false;
  const box = e.target.getBoundingClientRect();
  return e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom;
};
document.addEventListener("pointerdown", (e) => { backdropPress = isBackdrop(e) ? e.target : null; });
document.addEventListener("click", (e) => {
  if (backdropPress && e.target === backdropPress && isBackdrop(e)) e.target.close();
  backdropPress = null;
});

const THEMES = [["light", "Hell"], ["dark", "Dunkel"], ["auto", "Auto"]];

// "Auto" folgt dem System. Die Wahl gilt pro Browser.
function themeSwitch() {
  const current = () => document.documentElement.getAttribute("data-theme") || "auto";
  const buttons = THEMES.map(([id, label]) => h("button", {
    type: "button",
    "aria-pressed": String(current() === id),
    title: id === "auto" ? "Wie im Betriebssystem eingestellt" : `Immer ${label.toLowerCase()}`,
    onclick: () => {
      if (id === "auto") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", id);
      try {
        if (id === "auto") localStorage.removeItem("proxypanel-theme");
        else localStorage.setItem("proxypanel-theme", id);
      } catch { /* Gilt dann nur bis zum Neuladen. */ }
      buttons.forEach((b, i) => b.setAttribute("aria-pressed", String(THEMES[i][0] === id)));
    },
  }, label));
  return h("div", { class: "segmented theme-switch", role: "group", "aria-label": "Darstellung" }, buttons);
}

function renderShell() {
  navLinks = {};
  mainEl = h("main");
  document.body.classList.remove("menu-open");
  menuButton = h("button", { class: "menu-button", type: "button", "aria-label": "Menü öffnen", "aria-expanded": "false", "aria-controls": "sidebar", onclick: openMenu }, icon(ICONS.menu));
  const groups = NAV.map(([title, items]) => h("div", { class: "nav-group" },
    h("div", { class: "nav-title" }, title),
    items.map(([id, label]) => (navLinks[id] = h("a", { href: "#/" + id, onclick: closeMenu }, icon(ICONS[id]), label)))));
  app.replaceChildren(h("div", { class: "shell" },
    h("aside", { class: "sidebar", id: "sidebar" },
      h("div", { class: "brand" }, logo(), "PK95 Proxy"),
      h("nav", { class: "nav", "aria-label": "Hauptnavigation" }, groups),
      h("div", { class: "side-foot" },
        themeSwitch(),
        h("div", { class: "side-user small muted", title: "Angemeldet als" }, me.username),
        h("button", { class: "side-link", type: "button", onclick: logout }, icon(ICONS.logout), "Abmelden"))),
    h("div", { class: "scrim", onclick: closeMenu }),
    h("div", { class: "content" },
      h("header", { class: "mobilebar" }, menuButton, h("div", { class: "brand" }, logo(), "PK95 Proxy")),
      mainEl)));
}

async function logout() {
  try { await api("logout", { method: "POST" }); } catch { /* ohnehin abgemeldet */ }
  showLogin();
}

function route() {
  if (!me) return;
  // Auch bei Zurück im Browser oder einem Link von außen darf das Menü nicht offen stehen bleiben.
  document.body.classList.remove("menu-open");
  if (cleanup) { cleanup(); cleanup = null; }
  const { name, params } = parseHash();
  const views = { overview: viewOverview, log: viewLog, hosts: viewHosts, streams: viewStreams, access: viewAccessLists, certs: viewCerts, errors: viewErrorPages, health: viewHealth, updates: viewUpdates, security: viewSecurity, settings: viewSettings };
  const view = views[name] || viewOverview;
  for (const [id, link] of Object.entries(navLinks)) {
    if (id === name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  clear(mainEl);
  if (me.must_change_password && name !== "settings") {
    mainEl.append(h("div", { class: "banner" },
      "Du nutzt noch das Startpasswort. ",
      h("a", { href: "#/settings" }, "Jetzt ändern")));
  }
  const container = h("div");
  mainEl.append(container);
  cleanup = view(container, params) || null;
}

window.addEventListener("hashchange", route);

function showLogin() {
  me = null;
  document.body.classList.remove("menu-open");
  if (cleanup) { cleanup(); cleanup = null; }
  const err = h("div", { class: "form-error", role: "alert", hidden: true });
  const user = h("input", { type: "text", id: "lu", autocomplete: "username", value: "admin", required: true });
  const pass = h("input", { type: "password", id: "lp", autocomplete: "current-password", required: true });
  const submit = h("button", { class: "primary", type: "submit" }, "Anmelden");
  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      err.hidden = true;
      submit.disabled = true;
      try {
        await api("login", { method: "POST", body: { username: user.value, password: pass.value } });
        await start();
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
        submit.disabled = false;
        pass.select();
      }
    },
  },
    h("div", { class: "brand" }, logo(), h("h1", {}, "PK95 Proxy")),
    err,
    h("div", { class: "field" }, h("label", { for: "lu" }, "Benutzername"), user),
    h("div", { class: "field" }, h("label", { for: "lp" }, "Passwort"), pass),
    submit);
  app.replaceChildren(h("div", { class: "login" }, form));
  pass.focus();
}

async function start() {
  try {
    me = await api("me");
  } catch {
    return;
  }
  renderShell();
  route();
}

// --- Übersicht -----------------------------------------------------------

const SERIES = [
  { key: "s2xx", label: "2xx Erfolg" },
  { key: "s3xx", label: "3xx Weiterleitung" },
  { key: "s4xx", label: "4xx Client-Fehler" },
  { key: "s5xx", label: "5xx Server-Fehler" },
];

const RANGES = [["1h", "1 Std."], ["24h", "24 Std."], ["7d", "7 Tage"], ["30d", "30 Tage"]];

function viewOverview(root, params) {
  const state = {
    range: params.get("range") || "24h",
    host: params.get("host") || "",
    hideBots: params.get("hide_bots") === "1",
  };
  if (!RANGES.some(([id]) => id === state.range)) state.range = "24h";
  let timer = null;
  let abort = null;
  let lastStats = null;
  let lastSecurity = null;
  let configured = new Set();
  let mapView = "world";
  try { if (localStorage.getItem("proxypanel-map") === "europe") mapView = "europe"; } catch { /* optional */ }

  const body = h("div");
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const rangeButtons = RANGES.map(([id, label]) => h("button", {
    type: "button",
    "aria-pressed": String(id === state.range),
    onclick: () => { state.range = id; rangeButtons.forEach((b, i) => b.setAttribute("aria-pressed", String(RANGES[i][0] === id))); changed(); },
  }, label));
  const hostSelect = h("select", { "aria-label": "Host", onchange: () => { state.host = hostSelect.value; changed(); } },
    h("option", { value: "" }, "Alle Hosts"));
  const hideBots = h("input", { type: "checkbox", checked: state.hideBots, onchange: () => { state.hideBots = hideBots.checked; changed(); } });
  const freshness = h("span", { class: "muted small", title: "Lange Zeiträume werden seltener neu berechnet, um den Server zu schonen." });

  root.append(
    h("div", { class: "filters" },
      h("div", { class: "segmented", role: "group", "aria-label": "Zeitraum" }, rangeButtons),
      hostSelect,
      h("label", { class: "check" }, hideBots, "Bots ausblenden"),
      freshness),
    errorBox,
    body);

  function syncUrl() {
    const p = new URLSearchParams();
    if (state.range !== "24h") p.set("range", state.range);
    if (state.host) p.set("host", state.host);
    if (state.hideBots) p.set("hide_bots", "1");
    setHashParams("overview", p);
  }

  function changed() { syncUrl(); load(); }

  async function load() {
    clearTimeout(timer);
    if (abort) abort.abort();
    abort = new AbortController();
    const signal = abort.signal;
    const q = new URLSearchParams({ range: state.range });
    if (state.host) q.set("host", state.host);
    if (state.hideBots) q.set("hide_bots", "1");
    body.classList.add("loading");
    try {
      // Die Sperren sind nur eine Kachel: Fehlen sie, soll die Statistik trotzdem erscheinen.
      const [data, security] = await Promise.all([api("stats?" + q, { signal }), api("security", { signal }).catch(() => null)]);
      lastStats = data;
      lastSecurity = security;
      errorBox.hidden = true;
      freshness.textContent = "Stand " + fmtTime.format(new Date(data.computed_at));
      render(data);
    } catch (e) {
      if (signal.aborted) return;
      errorBox.textContent = "Statistik konnte nicht geladen werden: " + e.message;
      errorBox.hidden = false;
    }
    body.classList.remove("loading");
    timer = setTimeout(load, state.range === "1h" ? 10000 : 30000);
  }

  function logLink(params) {
    const p = new URLSearchParams(params);
    if (state.host && !p.has("host")) p.set("host", state.host);
    if (state.hideBots) p.set("hide_bots", "1");
    return "#/log?" + p;
  }

  function render(d) {
    clear(body);
    if (d.requests === 0) {
      body.append(h("div", { class: "card empty-state" },
        h("h2", {}, "In diesem Zeitraum gab es keine Zugriffe"),
        configured.size === 0
          ? [h("p", {}, "Sobald ein Host eingerichtet ist und Anfragen eingehen, erscheinen sie hier."),
             h("a", { class: "button", href: "#/hosts" }, "Host einrichten")]
          : h("p", {}, "Wähle einen längeren Zeitraum oder entferne die Filter.")));
      return;
    }
    const pctServer = d.requests ? (d.errors_5xx / d.requests) * 100 : 0;
    const pctBots = d.requests ? (d.bots / d.requests) * 100 : 0;
    body.append(h("div", { class: "tiles" },
      tile("Anfragen", fmtCompact(d.requests), state.hideBots ? "ohne Bots" : `davon ${fmtPct(pctBots)} Bots`),
      tile("Besucher", fmtCompact(d.visitors), "verschiedene IP-Adressen"),
      dataTile(d),
      tile("Serverfehler", fmtPct(pctServer), `${nf.format(d.errors_5xx)} × 5xx, ${nf.format(d.errors_4xx)} × 4xx`),
      tile("Antwortzeit (P95)", fmtMs(d.p95_ms), `im Schnitt ${fmtMs(d.avg_ms)}`),
      blockedTile()));

    const chartBox = h("div", { class: "chart" });
    body.append(h("section", { class: "card" },
      h("div", { class: "chart-head" },
        h("h2", {}, "Anfragen im Zeitverlauf"),
        h("div", { class: "legend" }, SERIES.map((x) => h("span", {}, h("i", { class: "swatch " + x.key }), x.label)))),
      chartBox,
      seriesTable(d)));
    drawChart(chartBox, d);

    body.append(trafficSection(d));

    body.append(geoSection(d));

    const unknownTag = (key) => (configured.size && key && !configured.has(key) ? h("span", { class: "tag", title: "Dieser Hostname ist nicht eingerichtet. Solche Anfragen erhalten eine 404." }, "unbekannt") : null);
    body.append(h("div", { class: "grid-top" },
      !state.host && topCard("Hosts", d.hosts, {
        label: (k) => k || "(ohne Hostname)",
        href: (k) => logLink({ host: k }),
        extra: (it) => unknownTag(it.key),
      }),
      topCard("Pfade", d.paths, { href: (k) => logLink({ q: k }) }),
      topCard("IP-Adressen", d.ips, { href: (k) => logLink({ ip: k }) }),
      topCard("Clients", d.clients, {}),
      topCard("HTTP-Versionen", d.protos, {}),
      topCard("Statuscodes", d.statuses, { href: (k) => logLink({ status: k }) }),
      topCard("Verweise", d.referers, {})));
  }

  // Gilt immer für alle Hosts und den aktuellen Moment, unabhängig von den Filtern.
  function blockedTile() {
    if (!lastSecurity) return null;
    const s = lastSecurity;
    const countries = s.mode === "allow" ? s.allowed : s.blocked;
    const parts = [];
    if (countries.length) parts.push(s.mode === "allow" ? `nur ${plural(countries.length, "Land", "Länder")} frei` : `dazu ${plural(countries.length, "Land", "Länder")}`);
    if (s.blocklist_networks) parts.push(`${nf.format(s.blocklist_networks)} Netze aus Blocklisten`);
    if (!s.guard.enabled) parts.push("Automatik aus");
    return h("a", { class: "card tile tile-link", href: "#/security" },
      h("div", { class: "label" }, "Gesperrte Adressen"),
      h("div", { class: "value" }, nf.format(s.bans_total)),
      h("div", { class: "sub" }, parts.join(", ") || "aktuell, alle Hosts"));
  }

  const uploadMissing = (d) => d.upload_since > d.from;

  function dataTile(d) {
    const part = (path, label, value) => h("div", { class: "data-part" },
      h("div", { class: "value" }, value),
      h("div", { class: "sub data-label" }, icon(path), label));
    return h("div", { class: "card tile", title: "Download: von deinen Diensten zu den Besuchern. Upload: von den Besuchern zu deinen Diensten." },
      h("div", { class: "label" }, "Datenmenge"),
      h("div", { class: "data-parts" }, part(ICONS.down, "Download", fmtBytes(d.bytes)), part(ICONS.up, "Upload", fmtBytes(d.bytes_in))),
      uploadMissing(d) ? h("div", { class: "sub" }, `Upload seit ${fmtDate.format(new Date(d.upload_since))}, ${fmtTime.format(new Date(d.upload_since))}`) : null);
  }

  // Download und Upload unterscheiden sich oft um ein Vielfaches. Zwei Diagramme mit eigener
  // Skala zeigen beide Verläufe, auf einer gemeinsamen Achse wäre der Upload kaum zu sehen.
  function trafficSection(d) {
    const fig = (key, title, total) => {
      const box = h("div", { class: "chart traffic", "data-key": key, "data-title": title });
      return h("figure", { class: "traffic-fig" },
        h("figcaption", {}, h("span", { class: "traffic-title" }, title), h("span", { class: "muted" }, fmtBytes(total))),
        box);
    };
    const section = h("section", { class: "card traffic-card" },
      h("div", { class: "chart-head" }, h("h2", {}, "Datenmenge im Zeitverlauf"),
        h("span", { class: "small muted" }, "Jedes Diagramm hat eine eigene Skala")),
      h("div", { class: "traffic-grid" }, fig("bytes", "Download", d.bytes), fig("bytes_in", "Upload", d.bytes_in)));
    requestAnimationFrame(() => section.querySelectorAll(".chart.traffic").forEach((box) => drawTraffic(box, d)));
    return section;
  }

  function drawTraffic(box, d) {
    const key = box.dataset.key;
    const title = box.dataset.title;
    const width = Math.max(box.clientWidth, 240);
    const height = 150;
    const m = { top: 8, right: 4, bottom: 22, left: 58 };
    const plotW = width - m.left - m.right;
    const plotH = height - m.top - m.bottom;
    const maxVal = d.series.reduce((mx, b) => Math.max(mx, b[key]), 0);
    const step = niceStep(maxVal, 3);
    const top = Math.max(step, Math.ceil(maxVal / step) * step);
    const y = (v) => m.top + plotH - (v / top) * plotH;
    const slot = plotW / d.series.length;
    const barW = Math.min(16, Math.max(2, slot - (slot > 6 ? 2 : 1)));
    const svg = s("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": `${title} im Zeitverlauf` });
    for (let v = 0; v <= top; v += step) {
      svg.append(s("line", { class: v === 0 ? "baseline" : "gridline", x1: m.left, x2: width - m.right, y1: y(v) + 0.5, y2: y(v) + 0.5 }));
      svg.append(s("text", { x: m.left - 8, y: y(v) + 4, "text-anchor": "end" }, fmtBytes(v)));
    }
    const labelEvery = Math.max(1, Math.ceil(d.series.length / Math.floor(plotW / 70)));
    const tip = h("div", { class: "tooltip", hidden: true });
    const notRecorded = (b) => key === "bytes_in" && bucketEnd(b, d) <= d.upload_since;
    d.series.forEach((b, i) => {
      if (i % labelEvery === 0) {
        const date = new Date(b.ts);
        svg.append(s("text", { x: m.left + slot * i + slot / 2, y: height - 5, "text-anchor": "middle" },
          d.bucket_ms >= 3 * 3600000 ? fmtDate.format(date) : fmtTime.format(date)));
      }
      const band = s("rect", { class: "band", x: m.left + slot * i, y: m.top, width: slot, height: plotH + 1 });
      const show = () => {
        band.setAttribute("class", "band on");
        tip.replaceChildren(
          h("div", { class: "when" }, bucketLabel(b, d)),
          h("div", { class: "row" }, h("b", {}, notRecorded(b) ? "–" : fmtBytes(b[key])), h("span", {}, notRecorded(b) ? "noch nicht erfasst" : title)));
        tip.hidden = false;
        const center = m.left + slot * i + slot / 2;
        let left = center + 12;
        if (left + tip.offsetWidth > width) left = center - tip.offsetWidth - 12;
        tip.style.transform = `translate(${Math.max(0, left)}px, ${m.top}px)`;
      };
      band.addEventListener("pointerenter", show);
      band.addEventListener("pointermove", show);
      band.addEventListener("pointerleave", () => { band.setAttribute("class", "band"); tip.hidden = true; });
      svg.append(band);
      const v = b[key];
      if (v > 0) {
        const x = m.left + slot * i + (slot - barW) / 2;
        const y1 = Math.min(y(v), m.top + plotH - 1);
        const yBottom = m.top + plotH;
        const r = Math.min(4, barW / 2, yBottom - y1);
        svg.append(s("path", { class: "fill-traffic", "pointer-events": "none",
          d: `M${x},${yBottom}V${y1 + r}Q${x},${y1} ${x + r},${y1}H${x + barW - r}Q${x + barW},${y1} ${x + barW},${y1 + r}V${yBottom}Z` }));
      }
    });
    box.replaceChildren(svg, tip);
  }

  function tile(label, value, sub) {
    return h("div", { class: "card tile" },
      h("div", { class: "label" }, label),
      h("div", { class: "value" }, value),
      h("div", { class: "sub" }, sub));
  }

  function topCard(title, items, opt) {
    const max = items.reduce((m, i) => Math.max(m, i.count), 0);
    const list = h("ol", { class: "top-list" }, items.map((it) => {
      const text = opt.label ? opt.label(it.key) : it.key;
      const nameEl = opt.href && it.key
        ? h("a", { href: opt.href(it.key), title: it.key }, text)
        : h("span", { title: it.key }, text);
      const bar = h("div", { class: "bar" });
      bar.style.width = (max ? (it.count / max) * 100 : 0) + "%";
      return h("li", { class: "top-row" },
        h("div", { class: "line" },
          h("div", { class: "name" }, opt.icon && opt.icon(it.key), nameEl, opt.extra && opt.extra(it)),
          h("span", { class: "count" }, nf.format(it.count))),
        h("div", { class: "track" }, bar));
    }));
    return h("section", { class: "card" }, h("h2", {}, title),
      items.length ? list : h("p", { class: "empty" }, "Keine Daten"));
  }

  // Die Länderdaten hängen von Host- und Bot-Filter ab, die Ansicht bleibt beim Aktualisieren erhalten.
  function geoSection(d) {
    const box = h("div", { class: "map-box" });
    const list = topCard("Länder", d.countries.slice(0, 10), {
      label: countryName,
      icon: flag,
      href: (k) => (k ? logLink({ country: k }) : null),
    });
    const buttons = [["world", "Welt"], ["europe", "Europa"]].map(([id, label]) => h("button", {
      type: "button", "aria-pressed": String(mapView === id),
      onclick: () => {
        mapView = id;
        try { localStorage.setItem("proxypanel-map", id); } catch { /* optional */ }
        buttons.forEach((b, i) => b.setAttribute("aria-pressed", String(i === (id === "world" ? 0 : 1))));
        draw();
      },
    }, label));
    const counts = new Map(d.countries.map((c) => [c.key, c.count]));
    const onMap = (world) => d.countries.filter((c) => world.countries[c.key]);
    const offMapBox = h("p", { class: "small muted map-off" });
    const legendBox = h("div", { class: "map-legend" });

    function draw() {
      loadWorld().then((world) => {
        const max = onMap(world).reduce((m, c) => Math.max(m, c.count), 0);
        const step = (n) => Math.max(1, Math.ceil((Math.log(n + 1) / Math.log(max + 1)) * 5));
        const vb = world[mapView];
        const tip = h("div", { class: "tooltip", hidden: true });
        const svg = s("svg", {
          viewBox: vb.join(" "), role: "img", preserveAspectRatio: "xMidYMid slice",
          "aria-label": "Weltkarte der Anfragen nach Land. Die Werte stehen auch in der Tabelle darunter.",
        });
        world.unnamed.forEach((p) => svg.append(s("path", { d: p, class: "m0" })));
        for (const [code, p] of Object.entries(world.countries)) {
          const n = counts.get(code);
          svg.append(s("path", { d: p, class: n ? "m" + step(n) : "m0", "data-c": code }));
        }
        const total = d.requests || 1;
        const showTip = (e) => {
          const code = e.target.getAttribute && e.target.getAttribute("data-c");
          if (!code) { tip.hidden = true; return; }
          const n = counts.get(code) || 0;
          tip.replaceChildren(
            h("div", { class: "when map-tip-name" }, flag(code), countryName(code)),
            h("div", { class: "row" }, h("b", {}, nf.format(n)), h("span", {}, `Anfragen (${fmtPct((n / total) * 100)})`)));
          tip.hidden = false;
          const r = box.getBoundingClientRect();
          const tw = tip.offsetWidth;
          let left = e.clientX - r.left + 12;
          if (left + tw > r.width) left = e.clientX - r.left - tw - 12;
          tip.style.transform = `translate(${Math.max(0, left)}px, ${Math.max(0, e.clientY - r.top - 40)}px)`;
        };
        svg.addEventListener("pointermove", showTip);
        svg.addEventListener("pointerdown", showTip);
        svg.addEventListener("pointerleave", () => { tip.hidden = true; });
        svg.addEventListener("click", (e) => {
          const code = e.target.getAttribute && e.target.getAttribute("data-c");
          if (code && counts.get(code)) location.hash = logLink({ country: code });
        });
        box.replaceChildren(svg, tip);

        legendBox.replaceChildren(
          h("span", {}, "wenige"),
          ...[1, 2, 3, 4, 5].map((i) => h("i", { class: "swatch map-s" + i })),
          h("span", {}, `${nf.format(max)} Anfragen`));
        const off = d.countries.filter((c) => !world.countries[c.key]);
        offMapBox.textContent = off.length
          ? "Nicht auf der Karte: " + off.map((c) => `${countryName(c.key)} ${nf.format(c.count)}`).join(", ")
          : "";
      }).catch((e) => {
        box.replaceChildren(h("p", { class: "empty" }, "Karte konnte nicht geladen werden: " + e.message));
      });
    }
    draw();

    return h("div", { class: "geo-grid" },
      h("section", { class: "card" },
        h("div", { class: "chart-head" },
          h("h2", {}, "Herkunft der Anfragen"),
          h("div", { class: "segmented", role: "group", "aria-label": "Kartenausschnitt" }, buttons)),
        box, legendBox, offMapBox,
        h("details", { class: "table-view" },
          h("summary", {}, "Alle Länder als Tabelle"),
          h("div", { class: "scroll" },
            h("table", { class: "compact" },
              h("thead", {}, h("tr", {}, h("th", {}, "Land"), h("th", { class: "num" }, "Anfragen"), h("th", { class: "num" }, "Download"))),
              h("tbody", {}, d.countries.map((c) => h("tr", {},
                h("td", {}, h("span", { class: "with-flag" }, flag(c.key), countryName(c.key))),
                h("td", { class: "num" }, nf.format(c.count)),
                h("td", { class: "num" }, fmtBytes(c.bytes))))))))),
      list);
  }

  // Ab 3 h folgen die Abschnitte der Ortszeit, am Tag der Zeitumstellung ist einer kürzer oder länger.
  function bucketEnd(b, d) {
    return b.end || b.ts + d.bucket_ms;
  }

  function bucketLabel(b, d) {
    const end = new Date(bucketEnd(b, d));
    const start = new Date(b.ts);
    if (d.bucket_ms >= 3600000) return `${fmtDate.format(start)} ${fmtTime.format(start)} bis ${fmtTime.format(end)}`;
    return `${fmtTime.format(start)} bis ${fmtTime.format(end)}`;
  }

  function seriesTable(d) {
    const rows = d.series.filter((b) => b.requests > 0).reverse();
    return h("details", { class: "table-view" },
      h("summary", {}, "Als Tabelle anzeigen"),
      h("div", { class: "scroll" },
        h("table", { class: "compact" },
          h("thead", {}, h("tr", {},
            h("th", {}, "Zeitraum"), h("th", { class: "num" }, "Gesamt"),
            SERIES.map((x) => h("th", { class: "num" }, x.key.slice(1))), h("th", { class: "num" }, "Download"), h("th", { class: "num" }, "Upload"))),
          h("tbody", {}, rows.map((b) => h("tr", {},
            h("td", { class: "nowrap" }, bucketLabel(b, d)),
            h("td", { class: "num" }, nf.format(b.requests)),
            SERIES.map((x) => h("td", { class: "num" }, nf.format(b[x.key]))),
            h("td", { class: "num" }, fmtBytes(b.bytes)),
            h("td", { class: "num" }, bucketEnd(b, d) <= d.upload_since ? "–" : fmtBytes(b.bytes_in))))))));
  }

  function drawChart(box, d) {
    const width = Math.max(box.clientWidth, 280);
    const height = width < 500 ? 180 : 240;
    const m = { top: 8, right: 4, bottom: 24, left: 46 };
    const plotW = width - m.left - m.right;
    const plotH = height - m.top - m.bottom;
    const maxVal = d.series.reduce((mx, b) => Math.max(mx, b.requests), 0);
    const step = niceStep(maxVal, 4);
    const top = Math.max(step, Math.ceil(maxVal / step) * step);
    const y = (v) => m.top + plotH - (v / top) * plotH;
    const slot = plotW / d.series.length;
    const barW = Math.min(24, Math.max(2, slot - (slot > 6 ? 3 : 1)));

    const svg = s("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": "Anfragen im Zeitverlauf nach Statusklasse" });
    for (let v = 0; v <= top; v += step) {
      svg.append(s("line", { class: v === 0 ? "baseline" : "gridline", x1: m.left, x2: width - m.right, y1: y(v) + 0.5, y2: y(v) + 0.5 }));
      svg.append(s("text", { x: m.left - 8, y: y(v) + 4, "text-anchor": "end" }, fmtAxis(v)));
    }
    const labelEvery = Math.max(1, Math.ceil(d.series.length / Math.floor(plotW / 70)));
    d.series.forEach((b, i) => {
      if (i % labelEvery === 0) {
        const date = new Date(b.ts);
        const longRange = d.bucket_ms >= 3 * 3600000;
        svg.append(s("text", { x: m.left + slot * i + slot / 2, y: height - 6, "text-anchor": "middle" },
          longRange ? fmtDate.format(date) : fmtTime.format(date)));
      }
    });

    const tip = h("div", { class: "tooltip", hidden: true });
    d.series.forEach((b, i) => {
      const x = m.left + slot * i + (slot - barW) / 2;
      const band = s("rect", { class: "band", x: m.left + slot * i, y: m.top, width: slot, height: plotH + 1 });
      band.addEventListener("pointerenter", () => { band.setAttribute("class", "band on"); showTip(b, i); });
      band.addEventListener("pointermove", () => showTip(b, i));
      band.addEventListener("pointerleave", () => { band.setAttribute("class", "band"); tip.hidden = true; });
      svg.append(band);
      let acc = 0;
      const present = SERIES.filter((x2) => b[x2.key] > 0);
      present.forEach((x2, idx) => {
        const v = b[x2.key];
        const y0 = y(acc);
        const y1 = y(acc + v);
        acc += v;
        const isTop = idx === present.length - 1;
        // 2-px-Lücke zwischen den Segmenten, sofern das Segment hoch genug ist.
        const segH = Math.max(1, y0 - y1 - (idx > 0 && y0 - y1 > 3 ? 2 : 0));
        const yBottom = y1 + segH;
        const r = isTop ? Math.min(4, barW / 2, segH) : 0;
        const path = `M${x},${yBottom}V${y1 + r}` + (r ? `Q${x},${y1} ${x + r},${y1}H${x + barW - r}Q${x + barW},${y1} ${x + barW},${y1 + r}` : `H${x + barW}`) + `V${yBottom}Z`;
        svg.append(s("path", { class: "fill-" + x2.key, d: path, "pointer-events": "none" }));
      });
    });
    box.replaceChildren(svg, tip);

    function showTip(b, i) {
      tip.replaceChildren(
        h("div", { class: "when" }, bucketLabel(b, d)),
        h("div", { class: "row" }, h("i", { class: "key" }), h("b", {}, nf.format(b.requests)), h("span", {}, "gesamt")),
        ...SERIES.map((x) => h("div", { class: "row" }, h("i", { class: "key " + x.key }), h("b", {}, nf.format(b[x.key])), h("span", {}, x.label))),
        h("div", { class: "row" }, h("i", { class: "key" }), h("b", {}, fmtBytes(b.bytes)), h("span", {}, "Download")),
        h("div", { class: "row" }, h("i", { class: "key" }), h("b", {}, bucketEnd(b, d) <= d.upload_since ? "–" : fmtBytes(b.bytes_in)), h("span", {}, "Upload")));
      tip.hidden = false;
      const tw = tip.offsetWidth;
      const center = m.left + slot * i + slot / 2;
      let left = center + 12;
      if (left + tw > width) left = center - tw - 12;
      tip.style.transform = `translate(${Math.max(0, left)}px, ${m.top}px)`;
    }
  }

  function redraw() {
    if (!lastStats || lastStats.requests === 0) return;
    const box = body.querySelector(".chart:not(.traffic)");
    if (box) drawChart(box, lastStats);
    body.querySelectorAll(".chart.traffic").forEach((x) => drawTraffic(x, lastStats));
  }
  let resizeTimer = null;
  const onResize = () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(redraw, 120); };
  window.addEventListener("resize", onResize);

  api("hosts").then((hosts) => {
    configured = new Set(hosts.flatMap((x) => x.domains));
    const domains = [...configured].sort();
    if (state.host && !configured.has(state.host)) domains.unshift(state.host);
    hostSelect.append(...domains.map((dm) => h("option", { value: dm }, dm)));
    hostSelect.value = state.host;
    if (lastStats) render(lastStats);
  }).catch(() => {});
  load();

  return () => {
    clearTimeout(timer);
    clearTimeout(resizeTimer);
    if (abort) abort.abort();
    window.removeEventListener("resize", onResize);
  };
}

// Die Kartendaten sind groß und ändern sich nie, sie werden nur einmal geladen.
let worldPromise = null;
function loadWorld() {
  if (!worldPromise) {
    worldPromise = fetch("world.json").then((r) => {
      if (!r.ok) throw new Error(`Fehler ${r.status}`);
      return r.json();
    }).catch((e) => { worldPromise = null; throw e; });
  }
  return worldPromise;
}

function niceStep(max, ticks) {
  if (max <= 0) return 1;
  const raw = max / ticks;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const n = raw / pow;
  const nice = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return Math.max(1, nice * pow);
}

// --- Zugriffe ------------------------------------------------------------

function viewLog(root, params) {
  const f = {
    host: params.get("host") || "",
    status: params.get("status") || "",
    ip: params.get("ip") || "",
    country: params.get("country") || "",
    q: params.get("q") || "",
    hideBots: params.get("hide_bots") === "1",
  };
  let live = true;
  let timer = null;
  let debounce = null;
  let newest = 0;
  let oldest = 0;
  let generation = 0;
  const openDetails = new Set();

  const tbody = h("tbody");
  const moreBtn = h("button", { onclick: loadOlder, hidden: true }, "Ältere laden");
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const emptyBox = h("div", { class: "card empty-state", hidden: true },
    h("h2", {}, "Keine passenden Zugriffe"),
    h("p", {}, "Hier erscheinen Anfragen, sobald sie über den Proxy laufen."));

  const hostSel = h("select", { "aria-label": "Host", onchange: () => { f.host = hostSel.value; restart(); } }, h("option", { value: "" }, "Alle Hosts"));
  const statusOptions = [["", "Alle Status"], ["2xx", "2xx Erfolg"], ["3xx", "3xx Weiterleitung"], ["4xx", "4xx Client-Fehler"], ["5xx", "5xx Server-Fehler"]];
  if (f.status && !statusOptions.some(([v]) => v === f.status)) statusOptions.push([f.status, "Status " + f.status]);
  const statusSel = h("select", { "aria-label": "Status", onchange: () => { f.status = statusSel.value; restart(); } },
    statusOptions.map(([v, l]) => h("option", { value: v }, l)));
  statusSel.value = f.status;
  const ipInput = h("input", { type: "search", placeholder: "IP-Adresse", "aria-label": "IP-Adresse", value: f.ip, oninput: () => { f.ip = ipInput.value.trim(); debounced(); } });
  const qInput = h("input", { type: "search", placeholder: "Pfad enthält …", "aria-label": "Pfad", value: f.q, oninput: () => { f.q = qInput.value; debounced(); } });
  const bots = h("input", { type: "checkbox", checked: f.hideBots, onchange: () => { f.hideBots = bots.checked; restart(); } });
  const countryChip = h("button", {
    type: "button", class: "chip", hidden: !f.country, title: "Filter entfernen",
    onclick: () => { f.country = ""; countryChip.hidden = true; restart(); },
  }, flag(f.country), `Land: ${countryName(f.country)} ×`);
  const liveDot = h("span", { class: "dot good pulse" });
  const liveText = h("span", {}, "Live");
  const liveBtn = h("button", {
    type: "button",
    "aria-pressed": "true",
    onclick: () => {
      live = !live;
      liveBtn.setAttribute("aria-pressed", String(live));
      liveDot.className = live ? "dot good pulse" : "dot";
      liveText.textContent = live ? "Live" : "Angehalten";
      clearTimeout(timer);
      if (live) poll();
    },
  }, liveDot, liveText);

  root.append(
    h("div", { class: "filters" }, countryChip, hostSel, statusSel, ipInput, qInput,
      h("label", { class: "check" }, bots, "Bots ausblenden"), liveBtn),
    errorBox,
    h("div", { class: "table-wrap" },
      h("table", { class: "log-table" },
        h("thead", {}, h("tr", {},
          h("th", {}, "Zeit"), h("th", {}, "Status"), h("th", {}, "Methode"), h("th", {}, "Host"), h("th", {}, "Pfad"),
          h("th", {}, "IP-Adresse"), h("th", {}, "Client"), h("th", { class: "num" }, "Größe"), h("th", { class: "num" }, "Dauer"))),
        tbody),
      h("div", { class: "log-foot" }, moreBtn)),
    emptyBox);

  function query(extra) {
    const q = new URLSearchParams();
    if (f.host) q.set("host", f.host);
    if (f.status) q.set("status", f.status);
    if (f.ip) q.set("ip", f.ip);
    if (f.country) q.set("country", f.country);
    if (f.q) q.set("q", f.q);
    if (f.hideBots) q.set("hide_bots", "1");
    for (const [k, v] of Object.entries(extra || {})) q.set(k, v);
    return q;
  }

  function syncUrl() { setHashParams("log", query()); }
  function debounced() { clearTimeout(debounce); debounce = setTimeout(restart, 300); }

  function rowEls(r, fresh) {
    const cls = statusClass(r.status);
    const row = h("tr", { class: "entry" + (fresh ? " fresh" : ""), tabIndex: 0, "aria-expanded": "false" },
      h("td", { class: "nowrap small" }, fmtStamp.format(new Date(r.ts))),
      h("td", {}, h("span", { class: "status" }, h("i", { class: "dot " + cls }), r.status || "–")),
      h("td", { class: "small" }, r.method),
      h("td", { class: "host", title: r.host }, r.host || "–"),
      h("td", { class: "path mono", title: r.path }, r.path),
      h("td", { class: "nowrap mono" }, h("span", { class: "with-flag", title: r.country ? countryName(r.country) : null }, flag(r.country), r.ip,
        r.country && r.country !== "LAN" ? h("span", { class: "muted" }, r.country) : null)),
      h("td", { class: "client small", title: r.client }, r.client, r.is_bot ? [" ", h("span", { class: "tag" }, "Bot")] : null),
      h("td", { class: "num small" }, fmtBytes(r.bytes)),
      h("td", { class: "num small" }, fmtMs(r.duration_ms)));
    const detail = h("tr", { class: "detail", hidden: true },
      h("td", { colSpan: 9 },
        h("dl", {},
          h("dt", {}, "Pfad"), h("dd", {}, h("code", {}, r.path)),
          h("dt", {}, "Protokoll"), h("dd", {}, r.proto),
          h("dt", {}, "Download"), h("dd", {}, fmtBytes(r.bytes)),
          h("dt", {}, "Upload"), h("dd", {}, fmtBytes(r.bytes_in)),
          h("dt", {}, "Land"), h("dd", {}, h("span", { class: "with-flag" }, flag(r.country), countryName(r.country))),
          h("dt", {}, "User-Agent"), h("dd", {}, r.ua || "–"),
          h("dt", {}, "Verweis"), h("dd", {}, r.referer || "–")),
        h("div", { class: "actions" },
          h("button", { onclick: () => applyFilter("ip", r.ip) }, "Nur diese IP-Adresse"),
          h("button", { onclick: () => applyFilter("host", r.host) }, "Nur dieser Host"))));
    const toggle = () => {
      detail.hidden = !detail.hidden;
      row.setAttribute("aria-expanded", String(!detail.hidden));
      if (detail.hidden) openDetails.delete(r.id); else openDetails.add(r.id);
    };
    row.addEventListener("click", toggle);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    return [row, detail];
  }

  function applyFilter(key, value) {
    f[key] = value;
    if (key === "ip") ipInput.value = value;
    if (key === "host") {
      if (![...hostSel.options].some((o) => o.value === value)) hostSel.append(h("option", { value }, value));
      hostSel.value = value;
    }
    restart();
  }

  function showError(e) {
    errorBox.textContent = "Zugriffe konnten nicht geladen werden: " + e.message;
    errorBox.hidden = false;
  }

  async function restart() {
    const gen = ++generation;
    clearTimeout(timer);
    syncUrl();
    try {
      const rows = await api("requests?" + query({ limit: 100 }));
      if (gen !== generation) return;
      errorBox.hidden = true;
      tbody.replaceChildren(...rows.flatMap((r) => rowEls(r)));
      newest = rows.length ? rows[0].id : newest;
      oldest = rows.length ? rows[rows.length - 1].id : 0;
      moreBtn.hidden = rows.length < 100;
      emptyBox.hidden = rows.length > 0;
    } catch (e) {
      if (gen === generation) showError(e);
    }
    if (gen === generation && live) timer = setTimeout(poll, 2000);
  }

  async function poll() {
    const gen = generation;
    try {
      const rows = await api("requests?" + query({ after: newest, limit: 200 }));
      if (gen !== generation) return;
      errorBox.hidden = true;
      if (rows.length) {
        newest = rows[0].id;
        if (!oldest) oldest = rows[rows.length - 1].id;
        tbody.prepend(...rows.flatMap((r) => rowEls(r, true)));
        emptyBox.hidden = true;
        // Liste begrenzen, geöffnete Details bleiben im oberen Bereich unberührt.
        while (tbody.children.length > 1200) { tbody.lastElementChild.remove(); tbody.lastElementChild.remove(); moreBtn.hidden = true; }
      }
    } catch (e) {
      if (gen === generation) showError(e);
    }
    if (gen === generation && live) timer = setTimeout(poll, 2000);
  }

  async function loadOlder() {
    moreBtn.disabled = true;
    try {
      const rows = await api("requests?" + query({ before: oldest, limit: 100 }));
      tbody.append(...rows.flatMap((r) => rowEls(r)));
      if (rows.length) oldest = rows[rows.length - 1].id;
      moreBtn.hidden = rows.length < 100;
    } catch (e) {
      showError(e);
    }
    moreBtn.disabled = false;
  }

  api("hosts").then((hosts) => {
    const domains = hosts.flatMap((x) => x.domains).sort();
    if (f.host && !domains.includes(f.host)) domains.unshift(f.host);
    hostSel.append(...domains.map((d) => h("option", { value: d }, d)));
    hostSel.value = f.host;
  }).catch(() => {});
  restart();

  return () => { generation++; clearTimeout(timer); clearTimeout(debounce); };
}

// --- Hosts ---------------------------------------------------------------

function hostToInput(x) {
  return {
    domains: x.domains, scheme: x.scheme, upstream_host: x.upstream_host, upstream_port: x.upstream_port,
    skip_verify: x.skip_verify, upstream_host_header: x.upstream_host_header, hsts: x.hsts, security_headers: x.security_headers,
    enabled: x.enabled, notes: x.notes,
    kind: x.kind, redirect_url: x.redirect_url, redirect_code: x.redirect_code, redirect_keep_path: x.redirect_keep_path,
    status_title: x.status_title, status_hosts: x.status_hosts,
    maintenance: x.maintenance, maintenance_bypass: x.maintenance_bypass, maintenance_text: x.maintenance_text,
    tls_min: x.tls_min, tls_bsi: x.tls_bsi, allow_http: x.allow_http, access_list_id: x.access_list_id, block_exploits: x.block_exploits,
  };
}

const KINDS = { proxy: "Reverse Proxy", redirect: "Weiterleitung", dead: "404-Host", status: "Statusseite" };

function viewHosts(root, params) {
  let hosts = [];
  let accessNames = new Map();
  let kindFilter = KINDS[params.get("kind")] ? params.get("kind") : "";
  let checks = new Map();
  let timer = null;
  let stopped = false;
  const body = h("div");
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  root.append(
    h("div", { class: "page-head" }, h("h1", {}, "Hosts"),
      h("button", { class: "primary", onclick: () => openHostDialog(null, reload, hosts, kindFilter) }, "Host hinzufügen")),
    errorBox, body);

  async function reload() {
    try {
      const [list, lists] = await Promise.all([api("hosts"), api("access-lists").catch(() => [])]);
      hosts = list;
      accessNames = new Map(lists.map((l) => [l.id, l.name]));
      errorBox.hidden = true;
      render();
      refreshChecks();
    } catch (e) {
      errorBox.textContent = e.message;
      errorBox.hidden = false;
    }
  }

  async function refreshChecks() {
    clearTimeout(timer);
    try {
      const list = await api("hosts/checks");
      if (stopped) return;
      checks = new Map(list.map((c) => [c.host_id, c]));
      render();
    } catch { /* nächster Versuch folgt */ }
    if (!stopped) timer = setTimeout(refreshChecks, 20000);
  }

  function certState(x) {
    if (!x.enabled) return h("div", { class: "state muted" }, "Deaktiviert");
    const c = checks.get(x.id);
    if (!c) return h("div", { class: "state muted" }, "Wird geprüft …");
    return c.domains.map((d) => {
      const prefix = c.domains.length > 1 ? d.domain + ": " : "";
      if (d.status === "ok") {
        const days = Math.round((d.not_after * 1000 - Date.now()) / 86400000);
        return h("div", { class: "state", title: "Ausgestellt von " + d.issuer },
          h("i", { class: "dot " + (days < 14 ? "warn" : "good") }),
          `${prefix}gültig bis ${fmtFull.format(new Date(d.not_after * 1000))}`);
      }
      return h("div", { class: "state", title: "Caddy holt das Zertifikat noch. Der Hostname muss per DNS auf diesen Server zeigen und Port 80 muss aus dem Internet erreichbar sein." },
        h("i", { class: "dot warn" }), `${prefix}Zertifikat ausstehend`);
    });
  }

  function upstreamState(x) {
    if (x.kind === "redirect") {
      return [h("div", { class: "target-line" }, x.redirect_url), h("div", { class: "small muted" }, `Status ${x.redirect_code}${x.redirect_keep_path ? ", Pfad bleibt erhalten" : ""}`)];
    }
    if (x.kind === "dead") return h("div", { class: "muted" }, "Antwortet mit 404");
    if (x.kind === "status") return h("div", {}, `${plural(x.status_hosts.length, "Dienst", "Dienste")} öffentlich sichtbar`);
    const target = `${x.scheme}://${x.upstream_host.includes(":") ? "[" + x.upstream_host + "]" : x.upstream_host}:${x.upstream_port}`;
    const c = checks.get(x.id);
    let dot = null;
    const known = x.enabled && c && c.upstream_known;
    if (known) dot = h("i", { class: "dot " + (c.upstream_up ? "good" : "bad") });
    return [
      h("div", { class: "state" }, dot, target),
      known && !c.upstream_up ? h("div", { class: "small", role: "note" }, c.upstream_error || "Ziel nicht erreichbar") : null,
    ];
  }

  function protection(x) {
    const parts = [];
    if (x.access_list_id) parts.unshift(accessNames.get(x.access_list_id) || "Zugriffsliste");
    if (x.block_exploits && x.kind === "proxy") parts.push("Angriffsfilter");
    if (x.hsts) parts.push("HSTS");
    if (x.tls_min === "1.3") parts.push("TLS 1.3");
    if (x.tls_bsi) parts.push("BSI");
    if (x.allow_http) parts.push("HTTP erlaubt");
    return parts.length ? parts.join(", ") : h("span", { class: "muted" }, "Öffentlich");
  }

  async function setMaintenance(x, maintenance) {
    errorBox.hidden = true;
    try {
      await api("hosts/" + x.id, { method: "PUT", body: { ...hostToInput(x), maintenance } });
      toast(maintenance ? `${x.domains[0]} zeigt jetzt die Wartungsseite` : `Wartung von ${x.domains[0]} beendet`);
    } catch (e) {
      errorBox.textContent = e.message;
      errorBox.hidden = false;
    }
    reload();
  }

  async function toggle(x, enabled) {
    try {
      await api("hosts/" + x.id, { method: "PUT", body: { ...hostToInput(x), enabled } });
      toast(enabled ? `${x.domains[0]} ist aktiv` : `${x.domains[0]} ist deaktiviert`);
    } catch (e) {
      errorBox.textContent = e.message;
      errorBox.hidden = false;
    }
    reload();
  }

  function render() {
    clear(body);
    const count = (kind) => hosts.filter((x) => x.kind === kind).length;
    const filterButton = (kind, label, n) => h("button", {
      type: "button",
      "aria-pressed": String(kindFilter === kind),
      onclick: () => {
        kindFilter = kind;
        setHashParams("hosts", new URLSearchParams(kind ? { kind } : {}));
        render();
      },
    }, `${label} (${n})`);
    body.append(h("div", { class: "filters" }, h("div", { class: "segmented kind-filter", role: "group", "aria-label": "Art" },
      filterButton("", "Alle", hosts.length),
      Object.entries(KINDS).map(([k, label]) => filterButton(k, label, count(k))))));
    const shown = kindFilter ? hosts.filter((x) => x.kind === kindFilter) : hosts;
    if (!shown.length) {
      const texts = {
        "": ["Noch keine Hosts", "Ein Host leitet eine Domain an einen Dienst in deinem Netz weiter. Lege ihn zunächst deaktiviert an und schalte ihn ein, wenn Port 80 und 443 auf diesen Server zeigen."],
        proxy: ["Noch keine Reverse Proxys", "Ein Reverse Proxy leitet eine Domain an einen Dienst in deinem Netz weiter."],
        redirect: ["Noch keine Weiterleitungen", "Eine Weiterleitung schickt Besucher einer Domain zu einer anderen Adresse, zum Beispiel von einer alten auf eine neue Domain."],
        dead: ["Noch keine 404-Hosts", "Ein 404-Host belegt eine Domain mit gültigem Zertifikat und antwortet immer mit „Nicht gefunden“. Das hilft bei Domains, die du besitzt, aber nicht nutzt."],
        status: ["Noch keine Statusseiten", "Eine Statusseite zeigt Besuchern öffentlich, welche deiner Dienste laufen. Sie enthält nur Domains und Zustände, keine internen Adressen."],
      }[kindFilter];
      body.append(h("div", { class: "card empty-state" },
        h("h2", {}, texts[0]), h("p", {}, texts[1]),
        h("button", { class: "primary", onclick: () => openHostDialog(null, reload, hosts, kindFilter) }, "Host hinzufügen")));
      return;
    }
    body.append(h("div", { class: "table-wrap" },
      h("table", { class: "host-table" },
        h("thead", {}, h("tr", {},
          h("th", {}, "Aktiv"), h("th", {}, "Domains"), h("th", {}, "Ziel"), h("th", {}, "Zertifikat"),
          h("th", { class: "hide-sm" }, "Zugriff"), h("th", {}, ""))),
        h("tbody", {}, shown.map((x) => {
          const sw = h("input", { type: "checkbox", checked: x.enabled, "aria-label": `${x.domains[0]} aktiv`, onchange: () => { sw.disabled = true; toggle(x, sw.checked); } });
          return h("tr", { class: x.enabled ? "" : "off" },
            h("td", {}, h("label", { class: "switch" }, sw, h("i"))),
            h("td", {},
              h("div", { class: "host-domains" }, x.domains.map((d) => h("a", { href: `#/log?host=${encodeURIComponent(d)}`, title: "Zugriffe ansehen" }, d))),
              x.kind !== "proxy" ? h("span", { class: "tag kind-tag" }, KINDS[x.kind]) : null,
              x.maintenance ? h("span", { class: "tag kind-tag maint-tag" }, x.maintenance_bypass ? "Wartung, intern erreichbar" : "Wartung") : null,
              x.notes ? h("div", { class: "small muted" }, x.notes) : null),
            h("td", { class: "nowrap" }, upstreamState(x)),
            h("td", {}, certState(x)),
            h("td", { class: "hide-sm small" }, protection(x)),
            h("td", {}, h("div", { class: "row-actions" },
              x.kind === "proxy" ? h("button", {
                class: "maint-button" + (x.maintenance ? " on" : ""),
                "aria-pressed": String(x.maintenance),
                "aria-label": `${x.domains[0]}: ${x.maintenance ? "Wartung beenden" : "Wartung starten"}`,
                title: x.maintenance ? "Wartung beenden" : "Wartung starten",
                onclick: () => setMaintenance(x, !x.maintenance),
              }, icon(ICONS.cone)) : null,
              h("button", { onclick: () => openHostDialog(x, reload, hosts) }, "Bearbeiten"),
              h("button", { class: "danger", "aria-label": `${x.domains[0]} löschen`, onclick: () => confirmDelete(x, reload) }, "Löschen"))));
        })))));
  }

  reload();
  return () => { stopped = true; clearTimeout(timer); };
}

function confirmDelete(x, done) {
  const err = h("div", { class: "form-error", role: "alert", hidden: true });
  const dlg = h("dialog", {},
    h("div", { class: "dialog-body" },
      h("h1", {}, `${x.domains[0]} löschen?`),
      h("p", {}, "Die Domain ist danach sofort nicht mehr erreichbar. Bisherige Zugriffsdaten bleiben erhalten."),
      err,
      h("div", { class: "dialog-foot" },
        h("button", { onclick: () => dlg.close() }, "Abbrechen"),
        h("button", {
          class: "danger-solid",
          onclick: async () => {
            try {
              await api("hosts/" + x.id, { method: "DELETE" });
              dlg.close();
              toast(`${x.domains[0]} wurde gelöscht`);
              done();
            } catch (e) {
              err.textContent = e.message;
              err.hidden = false;
            }
          },
        }, "Löschen"))));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

function openHostDialog(host, done, allHosts, defaultKind) {
  const x = host || { kind: defaultKind || "proxy", redirect_url: "", redirect_code: 302, redirect_keep_path: true, status_title: "", status_hosts: [], maintenance: false, maintenance_bypass: false, maintenance_text: "", tls_min: "1.2", tls_bsi: false, allow_http: false, access_list_id: 0, domains: [], scheme: "http", upstream_host: "", upstream_port: "", skip_verify: false, upstream_host_header: false, hsts: false, security_headers: "basic", access_mode: "public", enabled: false, notes: "" };
  const err = h("div", { class: "form-error", role: "alert", hidden: true });
  const domains = h("textarea", { id: "hd", rows: 2, placeholder: "app.example.de", value: x.domains.join("\n"), spellcheck: false });
  const scheme = h("select", { id: "hs", "aria-label": "Protokoll", onchange: syncScheme }, h("option", { value: "http" }, "http"), h("option", { value: "https" }, "https"));
  scheme.value = x.scheme;
  const upHost = h("input", { type: "text", id: "hh", placeholder: "192.168.10.20", value: x.upstream_host, "aria-label": "Ziel-Host", spellcheck: false });
  const upPort = h("input", { type: "number", id: "hp", min: 1, max: 65535, placeholder: "8080", value: x.upstream_port, "aria-label": "Ziel-Port" });
  const skip = h("input", { type: "checkbox", checked: x.skip_verify });
  const skipRow = h("label", { class: "check" }, skip, "Zertifikat des Ziels nicht prüfen (für selbstsignierte Zertifikate)");
  const hostHeader = h("input", { type: "checkbox", checked: x.upstream_host_header });
  const hsts = h("input", { type: "checkbox", checked: x.hsts });
  const forceHttps = h("input", { type: "checkbox", checked: !x.allow_http, onchange: syncHttps });
  const tlsMin = h("select", { id: "htm" },
    h("option", { value: "1.2" }, "TLS 1.2: passt für fast alle Geräte"),
    h("option", { value: "1.3" }, "TLS 1.3: nur aktuelle Geräte"));
  tlsMin.value = x.tls_min || "1.2";
  const tlsBsi = h("input", { type: "checkbox", checked: x.tls_bsi });
  const httpHint = h("div", { class: "hint" }, "Ohne HTTPS-Zwang ist der Dienst auch unverschlüsselt über Port 80 erreichbar. Nur für alte Geräte sinnvoll, die kein HTTPS können.");
  function syncHttps() {
    httpHint.hidden = forceHttps.checked;
    hsts.disabled = !forceHttps.checked;
    if (!forceHttps.checked) hsts.checked = false;
  }
  syncHttps();
  const secHeaders = h("select", { id: "hsec" },
    h("option", { value: "off" }, "Aus"),
    h("option", { value: "basic" }, "Standard: sicher für fast alle Anwendungen"),
    h("option", { value: "strict" }, "Streng: auch gegen Einbetten, ohne Kamera und Standort"));
  secHeaders.value = x.security_headers || "basic";
  const accessList = h("select", { id: "hal", onchange: syncAccessList }, h("option", { value: "0" }, "Keine: öffentlich erreichbar"));
  if (x.access_list_id) accessList.append(h("option", { value: String(x.access_list_id) }, "Wird geladen …"));
  accessList.value = String(x.access_list_id || 0);
  const accessListField = h("div", { class: "field" }, h("label", { for: "hal" }, "Zugriffsliste"), accessList,
    h("div", { class: "hint" }, "Ohne Liste kann jeder mit dem Link den Dienst aufrufen. Listen, auch „Intern“ mit deinen internen Netzen, bearbeitest du unter Zugriffslisten."));
  const accessListWarn = h("div", { class: "hint" }, "Apps und Schnittstellen können sich auf der Login-Seite nicht anmelden. Sie brauchen eine erlaubte IP-Adresse mit „Eine Bedingung genügt“.");
  const listsWithUsers = new Set();
  api("access-lists").then((lists) => {
    const current = accessList.value;
    lists.forEach((l) => { if (l.users.length) listsWithUsers.add(String(l.id)); });
    accessList.replaceChildren(h("option", { value: "0" }, "Keine: öffentlich erreichbar"), ...lists.map((l) => h("option", { value: String(l.id) }, l.name)));
    accessList.value = current;
    syncAccessList();
  }).catch(() => {});
  const notes = h("input", { type: "text", id: "hn", value: x.notes, maxLength: 500 });
  const enabled = h("input", { type: "checkbox", checked: x.enabled });
  const submit = h("button", { class: "primary", type: "submit" }, "Speichern");

  const maintenance = h("input", { type: "checkbox", checked: x.maintenance, onchange: syncMaintenance });
  const maintenanceBypass = h("input", { type: "checkbox", checked: x.maintenance_bypass });
  const maintenanceText = h("textarea", { id: "hmt", rows: 2, maxLength: 1000, value: x.maintenance_text, placeholder: "Zum Beispiel: Wir sind gegen 18 Uhr wieder da." });
  const maintenanceDetails = h("div", { class: "field-group" },
    h("label", { class: "check" }, maintenanceBypass, "Aus internen Netzen weiter normal erreichbar"),
    h("div", { class: "field" }, h("label", { for: "hmt" }, "Text für diesen Host"), maintenanceText,
      h("div", { class: "hint" }, "Leer lassen für den Text von der Seite Fehlerseiten.")));
  function syncMaintenance() { maintenanceDetails.hidden = !maintenance.checked; }
  syncMaintenance();
  let maintenanceBlock = null;

  const blockExploits = h("input", { type: "checkbox", checked: x.block_exploits });
  const exploitRow = h("div", { class: "field-group" },
    h("label", { class: "check" }, blockExploits, "Häufige Angriffe blockieren (Block Common Exploits)"),
    h("div", { class: "hint" }, "Antwortet mit 403 auf typische SQL- und Datei-Injection, bekannte Angriffs- und Spam-Muster und einige Werkzeuge, Regeln wie in Nginx Proxy Manager. Dazu auf .git, .env und wp-config.php. Das kann selten auch echte Anfragen treffen, etwa eine unkodierte Adresse wie ?redirect=http://…"));
  const kind = h("select", { id: "hk", onchange: syncKind }, Object.entries(KINDS).map(([k, label]) => h("option", { value: k }, label)));
  kind.value = x.kind;
  const kindHint = h("div", { class: "hint" });
  const redirectUrl = h("input", { type: "text", id: "hru", placeholder: "https://neue-domain.de", value: x.redirect_url, spellcheck: false });
  const redirectCode = h("select", { id: "hrc" },
    h("option", { value: "302" }, "302: vorübergehend"),
    h("option", { value: "301" }, "301: dauerhaft"),
    h("option", { value: "307" }, "307: vorübergehend, Methode bleibt"),
    h("option", { value: "308" }, "308: dauerhaft, Methode bleibt"));
  redirectCode.value = String(x.redirect_code || 302);
  const redirectKeep = h("input", { type: "checkbox", checked: x.redirect_keep_path });
  const redirectBlock = h("div", { class: "field-group" },
    h("div", { class: "field" }, h("label", { for: "hru" }, "Ziel-Adresse"), redirectUrl),
    h("div", { class: "field" }, h("label", { for: "hrc" }, "Status"), redirectCode,
      h("div", { class: "hint" }, "Browser merken sich 301 und 308 sehr lange. Nimm 302, solange du nicht ganz sicher bist.")),
    h("label", { class: "check" }, redirectKeep, "Pfad und Abfrage an die Ziel-Adresse anhängen"));
  const statusTitle = h("input", { type: "text", id: "hst", placeholder: "Status", value: x.status_title, maxLength: 80 });
  const statusPicks = (allHosts || []).filter((o) => o.kind === "proxy").map((o) => {
    const box = h("input", { type: "checkbox", checked: x.status_hosts.includes(o.id), value: String(o.id) });
    return { box, id: o.id, row: h("label", { class: "check country-row" }, box, h("span", { class: "country-name" }, o.domains[0]), o.enabled ? null : h("span", { class: "small muted count" }, "deaktiviert")) };
  });
  const statusBlock = h("div", { class: "field-group" },
    h("div", { class: "field" }, h("label", { for: "hst" }, "Titel der Seite"), statusTitle),
    h("div", { class: "field" }, h("div", { class: "field-label" }, "Angezeigte Dienste"),
      statusPicks.length ? h("div", { class: "status-pick" }, statusPicks.map((p) => p.row)) : h("div", { class: "hint" }, "Es gibt noch keinen Reverse Proxy."),
      h("div", { class: "hint" }, "Besucher sehen die Domain und den Zustand, nie das Ziel oder interne Adressen.")));

  function syncScheme() { skipRow.hidden = scheme.value !== "https"; }
  syncScheme();

  const lines = (t) => t.value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean);

  function syncAccessList() {
    const on = listsWithUsers.has(accessList.value);
    const noAuth = kind.value === "redirect" || kind.value === "dead";
    accessListWarn.hidden = !on || noAuth;
  }
  let targetField = null;
  let hostHeaderRow = null;
  function syncKind() {
    const k = kind.value;
    exploitRow.hidden = k !== "proxy";
    kindHint.textContent = {
      proxy: "Leitet die Domain an einen Dienst in deinem Netz weiter.",
      redirect: "Schickt Besucher der Domain zu einer anderen Adresse.",
      dead: "Belegt die Domain mit gültigem Zertifikat und antwortet immer mit 404.",
      status: "Zeigt öffentlich, welche deiner Dienste laufen.",
    }[k];
    if (targetField) targetField.hidden = k !== "proxy";
    if (maintenanceBlock) maintenanceBlock.hidden = k !== "proxy";
    if (hostHeaderRow) hostHeaderRow.hidden = k !== "proxy";
    accessListField.hidden = k === "redirect" || k === "dead";
    syncAccessList();
    redirectBlock.hidden = k !== "redirect";
    statusBlock.hidden = k !== "status";
  }

  const dlg = h("dialog", { "aria-labelledby": "hostdlg" }, h("form", {
    class: "dialog-body",
    onsubmit: async (e) => {
      e.preventDefault();
      err.hidden = true;
      submit.disabled = true;
      const body = {
        domains: lines(domains), scheme: scheme.value, upstream_host: upHost.value.trim(),
        upstream_port: Number(upPort.value) || 0, skip_verify: scheme.value === "https" && skip.checked,
        upstream_host_header: hostHeader.checked, hsts: hsts.checked, tls_min: tlsMin.value, tls_bsi: tlsBsi.checked, allow_http: !forceHttps.checked, block_exploits: blockExploits.checked, security_headers: secHeaders.value,
        enabled: enabled.checked, notes: notes.value,
        access_list_id: kind.value === "redirect" || kind.value === "dead" ? 0 : Number(accessList.value), kind: kind.value, redirect_url: redirectUrl.value.trim(), redirect_code: Number(redirectCode.value), redirect_keep_path: redirectKeep.checked,
        status_title: statusTitle.value, status_hosts: statusPicks.filter((p) => p.box.checked).map((p) => p.id),
        maintenance: maintenance.checked, maintenance_bypass: maintenanceBypass.checked, maintenance_text: maintenanceText.value,
      };
      try {
        if (host) await api("hosts/" + host.id, { method: "PUT", body });
        else await api("hosts", { method: "POST", body });
        dlg.close();
        toast("Gespeichert und in Caddy übernommen");
        done();
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
        err.scrollIntoView({ block: "nearest" });
        submit.disabled = false;
      }
    },
  },
    h("h1", { id: "hostdlg" }, host ? "Host bearbeiten" : "Host hinzufügen"),
    err,
    h("div", { class: "field" }, h("label", { for: "hk" }, "Art"), kind, kindHint),
    h("div", { class: "field" },
      h("label", { for: "hd" }, "Domains"), domains,
      h("div", { class: "hint" }, "Eine pro Zeile. Der Name muss per DNS auf diesen Server zeigen.")),
    (targetField = h("div", { class: "field" },
      h("div", { class: "field-label" }, "Ziel"),
      h("div", { class: "row-3" }, scheme, upHost, upPort),
      skipRow)),
    redirectBlock,
    statusBlock,
    h("label", { class: "check" }, enabled, "Aktiv (Caddy holt dann sofort das Zertifikat)"),
    (maintenanceBlock = h("fieldset", {},
      h("legend", {}, "Wartung"),
      h("label", { class: "check" }, maintenance, "Wartungsseite statt des Dienstes anzeigen"),
      h("div", { class: "hint" }, "Während der Wartung gibt es keine Prüfung und keine Ausfallmeldungen."),
      maintenanceDetails)),
    h("fieldset", {},
      h("legend", {}, "Zugriff"),
      accessListField,
      accessListWarn,
      exploitRow),
    h("fieldset", {},
      h("legend", {}, "Verschlüsselung"),
      h("label", { class: "check" }, forceHttps, "HTTPS erzwingen"),
      httpHint,
      h("label", { class: "check" }, hsts, "HSTS senden (Browser erzwingen ein Jahr lang HTTPS)"),
      h("div", { class: "field" }, h("label", { for: "htm" }, "TLS-Mindestversion"), tlsMin),
      h("label", { class: "check" }, tlsBsi, "An BSI TR-02102-2 (2026-01) ausrichten"),
      h("div", { class: "hint" }, "TLS 1.2 nur noch mit AES-GCM und Forward Secrecy, Schlüsseleinigung nur mit den Kurven P-256, P-384 und P-521. Dadurch entfällt die quantensichere Schlüsseleinigung, die Browser sonst nutzen, weil das BSI sie noch nicht empfiehlt. Volle Konformität ist nicht möglich: TLS 1.3 bietet weiter auch ChaCha20 an, das lässt sich in Caddy nicht abschalten.")),
    h("fieldset", {},
      h("legend", {}, "Erweitert"),
      h("div", { class: "field" }, h("label", { for: "hsec" }, "Sicherheits-Header"), secHeaders,
        h("div", { class: "hint" }, "Header, die die Anwendung selbst sendet, bleiben unverändert. „Streng“ verhindert das Einbetten in andere Seiten, zum Beispiel in ein Home-Assistant-Dashboard.")),
      (hostHeaderRow = h("label", { class: "check" }, hostHeader, "Host-Header auf das Ziel setzen (nötig bei manchen externen Diensten)")),
      h("div", { class: "field" }, h("label", { for: "hn" }, "Notiz"), notes)),
    h("div", { class: "dialog-foot" },
      h("button", { type: "button", onclick: () => dlg.close() }, "Abbrechen"),
      submit)));
  syncKind();
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  if (!host) domains.focus();
}

// --- Verfügbarkeit -------------------------------------------------------

// Rundet ab, damit ein Ausfall nie als 100 % erscheint.
function fmtUptime(v) {
  if (v === null || v === undefined) return "–";
  if (v >= 100) return "100 %";
  return (Math.floor(v * 100) / 100).toLocaleString("de-DE", { maximumFractionDigits: 2 }) + " %";
}

function fmtDuration(ms) {
  const min = Math.max(1, Math.round(ms / 60000));
  if (min < 60) return `${min} Min.`;
  const hours = Math.floor(min / 60);
  if (hours < 48) return `${hours} Std. ${min % 60} Min.`;
  return `${Math.floor(hours / 24)} Tage ${hours % 24} Std.`;
}

function healthRank(x) {
  if (!x.enabled) return 4;
  if (x.maintenance) return 2;
  if (!x.known) return 3;
  if (!x.up) return 0;
  return x.fails > 0 ? 1 : 2;
}

function healthLabel(x, now) {
  if (!x.enabled) return { cls: "", text: "Deaktiviert", sub: "" };
  if (x.maintenance) return { cls: "maint", text: "Wartung", sub: "Keine Prüfung während der Wartung" };
  if (!x.known) return { cls: "warn", text: "Wird geprüft", sub: "" };
  if (!x.up) return { cls: "bad", text: "Ausgefallen", sub: `${x.error || "Fehler"}, seit ${fmtDuration(now - x.since)}` };
  if (x.fails > 0) return { cls: "warn", text: "Unsicher", sub: `${x.error || "Fehler"}, wird nachgeprüft` };
  return { cls: "good", text: "Erreichbar", sub: `HTTP ${x.status}, ${fmtMs(x.latency_ms)}` };
}

function healthTimeline(x) {
  const down = x.timeline.filter((b) => b.total > 0 && b.ok < b.total).length;
  const measured = x.timeline.filter((b) => b.total > 0).length;
  return h("div", {
    class: "timeline", role: "img",
    "aria-label": measured ? `Letzte 24 Stunden: ${down} von ${measured} Abschnitten mit Fehlern` : "Noch keine Messwerte",
  }, x.timeline.map((b) => {
    const start = new Date(b.ts);
    let cls = "none", text = "keine Messung";
    if (b.total > 0) {
      const failed = b.total - b.ok;
      cls = failed === 0 ? "ok" : failed === b.total ? "down" : "partial";
      text = failed === 0 ? `alle ${b.total} Prüfungen ok` : `${failed} von ${b.total} Prüfungen fehlgeschlagen`;
    }
    return h("i", { class: cls, title: `${fmtTime.format(start)} Uhr: ${text}` });
  }));
}

function viewHealth(root) {
  let timer = null;
  let stopped = false;
  const summary = h("p", { class: "muted" });
  const body = h("div");
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  root.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Verfügbarkeit"), summary)),
    errorBox, body);

  function render(d) {
    const active = d.hosts.filter((x) => x.enabled);
    const down = active.filter((x) => x.known && !x.up);
    const open = active.filter((x) => !x.known || (x.up && x.fails > 0));
    const parts = [];
    if (down.length) parts.push(`${down.length} von ${active.length} Hosts ausgefallen`);
    if (open.length) parts.push(`${open.length} ${open.length === 1 ? "wird" : "werden"} gerade geprüft`);
    summary.textContent = !active.length ? ""
      : parts.length ? parts.join(", ") + "."
      : `Alle ${active.length} Hosts erreichbar. Prüfung jede Minute.`;
    clear(body);
    if (!d.hosts.length) {
      body.append(h("div", { class: "card empty-state" },
        h("h2", {}, "Noch keine Hosts"),
        h("p", {}, "Sobald ein Host aktiv ist, wird sein Ziel jede Minute geprüft."),
        h("a", { class: "button", href: "#/hosts" }, "Host einrichten")));
      return;
    }
    const sorted = [...d.hosts].sort((a, b) => healthRank(a) - healthRank(b) || a.domains[0].localeCompare(b.domains[0]));
    body.append(h("div", { class: "table-wrap" },
      h("table", { class: "health-table" },
        h("thead", {}, h("tr", {},
          h("th", {}, "Host"), h("th", {}, "Status"), h("th", { class: "timeline-head" }, "Letzte 24 Stunden"),
          h("th", { class: "num" }, "24 Std."), h("th", { class: "num" }, "7 Tage"), h("th", { class: "num" }, "30 Tage"), h("th", { class: "num" }, "Ø Antwort"))),
        h("tbody", {}, sorted.map((x) => {
          const st = healthLabel(x, d.now);
          return h("tr", { class: x.enabled ? "" : "off" },
            h("td", {},
              h("div", { class: "host-domains" }, x.domains.map((dm) => h("a", { href: `#/log?host=${encodeURIComponent(dm)}`, title: "Zugriffe ansehen" }, dm))),
              h("div", { class: "small muted target" }, x.target)),
            h("td", { class: "status-cell" },
              h("div", { class: "state" }, h("i", { class: "dot " + st.cls }), st.text),
              st.sub ? h("div", { class: "small muted" }, st.sub) : null),
            h("td", { class: "timeline-cell" }, x.enabled ? healthTimeline(x) : null),
            h("td", { class: "num", "data-label": "24 Std." }, fmtUptime(x.uptime_24h)),
            h("td", { class: "num", "data-label": "7 Tage" }, fmtUptime(x.uptime_7d)),
            h("td", { class: "num", "data-label": "30 Tage" }, fmtUptime(x.uptime_30d)),
            h("td", { class: "num", "data-label": "Ø Antwort" }, x.avg_ms === null ? "–" : fmtMs(x.avg_ms)));
        }))),
      ),
      h("div", { class: "legend timeline-legend" },
        h("span", {}, h("i", { class: "swatch t-ok" }), "Alle Prüfungen ok"),
        h("span", {}, h("i", { class: "swatch t-partial" }), "Teilweise fehlgeschlagen"),
        h("span", {}, h("i", { class: "swatch t-down" }), "Ausgefallen"),
        h("span", {}, h("i", { class: "swatch t-none" }), "Keine Messung")));

    // Das nächste Ereignis eines Hosts in der Zeit beendet einen Ausfall.
    const events = h("section", { class: "card events" }, h("h2", {}, "Ausfälle und Erholungen"));
    if (!d.events.length) {
      events.append(h("p", { class: "empty" }, "Bisher keine Ausfälle erfasst."));
    } else {
      const startOfOutage = new Map();
      [...d.events].reverse().forEach((e) => {
        if (!e.up) startOfOutage.set(e.host_id, e.ts);
        else if (startOfOutage.has(e.host_id)) { e.lasted = e.ts - startOfOutage.get(e.host_id); startOfOutage.delete(e.host_id); }
      });
      events.append(h("ol", { class: "event-list" }, d.events.map((e) => h("li", {},
        h("span", { class: "small muted nowrap" }, fmtStamp.format(new Date(e.ts))),
        h("span", { class: "state" }, h("i", { class: "dot " + (e.up ? "good" : "bad") }), e.up ? "Wieder erreichbar" : "Ausgefallen"),
        h("span", { class: "event-host" }, e.domain || "gelöschter Host"),
        h("span", { class: "small muted" }, e.up ? (e.lasted ? `nach ${fmtDuration(e.lasted)}` : "") : e.detail)))));
    }
    body.append(events);
  }

  async function load() {
    clearTimeout(timer);
    try {
      const d = await api("health");
      if (stopped) return;
      errorBox.hidden = true;
      render(d);
    } catch (e) {
      if (stopped) return;
      errorBox.textContent = "Verfügbarkeit konnte nicht geladen werden: " + e.message;
      errorBox.hidden = false;
    }
    if (!stopped) timer = setTimeout(load, 20000);
  }
  load();
  return () => { stopped = true; clearTimeout(timer); };
}

// --- Einstellungen -------------------------------------------------------

function viewSettings(root) {
  root.append(h("div", { class: "page-head" }, h("h1", {}, "Einstellungen")));
  const grid = h("div", { class: "settings" });
  root.append(grid);

  // Passwort
  const pErr = h("div", { class: "form-error", role: "alert", hidden: true });
  const cur = h("input", { type: "password", id: "pc", autocomplete: "current-password", required: true });
  const nw = h("input", { type: "password", id: "pn", autocomplete: "new-password", required: true, minLength: 12, maxLength: 72 });
  const pwForm = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      pErr.hidden = true;
      try {
        await api("password", { method: "POST", body: { current: cur.value, new: nw.value } });
        me.must_change_password = false;
        cur.value = nw.value = "";
        toast("Passwort geändert");
      } catch (ex) {
        pErr.textContent = ex.message;
        pErr.hidden = false;
      }
    },
  },
    pErr,
    h("div", { class: "field" }, h("label", { for: "pc" }, "Aktuelles Passwort"), cur),
    h("div", { class: "field" }, h("label", { for: "pn" }, "Neues Passwort"), nw, h("div", { class: "hint" }, "Mindestens 12 Zeichen.")),
    h("div", {}, h("button", { class: "primary", type: "submit" }, "Passwort ändern")));

  // Allgemein
  const sErr = h("div", { class: "form-error", role: "alert", hidden: true });
  const email = h("input", { type: "email", id: "se" });
  const retention = h("input", { type: "number", id: "sr", min: 1, max: 365 });
  const proxies = h("textarea", { id: "sp", rows: 2, placeholder: "Leer lassen, wenn kein weiterer Proxy davor sitzt", spellcheck: false });
  let currentSettings = null;
  const listOf = (t) => t.value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean);
  async function putSettings(changes) {
    currentSettings = await api("settings", { method: "PUT", body: { ...currentSettings, ...changes } });
    return currentSettings;
  }
  const sForm = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      sErr.hidden = true;
      try {
        await putSettings({
          acme_email: email.value,
          retention_days: Number(retention.value) || 0,
          trusted_proxies: listOf(proxies),
        });
        toast("Einstellungen gespeichert");
      } catch (ex) {
        sErr.textContent = ex.message;
        sErr.hidden = false;
      }
    },
  },
    sErr,
    h("div", { class: "field" }, h("label", { for: "se" }, "E-Mail für Let's Encrypt"), email,
      h("div", { class: "hint" }, "Optional. Darüber meldet sich die Zertifizierungsstelle bei Problemen.")),
    h("div", { class: "field" }, h("label", { for: "sr" }, "Zugriffsdaten aufbewahren (Tage)"), retention,
      h("div", { class: "hint" }, "Die Daten enthalten IP-Adressen. Ältere Einträge werden stündlich gelöscht.")),
    h("div", { class: "field" }, h("label", { for: "sp" }, "Vertrauenswürdige Proxys"), proxies,
      h("div", { class: "hint" }, "Nur nötig hinter Cloudflare oder einem anderen Proxy. Dann wird die echte Client-IP aus X-Forwarded-For übernommen.")),
    h("div", {}, h("button", { class: "primary", type: "submit" }, "Speichern")));

  // System
  const facts = h("dl", { class: "facts" });
  // Standardseite
  const dErr = h("div", { class: "form-error", role: "alert", hidden: true });
  const dAction = h("select", { id: "da", onchange: syncDefault },
    h("option", { value: "404" }, "Fehlerseite 404"),
    h("option", { value: "page" }, "Eigene Seite"),
    h("option", { value: "redirect" }, "Weiterleiten"),
    h("option", { value: "drop" }, "Verbindung schließen"));
  const dHtml = h("textarea", { id: "dh", rows: 8, spellcheck: false, placeholder: "<h1>Willkommen</h1>" });
  const dUrl = h("input", { type: "text", id: "du", placeholder: "https://www.example.de/", spellcheck: false });
  const dHtmlField = h("div", { class: "field" }, h("label", { for: "dh" }, "HTML der Seite"), dHtml, h("div", { class: "hint" }, "Höchstens 64 KB. Bilder und Schriften müssen eingebettet oder von außen geladen werden."));
  const dUrlField = h("div", { class: "field" }, h("label", { for: "du" }, "Ziel der Weiterleitung"), dUrl);
  const dHint = h("div", { class: "hint" });
  function syncDefault() {
    dHtmlField.hidden = dAction.value !== "page";
    dUrlField.hidden = dAction.value !== "redirect";
    dHint.textContent = dAction.value === "drop"
      ? "Auf Port 80 wird die Verbindung getrennt, auf Port 443 scheitert schon der Verbindungsaufbau. Scanner sehen so möglichst wenig. Anfragen auf Port 443 erscheinen dann nicht in den Zugriffen."
      : "Auf Port 443 zeigt der Browser zuerst eine Zertifikatswarnung, weil es für unbekannte Namen kein gültiges Zertifikat geben kann. Auf Port 80 erscheint die Antwort direkt.";
  }
  syncDefault();
  const dForm = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      dErr.hidden = true;
      try {
        await putSettings({ default_action: dAction.value, default_html: dHtml.value, default_redirect: dUrl.value });
        toast("Standardseite gespeichert und in Caddy übernommen");
      } catch (ex) {
        dErr.textContent = ex.message;
        dErr.hidden = false;
      }
    },
  },
    h("p", { class: "hint" }, "Diese Antwort erhält jeder, der Port 80 oder 443 mit einem Namen oder einer IP-Adresse aufruft, für die kein Host eingerichtet ist."),
    dErr,
    h("div", { class: "field" }, h("label", { for: "da" }, "Antwort"), dAction, dHint),
    dHtmlField, dUrlField,
    h("div", {}, h("button", { class: "primary", type: "submit" }, "Speichern")));

  grid.append(
    notifyCard(),
    h("section", { class: "card" }, h("h2", {}, "Standardseite"), dForm),
    h("section", { class: "card" }, h("h2", {}, "Allgemein"), sForm),
    h("section", { class: "card" }, h("h2", {}, "Passwort"), pwForm),
    h("section", { class: "card" }, h("h2", {}, "System"), facts));

  api("settings").then((v) => {
    currentSettings = v;
    email.value = v.acme_email;
    retention.value = v.retention_days;
    proxies.value = v.trusted_proxies.join("\n");
    dAction.value = v.default_action;
    dHtml.value = v.default_html;
    dUrl.value = v.default_redirect;
    syncDefault();
  }).catch((e) => { sErr.textContent = e.message; sErr.hidden = false; });

  api("status").then((v) => {
    facts.replaceChildren(
      h("dt", {}, "Caddy"), h("dd", {}, h("i", { class: "dot " + (v.caddy_ok ? "good" : "bad") }), v.caddy_ok ? "Läuft" : "Nicht erreichbar"),
      h("dt", {}, "Länder-Erkennung"), h("dd", {}, h("i", { class: "dot " + (v.geoip ? "good" : "warn") }), v.geoip ? "Aktiv" : "Datenbank fehlt"),
      h("dt", {}, "Gespeicherte Zugriffe"), h("dd", {}, nf.format(v.rows)),
      h("dt", {}, "Ältester Eintrag"), h("dd", {}, v.oldest_ts ? fmtFull.format(new Date(v.oldest_ts)) : "–"),
      h("dt", {}, "Datenbankgröße"), h("dd", {}, fmtBytes(v.db_bytes)));
  }).catch(() => {});
}

// --- Updates -------------------------------------------------------------

const UPDATE_ACTIONS = {
  check: "Prüfung", security: "Sicherheitsupdates", all: "Alle Updates",
  caddy: "Caddy", panel: "PK95 Proxy", geoip: "Länder-Datenbank", firewall: "Ländersperre",
};

function confirmAction(title, text, label, onConfirm) {
  const dlg = h("dialog", {},
    h("div", { class: "dialog-body" },
      h("h1", {}, title), h("p", {}, text),
      h("div", { class: "dialog-foot" },
        h("button", { onclick: () => dlg.close() }, "Abbrechen"),
        h("button", { class: "primary", onclick: () => { dlg.close(); onConfirm(); } }, label))));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

function viewUpdates(root) {
  let timer = null;
  let stopped = false;
  let data = null;
  let wasBusy = false;
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const body = h("div");
  root.append(h("div", { class: "page-head" }, h("h1", {}, "Updates")), errorBox, body);

  async function request(action) {
    errorBox.hidden = true;
    try {
      await api("updates/request", { method: "POST", body: { action } });
      wasBusy = true;
      await load();
    } catch (e) {
      errorBox.textContent = e.message;
      errorBox.hidden = false;
    }
  }

  function askApply(action, count) {
    const texts = {
      security: `${count} Sicherheitsupdates werden installiert. Dienste können dabei kurz neu starten.`,
      all: `${count} Updates werden installiert. Caddy und andere Dienste können dabei kurz neu starten, bestehende Verbindungen brechen dann ab.`,
      caddy: "Caddy startet dabei kurz neu, bestehende Verbindungen brechen ab. Startet die neue Version nicht, wird die alte wiederhergestellt.",
      panel: "Das Panel wird mit der neuesten Go-Version und aktuellen Bibliotheken neu gebaut. Das dauert etwa eine Minute und erzeugt kurz hohe Last. Der Proxy läuft dabei weiter, nur diese Oberfläche ist kurz weg.",
      geoip: "Die aktuelle Länder-Datenbank wird geladen, das Panel startet dafür kurz neu.",
    };
    confirmAction(`${UPDATE_ACTIONS[action]} installieren?`, texts[action], "Installieren", () => request(action));
  }

  function card(title, ...kids) { return h("section", { class: "card updates-card" }, h("h2", {}, title), ...kids); }

  function render(d) {
    data = d;
    clear(body);
    const a = d.agent;
    const running = a && a.running;
    const busy = running || d.queued;
    if (d.agent_error) body.append(h("div", { class: "banner error" }, d.agent_error));
    if (!a) {
      body.append(h("div", { class: "card empty-state" },
        h("h2", {}, "Noch kein Stand vorhanden"),
        h("p", {}, "Der Update-Dienst hat noch nicht geprüft."),
        h("button", { class: "primary", disabled: busy, onclick: () => request("check") }, busy ? "Prüfung läuft …" : "Jetzt prüfen")));
    }
    const upgrades = a ? a.upgrades : [];
    const secCount = upgrades.filter((u) => u.security).length;
    const vulns = d.vulns.vulns || [];

    if (busy) {
      body.append(h("div", { class: "banner" }, h("span", { class: "state" }, h("i", { class: "dot warn pulse" }),
        running ? `${UPDATE_ACTIONS[running] || running} läuft …` : "Auftrag wartet auf den Update-Dienst …")));
    }

    if (a) {
      // Zusammenfassung
      const parts = [];
      if (secCount) parts.push(plural(secCount, "Sicherheitsupdate", "Sicherheitsupdates"));
      if (upgrades.length > secCount) parts.push(plural(upgrades.length - secCount, "weiteres Update", "weitere Updates"));
      if (vulns.length) parts.push(plural(new Set(vulns.map((v) => v.id)).size, "bekannte Schwachstelle im Panel", "bekannte Schwachstellen im Panel"));
      body.append(h("div", { class: "card updates-summary" },
        h("div", { class: "state summary-state" },
          h("i", { class: "dot " + (secCount || vulns.length ? "bad" : upgrades.length ? "warn" : "good") }),
          h("strong", {}, parts.length ? parts.join(", ") : "Alles ist aktuell")),
        h("div", { class: "small muted" }, a.checked_at ? `Zuletzt geprüft: ${fmtStamp.format(new Date(a.checked_at))} · Debian ${a.debian} · Kernel ${a.kernel} (kommt vom Proxmox-Host)` : ""),
        a.check_error ? h("div", { class: "form-error small" }, a.check_error) : null,
        a.reboot_required ? h("div", { class: "small" }, "Ein Neustart des Containers wird empfohlen, damit alle Aktualisierungen wirksam werden.") : null,
        h("div", { class: "button-row" },
          h("button", { disabled: busy, onclick: () => request("check") }, "Jetzt prüfen"),
          secCount ? h("button", { class: "primary", disabled: busy, onclick: () => askApply("security", secCount) }, `Sicherheitsupdates installieren (${secCount})`) : null,
          upgrades.length ? h("button", { disabled: busy, onclick: () => askApply("all", upgrades.length) }, `Alle installieren (${upgrades.length})`) : null)));

      // Komponenten
      const rows = a.components.map((c) => {
        const needs = !!c.available;
        return h("tr", {},
          h("td", {}, c.name),
          h("td", { class: "mono ver" }, c.installed),
          h("td", { class: "mono ver" }, c.available || "–"),
          h("td", {}, h("span", { class: "state" }, h("i", { class: "dot " + (needs ? (c.security ? "bad" : "warn") : "good") }),
            needs ? (c.security ? "Sicherheitsupdate" : "Update verfügbar") : "Aktuell")),
          h("td", { class: "row-actions-cell" }, c.action ? h("button", { disabled: busy, onclick: () => askApply(c.action, 1) }, c.action === "panel" ? "Neu bauen" : "Aktualisieren") : null));
      });
      rows.push(h("tr", {},
        h("td", {}, "Länder-Datenbank"),
        h("td", { class: "mono ver" }, d.geoip_date ? fmtFull.format(new Date(d.geoip_date)) : "–"),
        h("td", { class: "mono ver" }, "monatlich"),
        h("td", {}, h("span", { class: "state" }, h("i", { class: "dot " + (d.geoip_date ? "good" : "warn") }), d.geoip_date ? "Automatisch" : "Fehlt")),
        h("td", { class: "row-actions-cell" }, h("button", { disabled: busy, onclick: () => askApply("geoip", 1) }, "Aktualisieren"))));
      body.append(card("Komponenten",
        h("div", { class: "scroll-x" }, h("table", { class: "compact versions" },
          h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Installiert"), h("th", {}, "Verfügbar"), h("th", {}, "Status"), h("th", {}, ""))),
          h("tbody", {}, rows))),
        upgrades.length ? h("details", { class: "table-view" },
          h("summary", {}, `Alle ${upgrades.length} ausstehenden Pakete`),
          h("div", { class: "scroll" }, h("table", { class: "compact versions" },
            h("thead", {}, h("tr", {}, h("th", {}, "Paket"), h("th", {}, "Von"), h("th", {}, "Auf"), h("th", {}, "Art"))),
            h("tbody", {}, [...upgrades].sort((x, y) => (y.security - x.security) || x.package.localeCompare(y.package)).map((u) => h("tr", {},
              h("td", {}, u.package), h("td", { class: "mono ver" }, u.from || "neu"), h("td", { class: "mono ver" }, u.to),
              h("td", {}, u.security ? "Sicherheit" : "Update"))))))) : null));
    }

    // Automatik
    const osSel = h("select", { id: "uo" },
      h("option", { value: "off" }, "Aus"),
      h("option", { value: "security" }, "Nur Sicherheitsupdates"),
      h("option", { value: "all" }, "Alle Updates"));
    osSel.value = d.policy.os;
    const caddyBox = h("input", { type: "checkbox", checked: d.policy.caddy });
    const panelBox = h("input", { type: "checkbox", checked: d.policy.panel });
    const policyForm = h("form", {
      class: "policy-form",
      onsubmit: async (e) => {
        e.preventDefault();
        errorBox.hidden = true;
        try {
          await api("updates/policy", { method: "PUT", body: { os: osSel.value, caddy: caddyBox.checked, panel: panelBox.checked } });
          toast("Automatische Updates gespeichert");
          load();
        } catch (ex) {
          errorBox.textContent = ex.message;
          errorBox.hidden = false;
        }
      },
    },
      h("p", { class: "hint" }, "Läuft jede Nacht zwischen 3:30 und 4:00 Uhr. Das Ergebnis erhältst du über die eingerichteten Benachrichtigungen."),
      h("div", { class: "field" }, h("label", { for: "uo" }, "Betriebssystem-Pakete"), osSel),
      h("label", { class: "check" }, caddyBox, "Caddy automatisch aktualisieren (startet kurz neu, Rückfall auf die alte Version bei Fehlern)"),
      h("label", { class: "check" }, panelBox, "PK95 Proxy automatisch neu bauen (nur wenn die Tests bestehen, der Proxy läuft dabei weiter)"),
      h("div", {}, h("button", { class: "primary", type: "submit" }, "Speichern")));

    // Panel und Bibliotheken
    const vulnList = vulns.length
      ? h("ul", { class: "vuln-list small" }, vulns.map((v) => h("li", {},
        h("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`, target: "_blank", rel: "noopener noreferrer" }, v.id),
        ` in ${v.module} ${v.version}`)))
      : null;
    const panelCard = card("PK95 Proxy",
      h("div", { class: "state small" }, h("i", { class: "dot " + (d.vulns.error ? "warn" : vulns.length ? "bad" : d.vulns.checked_at ? "good" : "warn") }),
        d.vulns.error || (!d.vulns.checked_at ? "Schwachstellenprüfung steht noch aus"
          : vulns.length ? `${plural(vulns.length, "bekannte Schwachstelle", "bekannte Schwachstellen")} laut OSV`
          : `Keine bekannten Schwachstellen laut OSV (${fmtStamp.format(new Date(d.vulns.checked_at))})`)),
      vulnList,
      h("details", { class: "table-view" },
        h("summary", {}, `Gebaut mit ${d.go_version}, ${d.modules.length} Bibliotheken`),
        h("div", { class: "scroll" }, h("table", { class: "compact versions" },
          h("thead", {}, h("tr", {}, h("th", {}, "Bibliothek"), h("th", {}, "Version"))),
          h("tbody", {}, d.modules.map((m) => h("tr", {}, h("td", {}, m.path), h("td", { class: "mono ver" }, m.version))))))));

    body.append(h("div", { class: "updates-grid" }, card("Automatische Updates", policyForm), panelCard));

    // Verlauf
    if (a) {
      const runs = a.runs || [];
      body.append(card("Verlauf", runs.length ? h("ol", { class: "run-list" }, runs.map((r) => h("li", {},
        h("div", { class: "run-head" },
          h("span", { class: "small muted nowrap" }, fmtStamp.format(new Date(r.started))),
          h("span", { class: "state" }, h("i", { class: "dot " + (r.ok ? "good" : "bad") }), UPDATE_ACTIONS[r.action] || r.action),
          h("span", { class: "small muted" }, r.trigger),
          h("span", { class: "small" }, r.ok ? (r.changes.length ? plural(r.changes.length, "Paket", "Pakete") : "Nichts zu tun") : "Fehlgeschlagen")),
        r.error ? h("div", { class: "form-error small" }, r.error) : null,
        r.changes.length || r.log ? h("details", { class: "table-view" }, h("summary", {}, "Details"),
          r.changes.length ? h("ul", { class: "small change-list" }, r.changes.map((c) => h("li", {}, `${c.package}: ${c.from || "neu"} → ${c.to}`))) : null,
          r.log ? h("pre", { class: "run-log" }, r.log) : null) : null))) : h("p", { class: "empty" }, "Noch keine Updates über das Panel installiert.")));
    }
  }

  function keepOpenDetails(fn) {
    const open = [...body.querySelectorAll("details")].map((x) => x.open);
    fn();
    [...body.querySelectorAll("details")].forEach((x, i) => { if (open[i]) x.open = true; });
  }

  async function load() {
    clearTimeout(timer);
    let busy = wasBusy;
    try {
      const d = await api("updates");
      if (stopped) return;
      errorBox.hidden = true;
      busy = !!((d.agent && d.agent.running) || d.queued);
      const focused = document.activeElement && body.contains(document.activeElement) && document.activeElement.matches("select,input");
      // Während jemand die Automatik bearbeitet, wird das Formular nicht überschrieben.
      if (!focused) keepOpenDetails(() => render(d));
      if (wasBusy && !busy) toast("Fertig");
      wasBusy = busy;
    } catch (e) {
      if (stopped) return;
      // Beim Neubau startet das Panel neu, dann einfach weiter versuchen.
      if (!wasBusy) {
        errorBox.textContent = "Updates konnten nicht geladen werden: " + e.message;
        errorBox.hidden = false;
      }
    }
    if (!stopped) timer = setTimeout(load, busy ? 3000 : 30000);
  }
  load();
  return () => { stopped = true; clearTimeout(timer); };
}

function plural(n, one, many) {
  return n === 1 ? `1 ${one}` : `${nf.format(n)} ${many}`;
}

// --- Zugriffslisten ------------------------------------------------------

const ACCESS_MODES = { all: "Beides nötig", any: "Eine Bedingung genügt" };

function viewAccessLists(root) {
  let stopped = false;
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const listBox = h("div", {});
  const showError = (e) => { errorBox.textContent = e.message; errorBox.hidden = false; };
  root.append(
    h("div", { class: "page-head" }, h("h1", {}, "Zugriffslisten"),
      h("button", { class: "primary", onclick: () => openDialog(null) }, "Liste hinzufügen")),
    errorBox, listBox);

  function render(lists) {
    if (!lists.length) {
      listBox.replaceChildren(h("div", { class: "card empty-state" },
        h("h2", {}, "Noch keine Zugriffslisten"),
        h("p", {}, "Eine Zugriffsliste schützt Hosts mit Benutzern und IP-Regeln. Statt des Browser-Dialogs sehen Besucher eine eigene Login-Seite. Du kannst festlegen, ob beides nötig ist oder eine Bedingung genügt."),
        h("button", { class: "primary", onclick: () => openDialog(null) }, "Liste hinzufügen")));
      return;
    }
    listBox.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "access-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Bedingung"), h("th", {}, "Benutzer"), h("th", {}, "IP-Regeln"), h("th", {}, "Verwendet von"), h("th", {}, ""))),
      h("tbody", {}, lists.map((l) => h("tr", {},
        h("td", {}, h("strong", {}, l.name), l.is_internal ? h("div", { class: "small muted" }, "Legt deine internen Netze fest") : null),
        h("td", {}, l.is_internal ? "Nur IP-Regeln" : ACCESS_MODES[l.mode]),
        h("td", {}, l.users.length ? l.users.map((u) => u.username).join(", ") : h("span", { class: "muted" }, "Keine")),
        h("td", { class: "small" },
          l.allow.length ? h("div", {}, `Erlaubt: ${l.allow.join(", ")}`) : null,
          l.deny.length ? h("div", {}, `Gesperrt: ${l.deny.join(", ")}`) : null,
          !l.allow.length && !l.deny.length ? h("span", { class: "muted" }, "Keine") : null),
        h("td", { class: "small" }, l.used_by.length ? l.used_by.join(", ") : h("span", { class: "muted" }, "Noch kein Host")),
        h("td", {}, h("div", { class: "row-actions" },
          h("button", { onclick: () => openDialog(l) }, "Bearbeiten"),
          l.is_internal ? null : h("button", { class: "danger", "aria-label": `${l.name} löschen`, onclick: () => remove(l) }, "Löschen")))))))));
  }

  function remove(l) {
    confirmAction("Liste löschen?", `${l.name} wird gelöscht.`, "Löschen", async () => {
      errorBox.hidden = true;
      try {
        await api("access-lists/" + l.id, { method: "DELETE" });
        toast("Gelöscht");
        load();
      } catch (e) {
        showError(e);
      }
    });
  }

  function openDialog(existing) {
    const x = existing || { name: "", title: "", mode: "all", allow: [], deny: [], session_hours: 12, users: [], is_internal: false };
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const name = h("input", { type: "text", id: "aln", value: x.name, maxLength: 60, placeholder: "Familie" });
    const title = h("input", { type: "text", id: "alt", value: x.title, maxLength: 80, placeholder: "Anmeldung" });
    const modeAll = h("input", { type: "radio", name: "almode", value: "all", checked: x.mode === "all" });
    const modeAny = h("input", { type: "radio", name: "almode", value: "any", checked: x.mode === "any" });
    const hours = h("select", { id: "alh" }, [[1, "1 Stunde"], [12, "12 Stunden"], [24, "1 Tag"], [168, "7 Tage"], [720, "30 Tage"]].map(([v, t]) => h("option", { value: String(v) }, t)));
    hours.value = String(x.session_hours);
    if (hours.value !== String(x.session_hours)) { hours.append(h("option", { value: String(x.session_hours) }, `${x.session_hours} Stunden`)); hours.value = String(x.session_hours); }
    const allow = h("textarea", { id: "ala", rows: 3, value: x.allow.join("\n"), spellcheck: false, placeholder: "192.168.1.0/24" });
    const deny = h("textarea", { id: "ald", rows: 2, value: x.deny.join("\n"), spellcheck: false, placeholder: "203.0.113.7" });
    const internalOnly = !!x.is_internal;
    const usersBox = h("div", { class: "access-users" });
    const addUserRow = (username, isNew) => {
      const user = h("input", { type: "text", value: username, "aria-label": "Benutzername", autocomplete: "off", spellcheck: false, placeholder: "Benutzername", maxLength: 64 });
      const pass = h("input", { type: "password", "aria-label": "Passwort", autocomplete: "new-password", placeholder: isNew ? "Passwort, mindestens 8 Zeichen" : "Unverändert lassen", maxLength: 72 });
      const row = h("div", { class: "access-user" }, user, pass, h("button", { type: "button", class: "danger", onclick: () => row.remove() }, "Entfernen"));
      row.read = () => ({ username: user.value.trim(), password: pass.value });
      usersBox.append(row);
      return user;
    };
    x.users.forEach((u) => addUserRow(u.username, false));
    const submit = h("button", { class: "primary", type: "submit" }, "Speichern");
    const lines = (t) => t.value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean);
    const dlg = h("dialog", { "aria-labelledby": "accessdlg" }, h("form", {
      class: "dialog-body",
      onsubmit: async (e) => {
        e.preventDefault();
        err.hidden = true;
        submit.disabled = true;
        const body = {
          name: name.value, title: title.value, mode: modeAny.checked ? "any" : "all", allow: lines(allow), deny: lines(deny),
          session_hours: Number(hours.value), users: [...usersBox.children].map((r) => r.read()).filter((u) => u.username || u.password), used_by: [],
        };
        try {
          if (existing) await api("access-lists/" + existing.id, { method: "PUT", body });
          else await api("access-lists", { method: "POST", body });
          dlg.close();
          toast("Gespeichert");
          load();
        } catch (ex) {
          err.textContent = ex.message;
          err.hidden = false;
          err.scrollIntoView({ block: "nearest" });
          submit.disabled = false;
        }
      },
    },
      h("h1", { id: "accessdlg" }, existing ? "Zugriffsliste bearbeiten" : "Zugriffsliste hinzufügen"),
      err,
      internalOnly ? h("p", { class: "hint" }, "Diese Netze gelten überall als intern: für Hosts mit dieser Liste, für Streams mit „Nur intern“ und für die Wartungs-Ausnahme. Außerdem werden sie nie automatisch gesperrt.") : null,
      internalOnly ? null : h("div", { class: "field" }, h("label", { for: "aln" }, "Name"), name),
      internalOnly ? null : h("fieldset", {}, h("legend", {}, "Bedingung"),
        h("label", { class: "check" }, modeAll, "Beides nötig: erlaubte IP-Adresse und Anmeldung"),
        h("label", { class: "check" }, modeAny, "Eine Bedingung genügt: erlaubte IP-Adresse oder Anmeldung"),
        h("div", { class: "hint" }, "Gesperrte Adressen kommen nie durch. Steht bei „Beides nötig“ keine erlaubte Adresse in der Liste, reicht die Anmeldung von überall.")),
      internalOnly ? null : h("fieldset", {}, h("legend", {}, "Benutzer"),
        usersBox,
        h("div", {}, h("button", { type: "button", onclick: () => addUserRow("", true).focus() }, "Benutzer hinzufügen")),
        h("div", { class: "hint" }, "Passwörter werden mit bcrypt gespeichert. Ein neues Passwort beendet die Sitzungen des Benutzers. Ohne Benutzer gibt es keine Login-Seite, dann zählen nur die IP-Regeln.")),
      h("fieldset", {}, h("legend", {}, "IP-Regeln"),
        h("div", { class: "field" }, h("label", { for: "ala" }, internalOnly ? "Interne Netze" : "Erlaubt"), allow),
        internalOnly ? null : h("div", { class: "field" }, h("label", { for: "ald" }, "Gesperrt"), deny),
        h("div", { class: "hint" }, "Eine Angabe pro Zeile, einzelne Adressen oder Bereiche wie 192.168.1.0/24.")),
      internalOnly ? null : h("fieldset", {}, h("legend", {}, "Login-Seite"),
        h("div", { class: "field" }, h("label", { for: "alt" }, "Titel"), title),
        h("div", { class: "field" }, h("label", { for: "alh" }, "Anmeldung gilt für"), hours)),
      h("div", { class: "dialog-foot" },
        h("button", { type: "button", onclick: () => dlg.close() }, "Abbrechen"),
        submit)));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
    if (!existing) name.focus();
  }

  async function load() {
    try {
      const lists = await api("access-lists");
      if (!stopped) render(lists);
    } catch (e) {
      if (!stopped) showError(e);
    }
  }
  load();
  return () => { stopped = true; };
}

// --- Zertifikate ---------------------------------------------------------

function viewCerts(root) {
  let timer = null;
  let stopped = false;
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const customBox = h("div", {});
  const hostBox = h("div", {});
  const showError = (e) => { errorBox.textContent = e.message; errorBox.hidden = false; };
  const name = h("input", { type: "text", id: "cn", maxLength: 80, placeholder: "Wird sonst aus der Domain gebildet" });
  const certText = h("textarea", { id: "cc", class: "pem", rows: 5, spellcheck: false, autocomplete: "off", placeholder: "-----BEGIN CERTIFICATE-----" });
  const keyText = h("textarea", { id: "ck", class: "pem", rows: 5, spellcheck: false, autocomplete: "off", placeholder: "-----BEGIN PRIVATE KEY-----" });
  const filePicker = (target, label) => {
    const input = h("input", { type: "file", accept: ".pem,.crt,.cer,.key,.txt", "aria-label": label, onchange: async () => {
      const f = input.files[0];
      if (f) target.value = await f.text();
    } });
    return input;
  };
  const acmeBox = h("div", {});
  const acmeDomain = h("input", { type: "text", id: "acd", placeholder: "mail.example.de", spellcheck: false, autocomplete: "off", required: true });
  const acmeNote = h("input", { type: "text", id: "acn", maxLength: 200, placeholder: "Wofür, zum Beispiel Mailserver" });
  const acmeSubmit = h("button", { class: "primary", type: "submit" }, "Zertifikat anlegen");
  const acmeForm = h("form", { class: "acme-form", onsubmit: (e) => {
    e.preventDefault();
    const domain = acmeDomain.value.trim();
    // Nicht zurückzuholen: Die DNS-Prüfung fängt bei einem Wildcard-Eintrag auch keinen Tippfehler ab.
    confirmAction("Zertifikat holen?", `Let's Encrypt stellt das Zertifikat für ${domain} sofort aus. Bitte prüfe die Schreibweise: Der Name steht danach dauerhaft in den öffentlichen Zertifikatslogs, auch wenn du den Eintrag später löschst.`, "Zertifikat holen", async () => {
      errorBox.hidden = true;
      acmeSubmit.disabled = true;
      try {
        const c = await api("acme-certs", { method: "POST", body: { domain, note: acmeNote.value } });
        acmeDomain.value = acmeNote.value = "";
        toast(`Zertifikat für ${c.domain} wird geholt`);
        load();
      } catch (ex) {
        showError(ex);
      }
      acmeSubmit.disabled = false;
    });
  } },
    h("div", { class: "field" }, h("label", { for: "acd" }, "Domain"), acmeDomain),
    h("div", { class: "field" }, h("label", { for: "acn" }, "Notiz"), acmeNote),
    acmeSubmit);
  const submit = h("button", { class: "primary", type: "submit" }, "Hochladen");
  const form = h("form", { class: "cert-form", onsubmit: async (e) => {
    e.preventDefault();
    errorBox.hidden = true;
    submit.disabled = true;
    try {
      const c = await api("certificates", { method: "POST", body: { name: name.value, certificate: certText.value, key: keyText.value } });
      name.value = certText.value = keyText.value = "";
      form.querySelectorAll('input[type="file"]').forEach((i) => { i.value = ""; });
      toast(`${c.name} ist aktiv`);
      load();
    } catch (ex) {
      showError(ex);
    }
    submit.disabled = false;
  } },
    h("div", { class: "field" }, h("label", { for: "cn" }, "Name"), name),
    h("div", { class: "cert-pair" },
      h("div", { class: "field" }, h("label", { for: "cc" }, "Zertifikat mit Zwischenzertifikaten (PEM)"), certText, filePicker(certText, "Zertifikat aus Datei laden")),
      h("div", { class: "field" }, h("label", { for: "ck" }, "Privater Schlüssel (PEM, ohne Passwort)"), keyText, filePicker(keyText, "Schlüssel aus Datei laden"))),
    h("div", { class: "button-row" }, submit));

  root.append(
    h("div", { class: "page-head" }, h("h1", {}, "Zertifikate")),
    errorBox,
    h("section", { class: "card updates-card" },
      h("h2", {}, "Zertifikate deiner Hosts"),
      h("p", { class: "hint security-intro" }, "Caddy holt und erneuert die Zertifikate automatisch, sobald eine Domain auf diesen Server zeigt und Port 80 erreichbar ist. Die Tabelle zeigt, was Besucher tatsächlich bekommen."),
      hostBox),
    h("section", { class: "card updates-card" },
      h("h2", {}, "Let's Encrypt für andere Anwendungen"),
      h("p", { class: "hint security-intro" }, "Caddy holt das Zertifikat und erneuert es automatisch. Du lädst Zertifikat und Schlüssel herunter und bindest sie in deine Anwendung ein. Die Domain muss per DNS auf diesen Server zeigen und Port 80 aus dem Internet erreichbar sein. Pro Eintrag gibt es eine Domain, Wildcards sind damit nicht möglich. Nach jeder Erneuerung musst du die neuen Dateien selbst austauschen, das Panel benachrichtigt dich dann."),
      acmeBox,
      acmeForm),
    h("section", { class: "card updates-card" },
      h("h2", {}, "Eigene Zertifikate"),
      h("p", { class: "hint security-intro" }, "Ein eigenes Zertifikat, auch ein Wildcard, gilt automatisch für alle passenden Domains. Eigene Zertifikate erneuert niemand für dich, das Panel warnt 30, 14, 7 Tage und 1 Tag vorher. Läuft eines ab, übernimmt für öffentliche Domains wieder das automatische Zertifikat. Der Schlüssel lässt sich nach dem Hochladen nicht mehr abrufen."),
      customBox,
      form));

  const daysLeft = (ts) => Math.floor((ts * 1000 - Date.now()) / 86400000);
  // Eigene Zertifikate erneuert niemand automatisch, darum warnen sie früher.
  const validity = (ts, warnDays = 14) => {
    const days = daysLeft(ts);
    return h("span", { class: "state" }, h("i", { class: "dot " + (days < 0 ? "bad" : days <= warnDays ? "warn" : "good") }),
      `${fmtFull.format(new Date(ts * 1000))} (${days < 0 ? "abgelaufen" : plural(days, "Tag", "Tage")})`);
  };

  function sourceLabel(x) {
    if (!x.enabled) return h("span", { class: "muted" }, "Host deaktiviert");
    if (x.status !== "ok") return h("span", { class: "state" }, h("i", { class: "dot warn" }), "Wird noch geholt");
    return { custom: `Eigenes: ${x.cert_name}`, local: "Lokale CA (nur intern gültig)", auto: "Automatisch" }[x.source] || "Automatisch";
  }

  // Der Browser lädt über einen echten Link, damit die Anmeldung per Cookie mitgeht.
  function download(c, file) {
    const a = h("a", { href: `api/acme-certs/${c.id}/${file}`, download: `${c.domain}.${file}` });
    document.body.append(a);
    a.click();
    a.remove();
  }

  function askKey(c) {
    const insecure = location.protocol !== "https:";
    confirmAction("Privaten Schlüssel herunterladen?",
      `Wer den Schlüssel hat, kann sich als ${c.domain} ausgeben. Speichere ihn nur dort, wo er gebraucht wird.` + (insecure ? " Das Panel läuft über HTTP: Der Schlüssel geht unverschlüsselt durch dein Netz. Lade ihn nur aus einem Netz herunter, dem du vertraust, nicht über öffentliches WLAN." : ""),
      "Herunterladen", () => download(c, "privkey.pem"));
  }

  function removeAcme(c) {
    confirmAction("Eintrag löschen?", `Die Dateien für ${c.domain} verschwinden hier, und Caddy erneuert das Zertifikat nicht mehr, außer ein Host nutzt dieselbe Domain. Anwendungen, die es schon nutzen, laufen damit bis zum Ablauf weiter.`, "Löschen", async () => {
      errorBox.hidden = true;
      try {
        await api("acme-certs/" + c.id, { method: "DELETE" });
        toast("Gelöscht");
        load();
      } catch (e) {
        showError(e);
      }
    });
  }

  function renderAcme(list) {
    if (!list.length) { acmeBox.replaceChildren(); return; }
    acmeBox.replaceChildren(h("div", {}, h("div", { class: "scroll-x" }, h("table", { class: "compact cert-table acme-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "Domain"), h("th", {}, "Aussteller"), h("th", {}, "Gültig bis"), h("th", {}, ""))),
      h("tbody", {}, list.flatMap((c) => {
        const waiting = Date.now() - c.created_at > 600000;
        return [h("tr", { class: c.status ? "has-path" : "" },
          h("td", {}, c.domain, c.note ? h("div", { class: "small muted" }, c.note) : null),
          h("td", { class: "acme-issuer" }, c.status ? c.status.issuer : "–"),
          h("td", { class: "nowrap" }, c.status ? validity(c.status.not_after)
            : h("span", { class: "state", title: "Caddy versucht es automatisch weiter." }, h("i", { class: "dot " + (waiting ? "bad" : "warn pulse") }), waiting ? "Noch nicht ausgestellt: DNS und Port 80 prüfen" : "Wird geholt …")),
          h("td", {}, h("div", { class: "row-actions acme-actions" },
            c.status ? h("button", { onclick: () => download(c, "fullchain.pem") }, "Zertifikat") : null,
            c.status ? h("button", { onclick: () => askKey(c) }, "Schlüssel") : null,
            h("button", { class: "danger", "aria-label": `${c.domain} löschen`, onclick: () => removeAcme(c) }, "Löschen")))),
          c.status ? h("tr", { class: "acme-path-row" }, h("td", { colSpan: 4 },
            h("code", { class: "acme-path" }, c.path + "/fullchain.pem"),
            h("code", { class: "acme-path" }, c.path + "/privkey.pem"))) : null];
      })))),
      list.some((c) => c.status) ? h("p", { class: "hint acme-path-hint" }, "Für eigene Skripte, zum Beispiel per scp: Die Dateien dürfen root und Mitglieder der Gruppe proxypanel-certs lesen. Bei einer Erneuerung bleibt der Pfad gleich, nur der Inhalt ändert sich.") : null));
  }

  function render(d) {
    hostBox.replaceChildren(d.hosts.length ? h("div", { class: "scroll-x" }, h("table", { class: "compact cert-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "Domain"), h("th", {}, "Quelle"), h("th", {}, "Aussteller"), h("th", {}, "Gültig bis"))),
      h("tbody", {}, d.hosts.map((x) => h("tr", { class: x.enabled ? "" : "off" },
        h("td", {}, x.domain, x.kind !== "proxy" ? [" ", h("span", { class: "tag" }, KINDS[x.kind])] : null),
        h("td", {}, sourceLabel(x)),
        h("td", {}, x.issuer || "–"),
        h("td", { class: "nowrap" }, x.not_after ? validity(x.not_after) : "–")))))) : h("p", { class: "empty" }, "Es gibt noch keine Hosts."));
    customBox.replaceChildren(...(d.custom.length ? [h("div", { class: "scroll-x cert-list" }, h("table", { class: "compact cert-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Domains"), h("th", {}, "Aussteller"), h("th", {}, "Gültig bis"), h("th", {}, ""))),
      h("tbody", {}, d.custom.map((c) => h("tr", {},
        h("td", {}, c.name),
        h("td", { class: "cert-domains" }, c.domains.join(", ")),
        h("td", {}, c.issuer, c.trusted ? null : [" ", h("span", { class: "tag", title: "Browser zeigen dafür eine Warnung, zum Beispiel bei selbstsignierten Zertifikaten." }, "nicht öffentlich vertraut")]),
        h("td", { class: "nowrap" }, validity(c.not_after, 30)),
        h("td", { class: "row-actions-cell" }, h("button", { class: "danger", onclick: () => removeCert(c) }, "Löschen")))))))] : []));
  }

  function removeCert(c) {
    confirmAction("Zertifikat löschen?", `${c.name} wird entfernt. Für öffentliche Domains holt Caddy dann automatisch ein Zertifikat, das dauert einen Moment.`, "Löschen", async () => {
      errorBox.hidden = true;
      try {
        await api("certificates/" + c.id, { method: "DELETE" });
        toast("Gelöscht");
        load();
      } catch (e) {
        showError(e);
      }
    });
  }

  async function load() {
    clearTimeout(timer);
    try {
      const [d, acme] = await Promise.all([api("certificates"), api("acme-certs")]);
      if (stopped) return;
      render(d);
      renderAcme(acme);
    } catch (e) {
      if (stopped) return;
      showError(e);
    }
    if (!stopped) timer = setTimeout(load, 30000);
  }
  load();
  return () => { stopped = true; clearTimeout(timer); };
}

// --- Streams -------------------------------------------------------------

const STREAM_PROTOS = { tcp: "TCP", udp: "UDP", both: "TCP und UDP" };

function viewStreams(root) {
  let timer = null;
  let stopped = false;
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const serviceBox = h("div", { class: "banner error", role: "alert", hidden: true }, "Der Stream-Dienst läuft nicht, die Weiterleitungen sind gerade nicht aktiv.");
  const listBox = h("div", {});
  const recentBox = h("div", {});
  const showError = (e) => { errorBox.textContent = e.message; errorBox.hidden = false; };
  root.append(
    h("div", { class: "page-head" }, h("h1", {}, "Streams"),
      h("button", { class: "primary", onclick: () => openDialog(null) }, "Stream hinzufügen")),
    errorBox, serviceBox, listBox, recentBox);

  const toBody = (x) => ({ name: x.name, protocol: x.protocol, listen_port: x.listen_port, target_host: x.target_host, target_port: x.target_port, access_mode: x.access_mode, ip_allow: x.ip_allow, enabled: x.enabled, notes: x.notes });

  async function toggle(x, enabled) {
    errorBox.hidden = true;
    try {
      await api("streams/" + x.id, { method: "PUT", body: { ...toBody(x), enabled } });
      toast(enabled ? `${x.name} ist aktiv` : `${x.name} ist deaktiviert`);
    } catch (e) {
      showError(e);
    }
    load();
  }

  function stateOf(x) {
    if (!x.enabled) return h("span", { class: "muted" }, "Deaktiviert");
    const st = x.status;
    if (!st) return h("span", { class: "state" }, h("i", { class: "dot warn pulse" }), "Wird gestartet");
    const err = st.tcp_error || st.udp_error;
    if (err) return h("span", { class: "state" }, h("i", { class: "dot bad" }), err);
    return h("span", { class: "state" }, h("i", { class: "dot good" }), "Läuft");
  }

  function accessOf(x) {
    if (x.access_mode === "internal") return "Nur intern";
    if (x.access_mode === "custom") return x.ip_allow.join(", ");
    return "Öffentlich";
  }

  function render(d) {
    serviceBox.hidden = d.service_ok;
    if (!d.streams.length) {
      listBox.replaceChildren(h("div", { class: "card empty-state" },
        h("h2", {}, "Noch keine Streams"),
        h("p", {}, "Ein Stream leitet einen TCP- oder UDP-Port an einen anderen Rechner weiter, zum Beispiel für einen Spieleserver oder SSH. Anders als ein Host funktioniert das ohne Domain und ohne Zertifikat."),
        h("button", { class: "primary", onclick: () => openDialog(null) }, "Stream hinzufügen")));
      recentBox.replaceChildren();
      return;
    }
    listBox.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "stream-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "Aktiv"), h("th", {}, "Name"), h("th", {}, "Port"), h("th", {}, "Ziel"), h("th", {}, "Zugriff"), h("th", {}, "Status"),
        h("th", {}, "Verbindungen"), h("th", { class: "num" }, "Daten"), h("th", {}, ""))),
      h("tbody", {}, d.streams.map((x) => {
        const sw = h("input", { type: "checkbox", checked: x.enabled, "aria-label": `${x.name} aktiv`, onchange: () => { sw.disabled = true; toggle(x, sw.checked); } });
        const st = x.status || {};
        return h("tr", { class: x.enabled ? "" : "off" },
          h("td", {}, h("label", { class: "switch" }, sw, h("i"))),
          h("td", {}, h("strong", {}, x.name), x.notes ? h("div", { class: "small muted" }, x.notes) : null),
          h("td", { class: "nowrap" }, `${x.listen_port} ${STREAM_PROTOS[x.protocol]}`),
          h("td", { class: "nowrap mono" }, `${x.target_host.includes(":") ? "[" + x.target_host + "]" : x.target_host}:${x.target_port}`),
          h("td", { class: "small" }, accessOf(x)),
          h("td", {}, stateOf(x)),
          h("td", { class: "small nowrap" },
            h("div", {}, `${nf.format(st.active || 0)} offen, ${nf.format(st.total || 0)} gesamt`),
            h("div", { class: "muted" }, `${nf.format(st.denied || 0)} abgewiesen`)),
          h("td", { class: "num small", title: "Vom Besucher zum Ziel und zurück, seit dem letzten Start des Dienstes" },
            h("div", {}, `↑ ${fmtBytes(st.bytes_in || 0)}`), h("div", {}, `↓ ${fmtBytes(st.bytes_out || 0)}`)),
          h("td", {}, h("div", { class: "row-actions" },
            h("button", { onclick: () => openDialog(x) }, "Bearbeiten"),
            h("button", { class: "danger", "aria-label": `${x.name} löschen`, onclick: () => remove(x) }, "Löschen"))));
      })))),
      h("p", { class: "hint stream-hint" }, `Damit ein Stream aus dem Internet erreichbar ist, muss dein Router den Port an ${location.hostname} weiterleiten. Die Zähler beginnen nach jedem Neustart des Dienstes bei null. IP-Sperren und Länderregeln gelten auch hier.`));
    recentBox.replaceChildren(...(d.recent.length ? [h("section", { class: "card stream-recent" },
      h("h2", {}, "Letzte Verbindungen"),
      h("div", { class: "scroll-x" }, h("table", { class: "compact" },
        h("thead", {}, h("tr", {}, h("th", {}, "Ende"), h("th", {}, "Stream"), h("th", {}, "Adresse"), h("th", {}, "Ergebnis"), h("th", { class: "num" }, "Dauer"), h("th", { class: "num" }, "Daten"))),
        h("tbody", {}, d.recent.slice(0, 30).map((e) => h("tr", {},
          h("td", { class: "nowrap" }, fmtStamp.format(new Date(e.ts))),
          h("td", {}, `${e.name} (${e.protocol.toUpperCase()})`),
          h("td", { class: "nowrap mono" }, h("span", { class: "with-flag" }, flag(e.country), e.ip)),
          h("td", {}, e.denied ? h("span", { class: "state" }, h("i", { class: "dot bad" }), `Abgewiesen: ${e.denied}`) : "Verbunden"),
          h("td", { class: "num" }, e.denied ? "–" : `${nf.format(e.seconds)} s`),
          h("td", { class: "num nowrap" }, e.denied ? "–" : `↑ ${fmtBytes(e.bytes_in)} ↓ ${fmtBytes(e.bytes_out)}`)))))))] : []));
  }

  function remove(x) {
    confirmAction("Stream löschen?", `${x.name} auf Port ${x.listen_port} wird geschlossen, laufende Verbindungen werden getrennt.`, "Löschen", async () => {
      errorBox.hidden = true;
      try {
        await api("streams/" + x.id, { method: "DELETE" });
        toast("Gelöscht");
        load();
      } catch (e) {
        showError(e);
      }
    });
  }

  function openDialog(existing) {
    const x = existing || { name: "", protocol: "tcp", listen_port: "", target_host: "", target_port: "", access_mode: "internal", ip_allow: [], enabled: true, notes: "" };
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const name = h("input", { type: "text", id: "sn", value: x.name, maxLength: 60, placeholder: "Minecraft" });
    const proto = h("select", { id: "sp" }, Object.entries(STREAM_PROTOS).map(([k, label]) => h("option", { value: k }, label)));
    proto.value = x.protocol;
    const port = h("input", { type: "number", id: "sl", min: 1, max: 65535, value: x.listen_port, placeholder: "25565" });
    const targetHost = h("input", { type: "text", id: "st", value: x.target_host, spellcheck: false, placeholder: "192.168.10.50" });
    const targetPort = h("input", { type: "number", id: "su", min: 1, max: 65535, value: x.target_port, placeholder: "25565", "aria-label": "Ziel-Port" });
    const access = h("select", { id: "sa", onchange: syncAccess },
      h("option", { value: "internal" }, "Nur intern: aus deinen internen Netzen"),
      h("option", { value: "public" }, "Öffentlich: aus dem Internet erreichbar"),
      h("option", { value: "custom" }, "Eigene IP-Bereiche"));
    access.value = x.access_mode;
    const allow = h("textarea", { id: "si", rows: 2, value: x.ip_allow.join("\n"), spellcheck: false, placeholder: "203.0.113.7" });
    const allowField = h("div", { class: "field" }, h("label", { for: "si" }, "Erlaubte IP-Adressen und Bereiche"), allow);
    const accessHint = h("div", { class: "hint" });
    const notes = h("input", { type: "text", id: "sno", value: x.notes, maxLength: 500 });
    const enabled = h("input", { type: "checkbox", checked: x.enabled });
    const submit = h("button", { class: "primary", type: "submit" }, "Speichern");
    function syncAccess() {
      allowField.hidden = access.value !== "custom";
      accessHint.textContent = {
        internal: "Verbindungen von anderswo werden sofort getrennt.",
        public: "Der Dienst steht ohne Anmeldung durch das Panel im Internet. Das Ziel muss sich selbst absichern.",
        custom: "Verbindungen von anderswo werden sofort getrennt.",
      }[access.value];
    }
    syncAccess();
    const dlg = h("dialog", { "aria-labelledby": "streamdlg" }, h("form", {
      class: "dialog-body",
      onsubmit: async (e) => {
        e.preventDefault();
        err.hidden = true;
        submit.disabled = true;
        const body = {
          name: name.value, protocol: proto.value, listen_port: Number(port.value) || 0, target_host: targetHost.value.trim(), target_port: Number(targetPort.value) || 0,
          access_mode: access.value, ip_allow: access.value === "custom" ? allow.value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean) : [], enabled: enabled.checked, notes: notes.value,
        };
        try {
          if (existing) await api("streams/" + existing.id, { method: "PUT", body });
          else await api("streams", { method: "POST", body });
          dlg.close();
          toast("Gespeichert");
          load();
        } catch (ex) {
          err.textContent = ex.message;
          err.hidden = false;
          submit.disabled = false;
        }
      },
    },
      h("h1", { id: "streamdlg" }, existing ? "Stream bearbeiten" : "Stream hinzufügen"),
      err,
      h("div", { class: "field" }, h("label", { for: "sn" }, "Name"), name),
      h("div", { class: "row-2" },
        h("div", { class: "field" }, h("label", { for: "sl" }, "Port auf diesem Server"), port),
        h("div", { class: "field" }, h("label", { for: "sp" }, "Protokoll"), proto)),
      h("div", { class: "field" }, h("label", { for: "st" }, "Ziel"), h("div", { class: "row-target" }, targetHost, targetPort)),
      h("fieldset", {}, h("legend", {}, "Zugriff"),
        h("div", { class: "field" }, h("label", { for: "sa" }, "Erreichbarkeit"), access, accessHint),
        allowField),
      h("div", { class: "field" }, h("label", { for: "sno" }, "Notiz"), notes),
      h("label", { class: "check" }, enabled, "Aktiv"),
      h("div", { class: "dialog-foot" },
        h("button", { type: "button", onclick: () => dlg.close() }, "Abbrechen"),
        submit)));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
    if (!existing) name.focus();
  }

  async function load() {
    clearTimeout(timer);
    try {
      const d = await api("streams");
      if (stopped) return;
      render(d);
    } catch (e) {
      if (stopped) return;
      showError(e);
    }
    if (!stopped) timer = setTimeout(load, 5000);
  }
  load();
  return () => { stopped = true; clearTimeout(timer); };
}

// --- Sicherheit ----------------------------------------------------------

function viewSecurity(root) {
  let timer = null;
  let stopped = false;
  let mode = "block";
  const lists = { block: new Set(), allow: new Set() };
  let saved = { mode: "block", block: [], allow: [] };
  let traffic = new Map();
  let names = [];
  let busy = false;
  const errorBox = h("div", { class: "banner error", role: "alert", hidden: true });
  const stateBox = h("div", { class: "fw-state" });
  const chips = h("div", { class: "chip-row" });
  const chipsLabel = h("div", { class: "field-label" });
  const intro = h("p", { class: "hint security-intro" });
  const search = h("input", { type: "search", placeholder: "Land suchen …", "aria-label": "Land suchen", oninput: renderList });
  const list = h("div", { class: "country-list", role: "group", "aria-label": "Länder" });
  const saveBtn = h("button", { class: "primary", onclick: confirmSave }, "Übernehmen");
  const changed = h("span", { class: "small muted" });
  const modeBlock = h("input", { type: "radio", name: "geomode", value: "block", onchange: () => setMode("block") });
  const modeAllow = h("input", { type: "radio", name: "geomode", value: "allow", onchange: () => setMode("allow") });

  const showError = (e) => { errorBox.textContent = e.message; errorBox.hidden = false; };

  // --- Blocklisten ---
  const blSummary = h("div", { class: "fw-state" });
  const blBox = h("div", { class: "bl-list" });
  const blName = h("input", { type: "text", id: "bln", maxLength: 60, required: true, placeholder: "Meine Liste" });
  const blURL = h("input", { type: "text", inputMode: "url", id: "blu", required: true, autocomplete: "off", placeholder: "https://example.de/liste.txt" });
  const blSubmit = h("button", { class: "primary", type: "submit" }, "Liste hinzufügen");
  let blTimer = null;

  async function loadBlocklists() {
    clearTimeout(blTimer);
    let pending = false;
    try {
      const d = await api("blocklists");
      if (stopped) return;
      renderBlocklists(d);
      pending = d.lists.some((l) => l.pending);
    } catch (e) {
      if (stopped) return;
      showError(e);
    }
    blTimer = setTimeout(loadBlocklists, pending ? 3000 : 30000);
  }

  async function setBlocklist(item, enabled) {
    errorBox.hidden = true;
    try {
      await api("blocklists/" + encodeURIComponent(item.id), { method: "PUT", body: { enabled } });
      toast(enabled ? `${item.name} eingeschaltet` : `${item.name} ausgeschaltet`);
    } catch (e) {
      showError(e);
    }
    loadBlocklists();
  }

  function removeBlocklist(item) {
    confirmAction("Liste löschen?", `${item.name} wird entfernt, die Adressen daraus sind danach nicht mehr gesperrt.`, "Löschen", async () => {
      errorBox.hidden = true;
      try {
        await api("blocklists/" + encodeURIComponent(item.id), { method: "DELETE" });
        toast("Gelöscht");
      } catch (e) {
        showError(e);
      }
      loadBlocklists();
    });
  }

  const blStamp = (ts) => `${fmtDate.format(new Date(ts))}, ${fmtTime.format(new Date(ts))} Uhr`;

  function blocklistLine(l) {
    if (l.error) return h("div", { class: "small bl-error" }, l.fetched_at ? `Abruf gescheitert, die Fassung vom ${blStamp(l.fetched_at)} bleibt aktiv: ${l.error}` : `Abruf gescheitert: ${l.error}. Das Panel versucht es alle 30 Minuten erneut.`);
    if (l.pending) return h("div", { class: "small muted" }, "Wird geladen …");
    if (l.fetched_at) return h("div", { class: "small muted" }, `${nf.format(l.count)} Einträge, Stand ${blStamp(l.fetched_at)}`);
    return null;
  }

  function renderBlocklists(d) {
    const st = d.status;
    const problem = d.error || (st && st.error);
    const active = d.lists.some((l) => l.enabled);
    blSummary.replaceChildren(
      problem ? h("div", { class: "state small" }, h("i", { class: "dot bad" }), problem)
        : st && st.networks ? h("div", { class: "state small" }, h("i", { class: "dot good" }), `${nf.format(st.networks)} Netze gesperrt, ${nf.format(st.dropped)} Pakete abgewiesen`)
        : active ? h("div", { class: "state small" }, h("i", { class: "dot warn pulse" }), "Wird eingerichtet …")
        : h("div", { class: "state small" }, h("i", { class: "dot" }), "Keine Liste aktiv"));
    blBox.replaceChildren(...d.lists.map((l) => {
      const input = h("input", { type: "checkbox", "aria-label": l.name, checked: l.enabled || !!l.included_by, disabled: !!l.included_by, onchange: () => {
        const on = input.checked;
        if (on && l.warning) {
          input.checked = false;
          confirmAction(`${l.name} einschalten?`, l.warning, "Einschalten", () => setBlocklist(l, true));
          return;
        }
        setBlocklist(l, on);
      } });
      return h("div", { class: "bl-row" },
        h("div", { class: "bl-text" },
          h("div", { class: "bl-name" }, l.name, l.recommended ? h("span", { class: "tag" }, "Empfohlen") : null),
          l.description ? h("div", { class: "small muted" }, l.description) : null,
          l.custom ? h("code", { class: "bl-url" }, l.urls[0]) : null,
          l.warning ? h("div", { class: "small bl-warning" }, l.warning) : null,
          l.included_by ? h("div", { class: "small muted" }, `Über die ${l.included_by} aktiv`) : null,
          l.enabled || l.included_by ? blocklistLine(l) : null),
        h("div", { class: "bl-controls" },
          l.custom ? h("button", { class: "danger", "aria-label": `${l.name} löschen`, onclick: () => removeBlocklist(l) }, "Löschen") : null,
          h("label", { class: "switch" }, input, h("i"))));
    }));
  }

  const blForm = h("form", { class: "acme-form", onsubmit: async (e) => {
    e.preventDefault();
    errorBox.hidden = true;
    blSubmit.disabled = true;
    try {
      const item = await api("blocklists", { method: "POST", body: { name: blName.value, url: blURL.value } });
      blName.value = blURL.value = "";
      toast(`${item.name} hinzugefügt`);
      loadBlocklists();
    } catch (ex) {
      showError(ex);
    }
    blSubmit.disabled = false;
  } },
    h("div", { class: "field" }, h("label", { for: "bln" }, "Name"), blName),
    h("div", { class: "field" }, h("label", { for: "blu" }, "Adresse der Liste"), blURL),
    blSubmit);

  // --- Automatische IP-Sperre ---
  const guardState = h("div", { class: "fw-state" });
  const gEnabled = h("input", { type: "checkbox" });
  const number = (id, min, max) => h("input", { type: "number", id, min, max });
  const gWindow = number("gw", 1, 120);
  const gScan = number("gs", 0, 100);
  const gNotFound = number("gn", 0, 1000);
  const gAuth = number("ga", 0, 1000);
  const gUnknown = number("gu", 0, 100);
  const gRepeat = number("gr", 0, 1000);
  const gWaf = number("gwaf", 0, 1000);
  const gHours = number("gh", 1, 8760);
  const gExempt = h("textarea", { id: "ge", rows: 2, placeholder: "203.0.113.7", spellcheck: false });
  const gNotify = h("input", { type: "checkbox" });
  const gSave = h("button", { class: "primary", onclick: saveGuard }, "Speichern");
  const gScanBtn = h("button", { onclick: () => scan(false) }, "Letzte 24 Stunden prüfen");
  const scanResult = h("div", { class: "scan-result" });
  const banList = h("div", {});
  const banIP = h("input", { type: "text", id: "bi", placeholder: "203.0.113.7 oder 203.0.113.0/24", spellcheck: false });
  const banHours = h("select", { id: "bh", "aria-label": "Dauer" },
    h("option", { value: "24" }, "24 Stunden"), h("option", { value: "168" }, "7 Tage"),
    h("option", { value: "720" }, "30 Tage"), h("option", { value: "0" }, "Dauerhaft"));
  const banForm = h("form", { class: "ban-form", onsubmit: addBan }, h("div", { class: "field" }, h("label", { for: "bi" }, "IP von Hand sperren"), banIP), banHours, h("button", { type: "submit" }, "Sperren"));
  const threshold = (id, input, label, hint) => h("div", { class: "field" }, h("label", { for: id }, label), input, h("div", { class: "hint" }, hint));

  // --- Server-Kennung ---
  const hideServer = h("input", { type: "checkbox", onchange: saveHideServer });

  root.append(
    h("div", { class: "page-head" }, h("h1", {}, "Sicherheit")),
    errorBox,
    h("section", { class: "card updates-card" },
      h("h2", {}, "Länder"),
      h("div", { class: "mode-row", role: "radiogroup", "aria-label": "Art der Regel" },
        h("label", { class: "check" }, modeBlock, "Gewählte Länder sperren"),
        h("label", { class: "check" }, modeAllow, "Nur gewählte Länder freigeben")),
      intro,
      stateBox,
      h("div", { class: "field" }, chipsLabel, chips),
      search,
      list,
      h("div", { class: "button-row save-row" }, saveBtn, changed)),
    h("section", { class: "card updates-card" },
      h("h2", {}, "Blocklisten"),
      h("p", { class: "hint security-intro" }, "Adressen aus eingeschalteten Listen werden abgewiesen, noch bevor eine TLS-Verbindung zustande kommt. Das Panel aktualisiert die Listen alle 6 Stunden selbst. Interne Netze und die Einträge unter „Nie sperren“ bleiben immer offen. Das gilt für Port 443, nicht für Port 80 und nicht für Streams."),
      blSummary,
      blBox,
      h("h3", { class: "bl-add" }, "Eigene Liste hinzufügen"),
      h("p", { class: "hint" }, "Dafür braucht es kein Update: Jede über HTTPS erreichbare Liste mit IP-Adressen oder CIDR-Netzen funktioniert, auch als JSON oder CSV."),
      blForm),
    h("section", { class: "card updates-card" },
      h("h2", {}, "Automatische IP-Sperre"),
      h("p", { class: "hint security-intro" }, "Das Panel wertet die Zugriffe laufend aus und sperrt Adressen, die nach Schwachstellen suchen oder Passwörter durchprobieren, auf Port 80 und 443. Wer wiederkommt, bleibt länger draußen: siebenfache, dann dreißigfache Dauer. Interne Netze werden nie gesperrt. Anwendungen, die ein falsches Passwort mit Status 200 beantworten, lassen sich an Anmeldefehlern nicht erkennen."),
      guardState,
      banList,
      banForm,
      h("details", { class: "table-view guard-rules" },
        h("summary", {}, "Regeln und Ausnahmen"),
        h("label", { class: "check" }, gEnabled, "Automatisch sperren"),
        h("div", { class: "threshold-grid" },
          threshold("gs", gScan, "Scan-Pfade", "Etwa /.env oder /.git/config. Kein normaler Besucher ruft das auf."),
          threshold("ga", gAuth, "Anmeldefehler", "Status 401 und 403, bei mindestens zwei Dritteln der Anfragen."),
          threshold("gn", gNotFound, "Nicht gefundene Seiten", "Verschiedene Pfade mit 404, bei mindestens zwei Dritteln der Anfragen."),
          threshold("gu", gUnknown, "Unbekannte Hostnamen", "Durchprobieren von Subdomains, die hier nicht eingerichtet sind."),
          threshold("gr", gRepeat, "Wiederholungen", "Dieselbe Seite oder Anmeldung immer wieder, bei mindestens zwei Dritteln der Seitenaufrufe."),
          threshold("gwaf", gWaf, "WAF-Blocks", "Von der Web-Firewall geblockte Anfragen (nur im Container-Image mit WAF)."),
          threshold("gw", gWindow, "Zeitfenster (Minuten)", "In dieser Zeit müssen die Werte erreicht werden."),
          threshold("gh", gHours, "Sperrdauer (Stunden)", "Für die erste Sperre einer Adresse.")),
        h("p", { class: "hint" }, "0 schaltet eine Regel ab."),
        h("div", { class: "field" }, h("label", { for: "ge" }, "Nie sperren"), gExempt,
          h("div", { class: "hint" }, "Eine IP oder ein CIDR-Bereich pro Zeile, etwa dein Büro oder ein externer Monitoring-Dienst.")),
        h("label", { class: "check" }, gNotify, "Benachrichtigen, höchstens einmal pro Stunde als Sammelnachricht"),
        h("div", { class: "button-row save-row" }, gSave, gScanBtn)),
      scanResult),
    h("section", { class: "card updates-card" },
      h("h2", {}, "Server-Kennung"),
      h("label", { class: "check" }, hideServer, "Eingesetzte Software in Antworten ausblenden"),
      h("p", { class: "hint" }, "Entfernt Server, Via, X-Powered-By und ähnliche Angaben für alle Hosts. Sicherheits-Header stellst du pro Host unter Hosts → Bearbeiten → Erweitert ein.")));

  const currentList = () => lists[mode];
  const savedList = () => (mode === "allow" ? saved.allow : saved.block);
  const same = () => {
    const cur = currentList();
    const old = savedList();
    return mode === saved.mode && old.length === cur.size && old.every((c) => cur.has(c));
  };

  function setMode(next) {
    mode = next;
    modeBlock.checked = mode === "block";
    modeAllow.checked = mode === "allow";
    intro.textContent = mode === "allow"
      ? "Nur Verbindungen aus den gewählten Ländern erreichen Port 443. Adressen, die keinem Land zugeordnet sind, gehören nicht dazu. Port 80 bleibt offen, weil Let's Encrypt von dort Zertifikate prüft; deine Dienste sind darüber nicht erreichbar. Lokale Netze sind immer frei."
      : "Verbindungen aus gesperrten Ländern werden auf Port 443 verworfen, bevor sie Caddy erreichen. Das gilt für alle Hosts. Port 80 bleibt offen, weil Let's Encrypt von dort Zertifikate prüft; deine Dienste sind darüber nicht erreichbar. Lokale Netze können nie gesperrt werden.";
    chipsLabel.textContent = mode === "allow" ? "Freigegebene Länder" : "Gesperrte Länder";
    renderChips();
    renderList();
  }

  function renderChips() {
    const items = [...currentList()].sort((a, b) => countryName(a).localeCompare(countryName(b), "de"));
    const removeLabel = mode === "allow" ? "Nicht mehr freigeben" : "Entsperren";
    const empty = mode === "allow" ? "Noch keine. Wähle mindestens ein Land aus." : "Keine. Alle Länder dürfen zugreifen.";
    chips.replaceChildren(...(items.length
      ? items.map((c) => h("button", { type: "button", class: "chip", title: removeLabel, onclick: () => toggle(c, false) }, flag(c), `${countryName(c)} ×`))
      : [h("span", { class: "small muted" }, empty)]));
    saveBtn.disabled = same() || busy || (mode === "allow" && currentList().size === 0);
    changed.textContent = same() ? "" : "Noch nicht übernommen";
  }

  function toggle(code, on) {
    if (on) currentList().add(code); else currentList().delete(code);
    renderChips();
    renderList();
  }

  function renderList() {
    const q = search.value.trim().toLocaleLowerCase("de");
    const rows = names.filter((c) => !q || countryName(c).toLocaleLowerCase("de").includes(q) || c.toLowerCase() === q);
    list.replaceChildren(...rows.map((c) => {
      const n = traffic.get(c);
      const box = h("input", { type: "checkbox", checked: currentList().has(c), onchange: () => toggle(c, box.checked) });
      return h("label", { class: "check country-row" }, box, flag(c), h("span", { class: "country-name" }, countryName(c)),
        n ? h("span", { class: "small muted count" }, `${nf.format(n)} in 7 Tagen`) : null);
    }));
    if (!rows.length) list.append(h("p", { class: "empty" }, "Kein Land gefunden."));
  }

  function confirmSave() {
    const next = [...currentList()];
    let text;
    if (mode === "allow") {
      text = `Nur noch ${next.length === 1 ? "1 Land" : next.length + " Länder"} ${next.length === 1 ? "erreicht" : "erreichen"} deine Dienste von außen.`;
      if (!currentList().has("DE")) text += " Deutschland ist nicht dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.";
      else text += " Im Urlaub oder über einen VPN-Dienst im Ausland kommst du dann nicht mehr an deine Dienste.";
      const excluded = [...traffic].filter(([c]) => c !== "LAN" && !currentList().has(c)).reduce((sum, [, n]) => sum + n, 0);
      if (excluded) text += ` In den letzten 7 Tagen kamen ${nf.format(excluded)} Zugriffe aus anderen Ländern.`;
    } else {
      text = next.length ? `${plural(next.length, "Land wird", "Länder werden")} gesperrt.` : "Die Sperre wird aufgehoben.";
      if (currentList().has("DE")) text += " Deutschland ist dabei: Von unterwegs erreichst du deine Dienste dann nicht mehr über dein deutsches Mobilfunknetz.";
    }
    confirmAction(mode === "allow" ? "Freigabe übernehmen?" : "Ländersperre übernehmen?", text, "Übernehmen", async () => {
      errorBox.hidden = true;
      try {
        await api("security/countries", { method: "PUT", body: { mode, countries: next } });
        toast("Regel wird geladen …");
        busy = true;
        saved = { ...saved, mode, [mode]: next };
        renderChips();
        load();
      } catch (e) {
        showError(e);
      }
    });
  }

  function renderState(d) {
    const f = d.firewall;
    const parts = [];
    if (busy) parts.push(h("div", { class: "state small" }, h("i", { class: "dot warn pulse" }), "Wird geladen …"));
    else if (f && f.error) parts.push(h("div", { class: "form-error small" }, f.error));
    else if (f && f.countries && f.countries.length) {
      const verb = f.mode === "allow" ? "freigegeben" : "gesperrt";
      parts.push(h("div", { class: "state small" }, h("i", { class: "dot good" }),
        `Aktiv: ${plural(f.countries.length, "Land", "Länder")} ${verb}, ${nf.format(f.networks)} Netzbereiche, seit ${fmtStamp.format(new Date(f.applied_at))}`));
      parts.push(h("div", { class: "small muted" }, `Bisher ${nf.format(f.dropped || 0)} Pakete verworfen (Stand der letzten Prüfung). Verworfene Verbindungen erscheinen nicht in den Zugriffen.`));
    } else parts.push(h("div", { class: "state small" }, h("i", { class: "dot" }), "Keine Länderregel aktiv"));
    stateBox.replaceChildren(...parts);
  }

  // --- IP-Sperre ---
  const REASONS = { scan: "Scan", auth: "Anmeldefehler", not_found: "Nicht gefunden", unknown_hosts: "Unbekannte Hosts", repeat: "Wiederholung", waf: "WAF", manual: "Von Hand" };
  const reasonLabel = (r) => REASONS[r] || r;

  function fillGuard(g) {
    gEnabled.checked = g.enabled;
    gWindow.value = g.window_minutes;
    gScan.value = g.scan_hits;
    gNotFound.value = g.not_found;
    gAuth.value = g.auth_fails;
    gUnknown.value = g.unknown_hosts;
    gRepeat.value = g.repeat_hits ?? 30;
    gWaf.value = g.waf_blocks ?? 10;
    gHours.value = g.ban_hours;
    gExempt.value = (g.exempt || []).join("\n");
    gNotify.checked = g.notify;
  }

  function guardBody() {
    return {
      enabled: gEnabled.checked, window_minutes: Number(gWindow.value) || 0, scan_hits: Number(gScan.value) || 0,
      not_found: Number(gNotFound.value) || 0, auth_fails: Number(gAuth.value) || 0, unknown_hosts: Number(gUnknown.value) || 0,
      repeat_hits: Number(gRepeat.value) || 0, waf_blocks: Number(gWaf.value) || 0,
      ban_hours: Number(gHours.value) || 0, exempt: gExempt.value.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean), notify: gNotify.checked,
    };
  }

  async function saveGuard() {
    errorBox.hidden = true;
    try {
      fillGuard(await api("security/guard", { method: "PUT", body: guardBody() }));
      toast("Gespeichert");
      load();
    } catch (e) {
      showError(e);
    }
  }

  // Der Probelauf nutzt die gespeicherten Regeln.
  async function scan(apply) {
    errorBox.hidden = true;
    gScanBtn.disabled = true;
    try {
      const r = await api("security/guard/scan", { method: "POST", body: { apply } });
      if (apply) {
        toast(`${plural(r.added, "Adresse", "Adressen")} gesperrt`);
        scanResult.replaceChildren();
        load();
        return;
      }
      if (!r.matches.length) {
        scanResult.replaceChildren(h("p", { class: "small muted" }, "In den letzten 24 Stunden hätte keine weitere Adresse eine Regel ausgelöst."));
        return;
      }
      scanResult.replaceChildren(
        h("h3", {}, `${plural(r.matches.length, "Adresse", "Adressen")} der letzten 24 Stunden`),
        h("div", { class: "scroll-x" }, h("table", { class: "compact ban-table" },
          h("thead", {}, h("tr", {}, h("th", {}, "Adresse"), h("th", {}, "Grund"), h("th", {}, "Details"), h("th", {}, "Host"))),
          h("tbody", {}, r.matches.map((m) => h("tr", {},
            h("td", { class: "mono" }, flag(m.country), " ", m.ip),
            h("td", {}, reasonLabel(m.reason)),
            h("td", { class: "ban-detail" }, m.detail),
            h("td", {}, m.host)))))),
        h("div", { class: "button-row save-row" },
          h("button", { class: "primary", onclick: () => scan(true) }, "Alle sperren"),
          h("button", { onclick: () => scanResult.replaceChildren() }, "Verwerfen")));
    } catch (e) {
      showError(e);
    } finally {
      gScanBtn.disabled = false;
    }
  }

  async function addBan(e) {
    e.preventDefault();
    errorBox.hidden = true;
    try {
      const r = await api("security/bans", { method: "POST", body: { ip: banIP.value.trim(), hours: Number(banHours.value) } });
      banIP.value = "";
      toast(`${r.ip} gesperrt`);
      load();
    } catch (ex) {
      showError(ex);
    }
  }

  function removeBan(ip, exempt) {
    confirmAction(exempt ? "Nie mehr sperren?" : "Sperre aufheben?",
      exempt ? `${ip} wird entsperrt und kommt auf die Liste „Nie sperren“.` : `${ip} wird entsperrt. Macht die Adresse weiter, wird sie erneut gesperrt.`,
      exempt ? "Nie mehr sperren" : "Aufheben", async () => {
        errorBox.hidden = true;
        try {
          await api(`security/bans?ip=${encodeURIComponent(ip)}${exempt ? "&exempt=1" : ""}`, { method: "DELETE" });
          toast(`${ip} entsperrt`);
          if (exempt) gExempt.value = [...gExempt.value.split("\n").filter(Boolean), ip].join("\n");
          load();
        } catch (e) {
          showError(e);
        }
      });
  }

  function renderBans(d) {
    const st = d.ban_status;
    const parts = [];
    if (st && st.error) parts.push(h("div", { class: "form-error small" }, st.error));
    if (!d.guard.enabled) parts.push(h("div", { class: "state small" }, h("i", { class: "dot" }), `Automatik ausgeschaltet, ${plural(d.bans_total, "Sperre", "Sperren")} aktiv`));
    else parts.push(h("div", { class: "state small" }, h("i", { class: "dot good" }), `Automatik aktiv, ${plural(d.bans_total, "Adresse", "Adressen")} gesperrt`));
    if (st && !st.error) parts.push(h("div", { class: "small muted" }, `Bisher ${nf.format(st.dropped || 0)} Pakete verworfen (Stand ${fmtStamp.format(new Date(st.applied_at))}).`));
    guardState.replaceChildren(...parts);
    if (!d.bans.length) { banList.replaceChildren(); return; }
    banList.replaceChildren(
      h("div", { class: "scroll-x ban-scroll" }, h("table", { class: "compact ban-table" },
        h("thead", {}, h("tr", {}, h("th", {}, "Adresse"), h("th", {}, "Grund"), h("th", {}, "Details"), h("th", {}, "Seit"), h("th", {}, "Bis"), h("th", {}, ""))),
        h("tbody", {}, d.bans.map((b) => h("tr", {},
          h("td", { class: "mono" }, flag(b.country), " ", b.ip),
          h("td", {}, reasonLabel(b.reason), b.strikes > 1 ? ` (${b.strikes}.)` : ""),
          h("td", { class: "ban-detail", title: b.host }, b.detail),
          h("td", { class: "nowrap" }, fmtStamp.format(new Date(b.created_at))),
          h("td", { class: "nowrap" }, b.expires_at ? fmtStamp.format(new Date(b.expires_at)) : "Dauerhaft"),
          h("td", {}, h("div", { class: "ban-actions" },
            h("button", { onclick: () => removeBan(b.ip, false) }, "Aufheben"),
            h("button", { onclick: () => removeBan(b.ip, true) }, "Nie sperren")))))))),
      ...(d.bans_total > d.bans.length ? [h("p", { class: "small muted" }, `Die neuesten ${d.bans.length} von ${nf.format(d.bans_total)}.`)] : []));
  }

  async function saveHideServer() {
    errorBox.hidden = true;
    try {
      await api("security/hide-server", { method: "PUT", body: { enabled: hideServer.checked } });
      toast("In Caddy übernommen");
    } catch (e) {
      hideServer.checked = !hideServer.checked;
      showError(e);
    }
  }

  async function load(first) {
    clearTimeout(timer);
    try {
      const d = await api("security");
      if (stopped) return;
      saved = { mode: d.mode, block: d.blocked, allow: d.allowed };
      if (first) {
        lists.block = new Set(d.blocked);
        lists.allow = new Set(d.allowed);
        setMode(d.mode);
        fillGuard(d.guard);
        hideServer.checked = d.hide_server;
      }
      busy = !!(d.queued || (d.running && d.running !== ""));
      renderState(d);
      renderChips();
      renderBans(d);
    } catch (e) {
      if (stopped) return;
      showError(e);
    }
    if (!stopped) timer = setTimeout(load, busy ? 2000 : 30000);
  }

  // Länder mit Zugriffen zuerst, sie sind die wahrscheinlichsten Kandidaten.
  Promise.all([loadWorld(), api("stats?range=7d").catch(() => null)]).then(([world, stats]) => {
    if (stopped) return;
    traffic = new Map(((stats && stats.countries) || []).map((c) => [c.key, c.count]));
    names = Object.keys(world.countries).sort((a, b) =>
      (traffic.get(b) || 0) - (traffic.get(a) || 0) || countryName(a).localeCompare(countryName(b), "de"));
    renderList();
  }).catch(showError);
  load(true);
  loadBlocklists();
  return () => { stopped = true; clearTimeout(timer); };
}

const ERROR_GROUPS = [
  ["unavailable", "Dienst nicht erreichbar", "502, 503 und 504: Das Ziel ist ausgefallen oder antwortet nicht. Die Seite lädt sich alle 30 Sekunden neu."],
  ["forbidden", "Kein Zugriff", "401 und 403: Die Zugriffsliste des Hosts lässt die Adresse nicht zu."],
  ["not_found", "Nicht gefunden", "404: 404-Hosts und, wenn als Standardseite „Fehlerseite 404“ gewählt ist, unbekannte Domains."],
  ["other", "Sonstige Fehler", "Alle anderen Fehler, die Caddy selbst erzeugt."],
  ["maintenance", "Wartung", "Für Hosts im Wartungsmodus, auch wenn eigene Fehlerseiten ausgeschaltet sind. Pro Host lässt sich ein eigener Text festlegen."],
];

function viewErrorPages(root) {
  let defaults = {};
  const err = h("div", { class: "form-error", role: "alert", hidden: true });
  const enabled = h("input", { type: "checkbox", id: "epe", onchange: sync });
  const groups = ERROR_GROUPS.map(([key, label, hint]) => {
    const title = h("input", { type: "text", id: `ep-${key}-t`, maxLength: 120 });
    const text = h("textarea", { id: `ep-${key}-x`, rows: 2, maxLength: 1000 });
    const html = h("textarea", { id: `ep-${key}-h`, class: "pem", rows: 5, spellcheck: false, placeholder: "<!doctype html> …" });
    const custom = h("details", { class: "table-view" }, h("summary", {}, "Eigene HTML-Seite"),
      h("div", { class: "field ep-html" }, h("label", { for: `ep-${key}-h` }, "HTML, ersetzt Titel und Text"), html,
        h("div", { class: "hint" }, "Schreibe {{code}} für den Fehlercode und {{text}} für den Text. Bis zu 64 KB. Besucher sehen die Seite ohne Einschränkung, Skripte laufen also.")));
    const preview = h("a", { class: "button", href: `api/error-pages/preview/${key}`, target: "_blank", rel: "noopener" }, "Vorschau");
    const reset = h("button", { type: "button", onclick: () => {
      title.value = defaults[key].title;
      text.value = defaults[key].text;
      html.value = "";
      custom.open = false;
    } }, "Zurücksetzen");
    return { key, title, text, html, custom, box: h("fieldset", {},
      h("legend", {}, label),
      h("div", { class: "hint" }, hint),
      h("div", { class: "field" }, h("label", { for: `ep-${key}-t` }, "Titel"), title),
      h("div", { class: "field" }, h("label", { for: `ep-${key}-x` }, "Text"), text),
      custom,
      h("div", { class: "button-row" }, preview, reset)) };
  });
  const grid = h("div", { class: "notify-channels" }, groups.map((g) => g.box));
  function sync() { grid.hidden = !enabled.checked; }
  function fill(c) {
    enabled.checked = c.enabled;
    for (const g of groups) {
      const p = c.pages[g.key];
      g.title.value = p.title;
      g.text.value = p.text;
      g.html.value = p.html;
      g.custom.open = !!p.html;
    }
    sync();
  }
  const save = h("button", { class: "primary", type: "submit" }, "Speichern");
  api("error-pages").then((d) => { defaults = d.defaults; fill(d.config); }).catch((e) => { err.textContent = e.message; err.hidden = false; });
  root.append(h("div", { class: "page-head" }, h("h1", {}, "Fehlerseiten")), h("section", { class: "card" },
    h("p", { class: "hint error-pages-intro" }, "Das sehen Besucher im Browser, wenn Caddy selbst einen Fehler meldet, etwa bei einem ausgefallenen Dienst. Fehlerseiten, die eine Anwendung selbst sendet, bleiben unverändert. Apps und Schnittstellen bekommen weiterhin nur den Status."),
    h("form", { class: "error-pages", onsubmit: async (e) => {
      e.preventDefault();
      err.hidden = true;
      save.disabled = true;
      try {
        const pages = {};
        for (const g of groups) pages[g.key] = { title: g.title.value, text: g.text.value, html: g.html.value };
        fill(await api("error-pages", { method: "PUT", body: { enabled: enabled.checked, pages } }));
        toast("Gespeichert und in Caddy übernommen");
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
      }
      save.disabled = false;
    } },
      err,
      h("label", { class: "check" }, enabled, "Eigene Fehlerseiten anzeigen"),
      grid,
      h("div", { class: "button-row" }, save, h("span", { class: "small muted ep-note" }, "Die Vorschau zeigt den zuletzt gespeicherten Stand.")))));
}

// Einstellungen für Benachrichtigungen. Geheimnisse kommen nie vom Server zurück: Ein
// leeres Feld bedeutet „unverändert“, gelöscht wird nur über die eigene Schaltfläche.
function notifyCard() {
  let current = null;
  const err = h("div", { class: "form-error", role: "alert", hidden: true });
  const fail = (e) => { err.textContent = e.message; err.hidden = false; };

  const tgEnabled = h("input", { type: "checkbox" });
  const tgToken = h("input", { type: "password", id: "ntt", autocomplete: "off", spellcheck: false });
  const tgChat = h("input", { type: "text", id: "ntc", placeholder: "123456789", spellcheck: false });
  const tgChats = h("div", { class: "chat-choices" });
  const tgResult = h("div", { class: "small", role: "status" });
  const tgClear = h("button", { type: "button", class: "ghost danger", hidden: true, onclick: () => clearSecret("telegram") }, "Token löschen");

  const mailEnabled = h("input", { type: "checkbox" });
  const mailHost = h("input", { type: "text", id: "nmh", placeholder: "smtp.example.de", spellcheck: false });
  const mailPort = h("input", { type: "number", id: "nmp", min: 1, max: 65535 });
  const mailSecurity = h("select", { id: "nms", onchange: () => {
    const defaults = { starttls: "587", tls: "465", none: "25" };
    if (Object.values(defaults).includes(mailPort.value)) mailPort.value = defaults[mailSecurity.value];
  } },
    h("option", { value: "starttls" }, "STARTTLS"), h("option", { value: "tls" }, "TLS"), h("option", { value: "none" }, "Keine"));
  const mailUser = h("input", { type: "text", id: "nmu", autocomplete: "off", spellcheck: false });
  const mailPass = h("input", { type: "password", id: "nmw", autocomplete: "new-password" });
  const mailFrom = h("input", { type: "email", id: "nmf", placeholder: "proxy@example.de", spellcheck: false });
  const mailTo = h("input", { type: "text", id: "nmt", placeholder: "du@example.de", spellcheck: false });
  const mailResult = h("div", { class: "small", role: "status" });
  const mailClear = h("button", { type: "button", class: "ghost danger", hidden: true, onclick: () => clearSecret("email") }, "Passwort löschen");

  function payload() {
    return {
      telegram: { enabled: tgEnabled.checked, chat_id: tgChat.value, token: tgToken.value },
      email: {
        enabled: mailEnabled.checked, host: mailHost.value, port: Number(mailPort.value) || 0, security: mailSecurity.value,
        username: mailUser.value, password: mailPass.value, from: mailFrom.value, to: mailTo.value,
      },
    };
  }

  function statusLine(st) {
    if (st.last_error) return h("div", { class: "state small" }, h("i", { class: "dot bad" }), "Letzter Versand fehlgeschlagen: " + st.last_error);
    if (st.last_ok) return h("div", { class: "state small" }, h("i", { class: "dot good" }), "Zuletzt versendet: " + fmtStamp.format(new Date(st.last_ok)));
    return h("div", { class: "small muted" }, "Noch keine Nachricht wegen eines Ausfalls versendet.");
  }

  function fill(v) {
    current = v;
    tgEnabled.checked = v.telegram.enabled;
    tgChat.value = v.telegram.chat_id;
    tgToken.value = "";
    tgToken.placeholder = v.telegram.token_set ? "Gespeichert, leer = unverändert" : "123456:ABC…";
    tgClear.hidden = !v.telegram.token_set;
    tgStatus.replaceChildren(statusLine(v.telegram_status));
    mailEnabled.checked = v.email.enabled;
    mailHost.value = v.email.host;
    mailPort.value = v.email.port;
    mailSecurity.value = v.email.security;
    mailUser.value = v.email.username;
    mailPass.value = "";
    mailPass.placeholder = v.email.password_set ? "Gespeichert, leer = unverändert" : "";
    mailClear.hidden = !v.email.password_set;
    mailFrom.value = v.email.from;
    mailTo.value = v.email.to;
    mailStatus.replaceChildren(statusLine(v.email_status));
  }

  async function save(extra) {
    err.hidden = true;
    const body = payload();
    if (extra) extra(body);
    fill(await api("notifications", { method: "PUT", body }));
  }

  async function clearSecret(channel) {
    try {
      await save((b) => {
        if (channel === "telegram") { b.telegram.clear_token = true; b.telegram.enabled = false; }
        else b.email.clear_password = true;
      });
      toast(channel === "telegram" ? "Token gelöscht, Telegram ist deaktiviert" : "Passwort gelöscht");
    } catch (e) { fail(e); }
  }

  async function test(channel, result, button) {
    result.className = "small";
    result.textContent = "Wird gesendet …";
    button.disabled = true;
    try {
      await save();
      await api("notifications/test", { method: "POST", body: { channel } });
      result.textContent = channel === "telegram" ? "Gesendet. Prüfe jetzt Telegram." : "Gesendet. Prüfe jetzt dein Postfach, auch den Spam-Ordner.";
    } catch (e) {
      result.textContent = e.message;
      result.className = "small form-error";
    }
    button.disabled = false;
  }

  const tgTest = h("button", { type: "button", onclick: () => test("telegram", tgResult, tgTest) }, "Speichern und testen");
  const mailTest = h("button", { type: "button", onclick: () => test("email", mailResult, mailTest) }, "Speichern und testen");
  const findChat = h("button", { type: "button", onclick: async () => {
    tgChats.replaceChildren(h("span", { class: "small muted" }, "Wird gesucht …"));
    try {
      const chats = await api("notifications/telegram/chats", { method: "POST", body: { token: tgToken.value } });
      if (!chats.length) {
        tgChats.replaceChildren(h("span", { class: "small" }, "Noch keine Nachricht gefunden. Schreibe deinem Bot in Telegram etwas und versuche es erneut."));
        return;
      }
      if (chats.length === 1) tgChat.value = String(chats[0].id);
      tgChats.replaceChildren(h("span", { class: "small muted" }, chats.length === 1 ? "Gefunden: " : "Bitte wählen: "),
        ...chats.map((c) => h("button", { type: "button", class: "ghost", onclick: () => { tgChat.value = String(c.id); } }, `${c.title || "Chat"} (${c.id})`)));
    } catch (e) {
      tgChats.replaceChildren(h("span", { class: "small form-error" }, e.message));
    }
  } }, "Chat-ID finden");

  const tgStatus = h("div");
  const mailStatus = h("div");

  const form = h("form", {
    class: "notify-form",
    onsubmit: async (e) => {
      e.preventDefault();
      try {
        await save();
        toast("Benachrichtigungen gespeichert");
      } catch (ex) { fail(ex); }
    },
  },
    err,
    h("div", { class: "notify-channels" },
      h("fieldset", {},
        h("legend", {}, "Telegram"),
        h("label", { class: "check" }, tgEnabled, "Über Telegram benachrichtigen"),
        h("ol", { class: "steps small" },
          h("li", {}, "In Telegram mit ", h("code", {}, "@BotFather"), " per ", h("code", {}, "/newbot"), " einen Bot anlegen und den Token unten eintragen."),
          h("li", {}, "Dem neuen Bot eine beliebige Nachricht schreiben."),
          h("li", {}, "„Chat-ID finden“ klicken, dann speichern und testen.")),
        h("div", { class: "field" }, h("label", { for: "ntt" }, "Bot-Token"), tgToken),
        h("div", { class: "field" }, h("label", { for: "ntc" }, "Chat-ID"),
          h("div", { class: "inline" }, tgChat, findChat), tgChats),
        tgStatus,
        h("div", { class: "button-row" }, tgTest, tgClear),
        tgResult),
      h("fieldset", {},
        h("legend", {}, "E-Mail"),
        h("label", { class: "check" }, mailEnabled, "Per E-Mail benachrichtigen"),
        h("div", { class: "row-mail" },
          h("div", { class: "field" }, h("label", { for: "nmh" }, "Mailserver"), mailHost),
          h("div", { class: "field" }, h("label", { for: "nms" }, "Verschlüsselung"), mailSecurity),
          h("div", { class: "field" }, h("label", { for: "nmp" }, "Port"), mailPort)),
        h("div", { class: "row-2" },
          h("div", { class: "field" }, h("label", { for: "nmu" }, "Benutzername"), mailUser),
          h("div", { class: "field" }, h("label", { for: "nmw" }, "Passwort"), mailPass)),
        h("div", { class: "row-2" },
          h("div", { class: "field" }, h("label", { for: "nmf" }, "Absender"), mailFrom),
          h("div", { class: "field" }, h("label", { for: "nmt" }, "Empfänger"), mailTo)),
        mailStatus,
        h("div", { class: "button-row" }, mailTest, mailClear),
        mailResult)),
    h("div", {}, h("button", { class: "primary", type: "submit" }, "Speichern")));

  api("notifications").then(fill).catch(fail);
  return h("section", { class: "card notify-card" },
    h("h2", {}, "Benachrichtigungen"),
    h("p", { class: "hint notify-intro" }, "Du erhältst eine Nachricht, wenn ein Host ausfällt und wenn er wieder erreichbar ist. Gleichzeitige Ausfälle werden zusammengefasst."),
    form);
}

start();
