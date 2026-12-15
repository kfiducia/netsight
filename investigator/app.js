// Netsight Investigator — single-page UI. State lives in the URL so every view is shareable.
"use strict";

// ── state ──────────────────────────────────────────────────────────────────────────────────
const RANGES = { "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000 };
const LABELS = { device: "device", name: "name~", vlan: "vlan", ip: "ip", lip: "local ip", asn: "asn", org: "network~",
  domain: "domain", host: "host~", port: "port", lport: "local port", cc: "country", proto: "proto", dir: "dir", rdevice: "to device", svcport: "service port", service: "service", app: "app", resolver: "DNS server" };
// "service" = your traffic label if one matches, else the domain, else the network.
const DEFAULT_LEVELS = "vlan,device,service";
// "Between devices" defaults to who talks to whom: the internet-side columns are all "home network" there.
const INTERNAL_LEVELS = "vlan,device,rdevice";
const levels = () => S.levels || (S.scope === "internal" ? INTERNAL_LEVELS : DEFAULT_LEVELS);
// Diagrams that end in the receiving home device: nothing to show for internet-only traffic.
const RDEVICE_ONLY = (k) => k.split(",").includes("rdevice");
const SANKEYS = {
  "vlan,device,service": "VLAN → device → service",
  "vlan,device,rdevice": "VLAN → device → device it talks to",
  "device,svcport,rdevice": "device → service port → device it talks to",
  "service,device": "service → device",
  "vlan,device,org": "VLAN → device → network",
  "vlan,device,domain": "VLAN → device → domain",
  "vlan,device,app": "VLAN → device → app (Snort AppID, last 2 days)",
  "device,domain,port": "device → domain → port",
  "org,domain,device": "network → domain → device",
  "cc,org,device": "country → network → device",
  "vlan,device,port,org": "VLAN → device → port → network",
};
let S = readState();
let SITE = {}; // site settings from GET /api (site.toml): grafana_url, llm_presets, intel {provider, label}, vlan_names
// A network's display name (Networks settings), else the name it's stored under (site.toml).
const vlanName = (v) => (SITE.vlan_names || {})[v] || v;
const vlanKey = (v) => { const n = SITE.vlan_names || {}; if (n[v]) return v; const hit = Object.keys(n).filter((k) => n[k].toLowerCase() === String(v).toLowerCase()); return hit.length === 1 ? hit[0] : v; };
// Between devices, the receiving side's "domain" is home/<its VLAN>.
const homeName = (v) => (/^home\//.test(v) ? "home/" + vlanName(v.slice(5)) : v);
const intelOn = () => !!SITE.intel && SITE.intel.provider !== "none";

function readState() {
  const u = new URLSearchParams(location.search);
  return {
    tab: u.get("tab") || "overview",
    r: u.get("r") || (u.get("from") ? null : "6h"),
    from: +u.get("from") || 0, to: +u.get("to") || 0,
    scope: u.get("scope") || "internet",
    f: u.getAll("f"),
    // "" = the scope's default (levels()); device,port,rdevice was renamed to the service-port diagram.
    levels: (u.get("levels") || "").replace(/^device,port,rdevice$/, "device,svcport,rdevice"),
    top: +u.get("top") || 15,
    by: u.get("by") || "ip",
    hunt: u.get("hunt") || "",
    // Connections tab: "" = grouped into conversations, "all" = every connection; and the grouped sort.
    cview: u.get("cview") === "all" ? "all" : "",
    csort: ["bytes", "conns"].includes(u.get("csort")) ? u.get("csort") : "last",
  };
}
function writeState(push = true) {
  const u = new URLSearchParams();
  if (S.tab !== "overview") u.set("tab", S.tab);
  if (S.r) u.set("r", S.r); else { u.set("from", S.from); u.set("to", S.to); }
  if (S.scope !== "internet") u.set("scope", S.scope);
  S.f.forEach((f) => u.append("f", f));
  if (S.levels) u.set("levels", S.levels);
  if (S.top !== 15) u.set("top", S.top);
  if (S.by !== "ip") u.set("by", S.by);
  if (S.hunt) u.set("hunt", S.hunt);
  if (S.cview) u.set("cview", S.cview);
  if (S.csort !== "last") u.set("csort", S.csort);
  const url = location.pathname + "?" + u.toString();
  push ? history.pushState(null, "", url) : history.replaceState(null, "", url);
}
function timeRange() {
  if (S.r) { const now = Math.floor(Date.now() / 1000); return [now - RANGES[S.r], now + 60]; }
  return [S.from, S.to];
}
function apiParams(extra = {}) {
  const [from, to] = timeRange();
  const p = new URLSearchParams({ from, to, scope: S.scope, ...extra });
  S.f.forEach((f) => p.append("f", f));
  return p;
}
async function api(path, extra) {
  const r = await fetch("api/" + path + "?" + apiParams(extra));
  const body = await r.json().catch(() => ({ error: "bad response (" + r.status + ")" }));
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

// ── formatting ─────────────────────────────────────────────────────────────────────────────
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function bytes(b) { b = +b || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1000 && i < 4) { b /= 1000; i++; } return (b < 10 && i ? b.toFixed(1) : Math.round(b)) + " " + u[i]; }
const num = (n) => (+n || 0).toLocaleString();
function when(s, ms = false) { if (!s) return ""; const d = new Date(ms ? s : s * 1000); return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
function ago(s) { const d = Date.now() / 1000 - s; if (d < 90) return "just now"; if (d < 5400) return Math.round(d / 60) + "m ago"; if (d < 129600) return Math.round(d / 3600) + "h ago"; return Math.round(d / 86400) + "d ago"; }
function dur(sec) { sec = Math.round(sec); if (sec < 60) return sec + "s"; if (sec < 3600) return Math.round(sec / 60) + "m"; if (sec < 86400) return (sec / 3600).toFixed(1) + "h"; return (sec / 86400).toFixed(1) + "d"; }
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

// Clickable entity. key = filter key; info = entity type for the details drawer.
const INFO = { ip: "ip", domain: "domain", host: "host", asn: "asn", device: "device" };
// Port tooltip + short service name. proto may be unknown (bare number) -> try tcp then udp.
function portTip(proto, port) {
  const info = portInfo(proto, port) || (!proto && (portInfo("tcp", port) || portInfo("udp", port)));
  return info ? { name: info[0], desc: info[1], watch: info[2] === "watch" } : null;
}
function ent(key, value, label, cls = "", proto = "") {
  if (value === null || value === undefined || value === "") return '<span class="dim">—</span>';
  const t = INFO[key];
  let title = "Click: filter · Alt-click: exclude", suffix = "";
  if (key === "vlan" && (label == null || label === value)) {
    label = vlanName(value);
    if (label !== value) title = `Stored as ${value}\n\n${title}`;
  }
  if (key === "domain" && (label == null || label === value)) label = homeName(value);
  if (key === "port" || key === "lport" || key === "svcport") {
    const lbl = String(label ?? value), m = lbl.match(/^([A-Za-z0-9-]+)\/(\d+)$/);
    const tip = portTip(proto || (m ? m[1] : ""), m ? m[2] : value);
    if (tip) {
      title = `${tip.name}: ${tip.desc}${tip.watch ? " (worth a look on a home network)" : ""}\n\n${title}`;
      if (key !== "lport") suffix = ` <span class="pname ${tip.watch ? "watch" : ""}">${esc(tip.name)}</span>`;
    }
  }
  return `<a class="ent ${cls}" data-k="${key}" data-v="${esc(value)}" title="${esc(title)}">${esc(label ?? value)}</a>` + suffix +
    (t ? `<button class="info" data-t="${t}" data-v="${esc(value)}" title="Details">ⓘ</button>` : "");
}
const devEnt = (mac, name) => ent("device", mac, name || mac, "dev");
function orgEnt(asn, org) { return asn ? ent("asn", asn, `AS${asn} ${org || ""}`.trim()) : ent("org", org, org); }
// Your traffic label(s) as clickable chips (click filters to that service).
const labelChips = (labels) => (labels || []).filter(Boolean).map((l) => " " + ent("service", l, l, "lbl")).join("");
// Threat-intel badge. intel = "verdict · reputation · N feed(s)" (or ""). Open ⓘ for the feed list.
function intelBadge(intel) {
  if (!intel) return "";
  const [verdict, rep, feeds] = intel.split(" · ");
  const cls = verdict === "malicious" ? "bad" : "new";
  const src = SITE.intel?.label || "threat intel";
  const detail = SITE.intel?.provider === "cytr" ? `${verdict}, reputation ${rep}/100, listed by ${feeds}` : `${verdict}, on ${feeds}`;
  return ` <span class="badge ${cls}" title="${esc(`${src}: ${detail}\nOpen ⓘ for which feeds`)}">${esc((verdict || "listed").toUpperCase())}</span>`;
}

// ── filters ────────────────────────────────────────────────────────────────────────────────
function addFilter(k, op, v) {
  if (k === "vlan") v = vlanKey(v); // keep the stored name in the URL, so links survive a rename
  const f = `${k}:${op}:${v}`;
  const opposite = `${k}:${op === "=" ? "!=" : "="}:${v}`;
  S.f = S.f.filter((x) => x !== opposite);
  if (!S.f.includes(f)) S.f.push(f);
  writeState(); render();
}
function removeFilter(f) { S.f = S.f.filter((x) => x !== f); writeState(); render(); }
function renderChips() {
  document.getElementById("chips").innerHTML = S.f.length ? S.f.map((f) => {
    const [k, op, ...rest] = f.split(":"); const v = rest.join(":");
    return `<span class="chip ${op === "!=" ? "neg" : ""}"><b>${esc(LABELS[k] || k)} ${op === "!=" ? "≠" : "="}</b>${k === "rdevice" && v === "" ? "(internet)" : esc(k === "vlan" ? vlanName(v) : k === "domain" ? homeName(v) : v)}<button data-rm="${esc(f)}" aria-label="Remove filter">×</button></span>`;
  }).join("") : '<span class="dim">No filters — everything in range</span>';
}

// ── charts ─────────────────────────────────────────────────────────────────────────────────
const charts = [];
// An element can already hold a chart (a redraw): dispose it first, or echarts.init hands back that old
// instance, whose canvas the innerHTML reset just removed, and the chart draws to nowhere.
function chart(el) {
  const old = echarts.getInstanceByDom(el);
  if (old) { old.dispose(); const i = charts.indexOf(old); if (i >= 0) charts.splice(i, 1); }
  el.innerHTML = "";
  const c = echarts.init(el, null, { renderer: "canvas" });
  charts.push(c);
  return c;
}
function disposeCharts() { while (charts.length) charts.pop().dispose(); }
window.addEventListener("resize", () => charts.forEach((c) => c.resize()));
function axisStyle() { return { axisLine: { lineStyle: { color: css("--line-2") } }, axisLabel: { color: css("--muted"), fontSize: 11 }, splitLine: { lineStyle: { color: css("--line") } } }; }

function timeline(el, rows, bucket) {
  const c = chart(el);
  c.setOption({
    backgroundColor: "transparent", animation: false, grid: { left: 60, right: 16, top: 16, bottom: 28 },
    tooltip: { trigger: "axis", valueFormatter: (v) => bytes(Math.abs(v)) },
    legend: { data: ["down", "up"], right: 0, top: 0, textStyle: { color: css("--muted") } },
    xAxis: { type: "time", ...axisStyle() },
    yAxis: { type: "value", ...axisStyle(), axisLabel: { color: css("--muted"), formatter: (v) => bytes(Math.abs(v)) } },
    series: [
      { name: "down", type: "bar", stack: "x", barCategoryGap: "10%", itemStyle: { color: css("--down") }, data: rows.map((r) => [r.t * 1000, r.down]) },
      { name: "up", type: "bar", stack: "y", itemStyle: { color: css("--up") }, data: rows.map((r) => [r.t * 1000, -r.up]) },
    ],
  });
  c.on("click", (p) => { const t = p.value[0] / 1000; S.r = null; S.from = t - bucket; S.to = t + 2 * bucket; writeState(); render(); });
}

function sankey(el, data) {
  const c = chart(el);
  data.nodes.forEach((n) => { if (n.filter === "vlan") n.label = vlanName(n.value); else if (n.filter === "domain") n.label = homeName(n.label); });
  const pal = ["#4cc3d9", "#f0a35e", "#8fd694", "#c792ea", "#e8c547", "#ef6f6c", "#7aa2f7", "#5fd4b4"];
  const color = {}; let ci = 0;
  data.nodes.forEach((n) => { if (n.level === 0) color[n.id] = n.other ? "#6b7b85" : pal[ci++ % pal.length]; });
  const nodes = data.nodes.map((n) => ({ name: n.id, n, itemStyle: { color: color[n.id] || (n.other ? "#6b7b85" : css("--accent")), borderWidth: 0 } }));
  c.setOption({
    backgroundColor: "transparent", animation: false,
    tooltip: { trigger: "item", confine: true, formatter: (p) => {
      if (p.dataType === "edge") { const a = data.nodes.find((n) => n.id === p.data.source), b = data.nodes.find((n) => n.id === p.data.target); return `${esc(a.label)} → ${esc(b.label)}<br><b>${bytes(p.data.value)}</b>`; }
      const n = p.data.n; return `${esc(n.label)}<br><b>${bytes(p.value)}</b><br><span style="opacity:.7">${n.other ? "click to show more" : "click to filter · alt-click to exclude"}</span>`;
    } },
    series: [{ type: "sankey", left: 8, right: 250, top: 6, bottom: 6, nodeWidth: 12, nodeGap: 7, nodeAlign: "justify", layoutIterations: 64,
      data: nodes, links: data.links, emphasis: { focus: "adjacency" },
      lineStyle: { color: "gradient", curveness: 0.5, opacity: 0.3 },
      label: { color: css("--fg"), fontSize: 11, width: 240, overflow: "truncate", formatter: (p) => p.data.n.label } }],
  });
  c.on("click", (p) => {
    if (p.dataType !== "node") return;
    const n = p.data.n;
    if (n.other) { if (S.top >= 100) return toast("Showing the maximum (100). Narrow the filters to see the rest."); S.top = Math.min(S.top * 2, 100); writeState(); return render(); }
    addFilter(n.filter, p.event && p.event.event && p.event.event.altKey ? "!=" : "=", n.value);
  });
}

// ── tables ─────────────────────────────────────────────────────────────────────────────────
// cols: [{h, k (sort key), f (row -> html), num?}]
// expand (optional): (row, td) => fill td, a full-width cell opened under the row by its ▸ button.
function table(el, rows, cols, defaultSort, expand) {
  let sort = defaultSort || null, asc = false;
  const span = cols.length + (expand ? 1 : 0);
  function draw() {
    const data = rows.slice();
    if (sort) { const col = cols.find((c) => c.k === sort); data.sort((a, b) => { const x = col.v ? col.v(a) : a[sort], y = col.v ? col.v(b) : b[sort]; return (x > y ? 1 : x < y ? -1 : 0) * (asc ? 1 : -1); }); }
    el.innerHTML = `<div class="tablewrap"><table><thead><tr>${expand ? "<th></th>" : ""}${cols.map((c) => `<th data-s="${c.k || ""}" class="${c.k && c.k === sort ? "sorted" + (asc ? " asc" : "") : ""}">${c.h}</th>`).join("")}</tr></thead><tbody>${
      data.map((r, i) => `<tr>${expand ? `<td class="exp"><button class="exp" data-i="${i}" aria-expanded="false" title="Show each connection">▸</button></td>` : ""}${cols.map((c) => `<td class="${c.cls || ""}">${c.f(r)}</td>`).join("")}</tr>`).join("") || `<tr><td colspan="${span}" class="empty">Nothing matches</td></tr>`}</tbody></table></div>`;
    el.querySelectorAll("th[data-s]").forEach((th) => th.addEventListener("click", () => { const k = th.dataset.s; if (!k) return; if (sort === k) asc = !asc; else { sort = k; asc = false; } draw(); }));
    if (expand) el.querySelectorAll("button.exp").forEach((b) => b.addEventListener("click", () => {
      const tr = b.closest("tr"), open = b.getAttribute("aria-expanded") === "true";
      b.setAttribute("aria-expanded", String(!open)); b.textContent = open ? "▸" : "▾";
      if (open) { if (tr.nextElementSibling?.classList.contains("detail")) tr.nextElementSibling.remove(); return; }
      tr.insertAdjacentHTML("afterend", `<tr class="detail"><td colspan="${span}">${LOADING}</td></tr>`);
      expand(data[+b.dataset.i], tr.nextElementSibling.firstElementChild);
    }));
  }
  draw();
  return draw; // redraw with the same sort, e.g. after rows gained data
}
const C = {
  dev: { h: "Device", k: "device", f: (r) => devEnt(r.mac, r.device) },
  vlan: { h: "VLAN", k: "vlan", f: (r) => ent("vlan", r.vlan) },
  down: { h: "Down", k: "down", cls: "num", f: (r) => `<span class="down">${bytes(r.down)}</span>` },
  up: { h: "Up", k: "up", cls: "num", f: (r) => `<span class="up">${bytes(r.up)}</span>` },
  bytes: { h: "Bytes", k: "bytes", cls: "num", f: (r) => bytes(r.bytes) },
  first: { h: "First", k: "first", cls: "t", f: (r) => when(r.first) },
  last: { h: "Last", k: "last", cls: "t", f: (r) => when(r.last) },
  records: { h: "Flows", k: "records", cls: "num", f: (r) => num(r.records) },
  org: { h: "Network", k: "org", f: (r) => orgEnt(r.asn, r.org) },
  cc: { h: "CC", k: "cc", f: (r) => ent("cc", r.cc) },
};

// ── views ──────────────────────────────────────────────────────────────────────────────────
const main = () => document.getElementById("main");
function err(e) { return `<div class="err">${esc(e.message || e)}</div>`; }
const LOADING = '<div class="loading">Loading…</div>';
// Stop a spinner: drop the loaders under el, or turn one loader into a plain final message.
const unload = (el) => el.querySelectorAll(".loading").forEach((n) => n.remove());
function settle(div, text) { div.className = "dim"; div.textContent = text; }
function panel(title, ctl = "") { return `<div class="panel"><h3>${title}${ctl ? `<span class="ctl">${ctl}</span>` : ""}</h3><div class="body">${LOADING}</div></div>`; }

const TOPS = [["org", "Top networks"], ["domain", "Top domains"], ["port", "Top ports"], ["cc", "Top countries"]];
// Between home devices there are no networks, domains or countries: who sends, who receives, over what.
const TOPS_INTERNAL = [["device", "Top senders"], ["rdevice", "Top receivers"], ["svcport", "Top service ports"], ["vlan", "Top sender VLANs"]];
// What a Top list's device count means: nothing for a list of devices, the senders for the rest of Between devices.
const devCount = (by, n) => (by === "device" ? "" : ` · ${n} ${S.scope === "internal" ? (n === 1 ? "sender" : "senders") : "dev"}`);
const tops = () => (S.scope === "internal" ? TOPS_INTERNAL : TOPS);
async function viewOverview(m) {
  m.innerHTML = `<div class="kpis" id="kpis"><div class="loading sm">Loading totals…</div></div>
    <div class="panel"><h3>Traffic over time <span class="ctl dim">click a bar to zoom</span></h3><div class="chart" id="tl">${LOADING}</div></div>
    <div class="panel"><h3>Who talks to what <span class="ctl">
      <select id="lv">${Object.entries(SANKEYS).filter(([k]) => S.scope !== "internet" || !RDEVICE_ONLY(k) || k === levels()).map(([k, v]) => `<option value="${k}" ${k === levels() ? "selected" : ""}>${v}</option>`).join("")}</select>
      <select id="top">${[10, 15, 25, 50, 100].map((n) => `<option ${n === S.top ? "selected" : ""}>${n}</option>`).join("")}</select></span></h3>
      <div class="chart tall" id="sk">${LOADING}</div></div>
    <div class="grid4" id="tops">${tops().map(([by, t]) => `<div class="panel"><h3>${t}</h3><ul class="toplist" id="top-${by}"><li class="loading sm">Loading…</li></ul></div>`).join("")}</div>`;
  m.querySelector("#lv").onchange = (e) => { S.levels = e.target.value; writeState(); render(); };
  m.querySelector("#top").onchange = (e) => { S.top = +e.target.value; writeState(); render(); };
  const [sum, ser, sk] = await Promise.allSettled([api("summary"), api("series"), api("sankey", { levels: levels(), top: S.top })]);
  if (!m.isConnected) return; // a newer render replaced this one while it waited
  if (sum.status === "fulfilled") {
    const s = sum.value;
    // Each tile opens the view behind its number (same time range, scope and filters): [label, value, class, go].
    // The hunts only look at internet traffic, so the Intel tile links only when that's what it counts.
    // "Between devices" counts different things: internal records have no download side, network,
    // country or threat intel, so those tiles would only ever read 0 or 1 there.
    const kpis = S.scope === "internal" ? [
      ["Transferred", bytes(s.up), "up", { tab: "connections" }], ["Senders", num(s.devices), "", { tab: "devices" }],
      ["Receivers", num(s.receivers), "", { tab: "remotes", by: "rdevice" }],
      ["Cross-VLAN", bytes(s.cross_vlan), "", null], ["Service ports", num(s.ports), "", { tab: "remotes", by: "svcport" }],
      ["Flow records", num(s.records), "", { tab: "connections" }]] : [
      ["Downloaded", bytes(s.down), "down", { tab: "remotes", by: "ip" }], ["Uploaded", bytes(s.up), "up", { tab: "devices" }],
      ["Devices", num(s.devices), "", { tab: "devices" }], ["Remote IPs", num(s.remotes), "", { tab: "remotes", by: "ip" }],
      ["Networks", num(s.asns), "", { tab: "remotes", by: "org" }], ["Countries", num(s.countries), "", { tab: "remotes", by: "cc" }],
      ["Hostnames", num(s.names), "", { tab: "remotes", by: "host" }],
      ["Intel hits", num(s.intel_hits), s.intel_hits ? "bad" : "", { tab: "hunt", hunt: "intel" }],
      ["Flow records", num(s.records), "", { tab: "connections" }]];
    const kEl = m.querySelector("#kpis");
    kEl.innerHTML = kpis.map(([l, v, c, go], i) => go
      ? `<button class="kpi go" data-i="${i}" title="Show ${l.toLowerCase()}"><span class="l">${l}</span><span class="v ${c || ""}">${v}</span></button>`
      : `<div class="kpi"><div class="l">${l}</div><div class="v ${c || ""}">${v}</div></div>`).join("");
    kEl.querySelectorAll(".kpi.go").forEach((b) => (b.onclick = () => { Object.assign(S, kpis[+b.dataset.i][3]); writeState(); render(); }));
  } else m.querySelector("#kpis").innerHTML = err(sum.reason);
  if (ser.status === "fulfilled") timeline(m.querySelector("#tl"), ser.value.rows, ser.value.bucket); else m.querySelector("#tl").innerHTML = err(ser.reason);
  if (sk.status === "fulfilled") { if (sk.value.links.length) sankey(m.querySelector("#sk"), sk.value); else m.querySelector("#sk").innerHTML = '<div class="empty">No traffic matches</div>'; }
  else m.querySelector("#sk").innerHTML = err(sk.reason);
  const [from] = timeRange();
  tops().forEach(async ([by]) => {
    const el = m.querySelector("#top-" + by);
    let g;
    const draw = () => {
      const max = Math.max(1, ...g.rows.map((r) => r.down + r.up));
      el.innerHTML = g.rows.map((r) => `<li><span>${r.key === "" ? emptyKey(by, r) : ent(g.filter, r.key, r.label)}${labelChips(r.traffic_labels)} ${r.new ? '<span class="badge new">NEW</span>' : ""}</span><span class="n">${bytes(r.down + r.up)}${devCount(by, r.devices)}</span><i class="bar" style="width:${(100 * (r.down + r.up)) / max}%"></i></li>`).join("") || '<li class="dim">none</li>';
    };
    try { g = await api("group", { by, limit: 10 }); draw(); } catch (e) { el.innerHTML = err(e); return; }
    // NEW badges arrive after the list: best-effort, a failed lookup just leaves them off.
    firstSeen(by, g.rows, from).then((ok) => ok && el.isConnected && draw()).catch(() => {});
  });
}

const appCell = (r) => (r.app ? ent("app", r.app, r.app, "app") : "");
const dirArrow = (r) => (r.direction === "internal" ? "⇄" : r.down > r.up * 4 ? "⇠" : r.up > r.down * 4 ? "⇢" : "⇄");
// One row per connection (both directions merged). `inGroup` drops the columns its conversation already shows.
function connCols(inGroup = false) {
  return [
    { h: "Last", k: "last", cls: "t", f: (r) => when(r.last, true) },
    ...(inGroup ? [] : [C.dev, C.vlan]),
    { h: "Local", k: "local_port", f: (r) => `${ent("lip", r.local_ip)}<span class="dim">:</span>${ent("lport", r.local_port, null, "", r.proto)}` },
    { h: "", f: dirArrow },
    { h: "Remote", k: "rip", f: (r) => `${r.rdevice ? devEnt(r.rdevice, r.rname) : ent("ip", r.rip) + intelBadge(r.ip_intel)}<span class="dim">:</span>${ent("port", r.rport, `${r.rport}`, "", r.proto)} <span class="dim">${esc(r.proto)}</span>` },
    ...(inGroup ? [] : [{ h: "Looked up as", k: "rname", f: (r) => (r.rdevice ? '<span class="dim">home device</span>' : r.rname ? ent("host", r.rname) + intelBadge(r.name_intel) : '<span class="badge mut">no DNS</span>') + labelChips([r.traffic_label]) }]),
    { h: "App", k: "app", f: appCell },
    ...(inGroup ? [] : [C.org, C.cc]), C.down, C.up,
    { h: "Pkts", k: "packets", cls: "num", f: (r) => num(r.packets) },
    { h: "Length", k: "len", cls: "num", v: (r) => r.last - r.first, f: (r) => dur((r.last - r.first) / 1000) },
  ];
}

// A conversation: one device talking to one remote (home device, else hostname, else IP) on one service port.
function remoteCell(r) {
  const who = r.rdevice ? devEnt(r.rdevice, r.rname) : r.rname ? ent("host", r.rname) + intelBadge(r.name_intel) : ent("ip", r.rip) + intelBadge(r.ip_intel);
  const ips = !r.rdevice && r.rips > 1 ? ` <span class="badge mut" title="Different remote IPs in this conversation">${num(r.rips)} IPs</span>` : "";
  return who + ips + labelChips([r.traffic_label]);
}
const CONV_SORTS = { last: "most recent", bytes: "most data", conns: "most connections" };

async function viewConnections(m) {
  const grouped = S.cview !== "all";
  const ctl = `<select id="cview" aria-label="Show"><option value="">grouped into conversations</option><option value="all" ${grouped ? "" : "selected"}>every connection</option></select>` +
    (grouped ? ` <select id="csort" aria-label="Which conversations">${Object.entries(CONV_SORTS).map(([k, v]) => `<option value="${k}" ${k === S.csort ? "selected" : ""}>${v}</option>`).join("")}</select>` : "");
  m.innerHTML = panel(grouped
    ? "Connections <span class='dim'>(one row per device, remote and service port; ▸ shows each connection)</span>"
    : "Connections <span class='dim'>(both directions merged per connection, newest first)</span>", ctl);
  m.querySelector("#cview").onchange = (e) => { S.cview = e.target.value; writeState(); render(); };
  if (grouped) m.querySelector("#csort").onchange = (e) => { S.csort = e.target.value; writeState(); render(); };
  const body = m.querySelector(".body");
  if (!grouped) { table(body, (await api("connections", { limit: 800 })).rows, connCols(), "last"); return; }
  // The rows are counted over this window; expanding one uses the same window, not a later "last hour".
  const [from, to] = timeRange();
  const d = await api("conversations", { limit: 800, sort: S.csort, from, to });
  table(body, d.rows, [
    { h: "Last", k: "last", cls: "t", f: (r) => when(r.last, true) },
    C.dev, C.vlan,
    { h: "", f: dirArrow },
    { h: "Remote", k: "remote", f: remoteCell },
    { h: "Port", k: "port", f: (r) => ent("svcport", r.port, `${r.proto}/${r.port}`, "", r.proto) },
    { h: "App", k: "app", f: appCell },
    // A name spanning several networks (a CDN): one of them would mislead, and clicking it would filter to part.
    { h: "Network", k: "org", f: (r) => (r.asns > 1 ? `<span class="dim">${num(r.asns)} networks</span>` : orgEnt(r.asn, r.org)) },
    { h: "CC", k: "cc", f: (r) => (r.asns > 1 ? "" : ent("cc", r.cc)) },
    { h: "Conns", k: "conns", cls: "num", f: (r) => num(r.conns) },
    C.down, C.up,
    { h: "Total", k: "bytes", cls: "num", v: (r) => r.down + r.up, f: (r) => bytes(r.down + r.up) },
    { h: "First", k: "first", cls: "t", f: (r) => when(r.first, true) },
  ], S.csort, async (r, td) => {
    try {
      const c = await api("connections", { limit: 300, from, to, c_mac: r.mac, c_remote: r.remote, c_proto: r.proto, c_port: r.port });
      td.innerHTML = c.rows.length >= 300 ? '<p class="dim small">The 300 most recent connections.</p>' : "";
      const box = document.createElement("div");
      td.appendChild(box);
      table(box, c.rows, connCols(true), "last");
    } catch (e) { td.innerHTML = err(e); }
  });
}

// A group with an empty key: no DNS name, or (device it talks to) internet traffic / an unidentified receiver.
const emptyKey = (by, r) => `<span class="dim">${by === "rdevice" || by === "app" ? esc(r.label) : "(no DNS name)"}</span>`;

// When each key of a group list was first seen ("NEW", "First ever"): netsight.first_seen, looked up
// after the list is drawn. Sets r.first_ever and r.new on the rows; false when `by` has no such data.
const FIRST_SEEN = new Set(["ip", "domain", "host", "org", "cc", "port", "svcport", "device", "rdevice"]);
async function firstSeen(by, rows, from) {
  // "" (no DNS name, internet) and network 0 (unknown) aren't things that can be new.
  const known = (r) => r.key !== "" && !(by === "org" && r.key === "0");
  const keys = rows.filter(known).map((r) => r.key);
  if (!FIRST_SEEN.has(by) || !keys.length) return false;
  // Batches of up to 100 keys and ~12 KB (bytes: names can be non-ASCII) stay under the server's limits
  // (200 keys, a 16 KB body). A batch that fails only loses its own badges.
  const enc = new TextEncoder(), batches = [[]]; let size = 0;
  for (const k of keys) {
    const n = enc.encode(JSON.stringify(k)).length + 1;
    if (batches.at(-1).length && (batches.at(-1).length >= 100 || size + n > 12000)) { batches.push([]); size = 0; }
    batches.at(-1).push(k); size += n;
  }
  const ever = new Map(), asked = new Set();
  const answers = await Promise.allSettled(batches.map((b) => apiPost("firstseen", { by, keys: b })));
  answers.forEach((a, i) => {
    if (a.status !== "fulfilled") return;
    batches[i].forEach((k) => asked.add(k));
    Object.entries(a.value.ever).forEach(([k, v]) => ever.set(k, v));
  });
  if (!asked.size) return false;
  for (const r of rows) {
    // Unknowable, or its batch failed: no badge rather than a guess.
    if (!known(r) || !asked.has(r.key)) { r.first_ever = null; r.new = false; continue; }
    // Not in the table yet = first seen since its last (hourly) refresh: within this window.
    r.first_ever = Math.min(ever.get(r.key) ?? Infinity, r.first);
    r.new = r.first_ever >= from;
  }
  return true;
}

async function viewRemotes(m, byDefault) {
  const by = byDefault || S.by;
  const opts = { service: "service (your labels)", ip: "IP address", host: "hostname", domain: "domain", org: "network (ASN)", cc: "country", port: "port",
    app: "app (Snort AppID, last 2 days)",
    ...(S.scope !== "internet" || by === "rdevice" ? { rdevice: "device it talks to" } : {}),
    ...(S.scope !== "internet" || by === "svcport" ? { svcport: "service port (lower of the two)" } : {}) };
  const isDev = by === "device";
  m.innerHTML = panel(isDev ? "Devices" : "Remotes",
    isDev ? "" : `group by <select id="by">${Object.entries(opts).map(([k, v]) => `<option value="${k}" ${k === by ? "selected" : ""}>${v}</option>`).join("")}</select>`);
  if (!isDev) m.querySelector("#by").onchange = (e) => { S.by = e.target.value; writeState(); render(); };
  const body = m.querySelector(".body");
  const [from] = timeRange();
  const d = await api("group", { by, limit: 500 });
  const keyCol = { h: isDev ? "Device" : opts[by], k: "label", f: (r) => (isDev ? devEnt(r.key, r.label) : by === "org" ? orgEnt(r.asn, r.org) : r.key === "" ? emptyKey(by, r) : ent(d.filter, r.key, r.label) + intelBadge(r.intel)) +
    (by !== "service" && !isDev ? labelChips(r.traffic_labels) : "") +
    (r.new ? ' <span class="badge new" title="First seen in this time range">NEW</span>' : "") + (!isDev && r.devices === 1 ? ' <span class="badge mut" title="Only one device">1 DEVICE</span>' : "") };
  const cols = [keyCol];
  if (isDev) cols.push(C.vlan);
  if (!isDev) cols.push({ h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) }, { h: "Which", f: (r) => `<div class="list">${r.macs.map((mac, i) => devEnt(mac, r.device_names[i])).join("")}</div>` });
  if (isDev) cols.push({ h: "Remotes", k: "remotes", cls: "num", f: (r) => num(r.remotes) });
  if (by !== "host") cols.push({ h: "Hostnames", f: (r) => `<div class="list">${r.names.map((n) => ent("host", n)).join("")}</div>` });
  // Not when grouping by a port: and for service ports these would mostly be the clients' ephemeral ports.
  if (by !== "port" && by !== "svcport") cols.push({ h: "Ports", f: (r) => `<div class="list">${r.ports.map((p) => ent("port", p.split("/")[1], p)).join("")}</div>` });
  if (by !== "org" && !isDev) cols.push(C.org);
  if (by !== "cc" && !isDev) cols.push(C.cc);
  cols.push(C.down, C.up, C.records, C.first, C.last,
    { h: "First ever", k: "first_ever", cls: "t", f: (r) => (r.first_ever ? ago(r.first_ever) : "") });
  const redraw = table(body, d.rows, cols);
  // "NEW" and "First ever" fill in after the table is drawn (best-effort).
  firstSeen(by, d.rows, from).then((ok) => ok && body.isConnected && redraw()).catch(() => {});
}

// What kind of DNS server a device asked (schema.sql netsight_dns_server_kind); yours get no badge.
const DNS_KIND = { local: ["another device", "Another device on your networks: a device answering DNS, or one being asked to"],
  unlisted: ["not your network", "A private address on no network in site.toml, often the DNS server of a network the device was on before"],
  public: ["internet resolver", "A public DNS service, which bypasses your resolver and its blocking"] };
function dnsServer(server, kind) {
  if (!server || server === "::") return '<span class="dim">—</span>';
  const k = DNS_KIND[kind];
  return ent("resolver", server) + (k ? ` <span class="badge bad" title="${esc(k[1])}">${esc(k[0])}</span>` : "");
}
async function viewDNS(m) {
  m.innerHTML = '<div id="dnso"></div>' + panel("DNS lookups");
  const body = m.querySelector(".panel .body");
  const [d, o] = await Promise.all([api("dns"), api("dns_servers").catch((e) => ({ error: e }))]);
  if (!m.isConnected) return; // another view replaced this one while it loaded
  const box = m.querySelector("#dnso");
  if (o.error) box.innerHTML = `<div class="panel"><div class="body">${err(o.error)}</div></div>`;
  else if (o.lookups.length || o.tls.length) {
    box.innerHTML = panel("Lookups sent to DNS servers that aren't yours") + (o.tls.length ? panel("Encrypted DNS (DNS-over-TLS) to servers that aren't yours <span class='dim'>(names not visible)</span>") : "");
    const [lb, tb] = box.querySelectorAll(".body");
    lb.innerHTML = '<p class="dim">Plain DNS that went past your resolvers. Your router may answer in their place (a DNS redirect), but the device still chose that server. Click a server to see every name it was asked.</p><div id="dnsot"></div>';
    table(lb.querySelector("#dnsot"), o.lookups, [
      C.dev, C.vlan,
      { h: "Server", k: "server", f: (r) => dnsServer(r.server, r.kind) },
      { h: "Lookups", k: "lookups", cls: "num", f: (r) => num(r.lookups) },
      { h: "Names", k: "names", cls: "num", f: (r) => num(r.names) },
      { h: "Answered", k: "answered", cls: "num", f: (r) => num(r.answered) },
      { h: "Most asked", f: (r) => `<div class="list">${r.top.map((n) => ent("host", n)).join("")}</div>` },
      C.first, C.last,
    ], "lookups");
    if (tb) table(tb, o.tls, [
      C.dev, C.vlan,
      { h: "Server", k: "server", f: (r) => dnsServer(r.server, r.kind) },
      { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
      C.bytes, C.first, C.last,
    ], "conns");
  }
  const note = d.ignored.length ? `<p class="dim">Not applied to DNS: ${d.ignored.map(esc).join(", ")}.</p>` : "";
  body.innerHTML = note + '<div id="dnst"></div>';
  table(m.querySelector("#dnst"), d.rows, [
    { h: "Last", k: "last", cls: "t", f: (r) => when(r.last) },
    C.dev, C.vlan,
    { h: "Query", k: "query", f: (r) => ent("host", r.query) + (r.blocked ? ' <span class="badge bad">BLOCKED</span>' : "") },
    { h: "Type", k: "qtype", f: (r) => esc(r.qtype) },
    { h: "Result", k: "rcode", f: (r) => esc(r.rcode || "—") },
    { h: "Server", k: "server", f: (r) => dnsServer(r.server, r.kind) },
    { h: "Lookups", k: "lookups", cls: "num", f: (r) => num(r.lookups) },
    { h: "Answers", f: (r) => `<div class="list">${r.answers.map((a) => (/^[0-9a-f:.]+$/i.test(a) ? ent("ip", a) : `<span class="dim">${esc(a)}</span>`)).join("")}</div>` },
    { h: "First", k: "first", cls: "t", f: (r) => when(r.first) },
  ], "last");
}

// ── Crypto (TLS / SSH handshakes; grading from schema.sql) ────────────────────────────────────
const TLS_V = { TLSv13: "TLS 1.3", TLSv12: "TLS 1.2", TLSv11: "TLS 1.1", TLSv10: "TLS 1.0", SSLv3: "SSL 3", SSLv2: "SSL 2", DTLSv12: "DTLS 1.2", DTLSv10: "DTLS 1.0", none: "no reply" };
const tlsV = (v) => TLS_V[v] || v || "—";
const RISK = { broken: ["bad", "Broken: trivially attackable (SSL, RC4, DES/3DES, NULL/export suites, SSH-1)"],
  failed: ["bad", "The two sides couldn't agree on algorithms: often one of them is too old for the other"],
  weak: ["bad", "Weak: deprecated (TLS 1.0/1.1), no forward secrecy (RSA or static DH key exchange), or SHA-1 in SSH/certificates"],
  legacy: ["new", "Legacy: CBC cipher suites. Still safe in practice, but not what a current stack picks"],
  ok: ["mut", "Modern"], unknown: ["mut", "Not enough logged to grade: no server reply, or the key exchange's details weren't logged"] };
const riskBadge = (r, issue) => `<span class="badge ${(RISK[r] || RISK.unknown)[0]}" title="${esc((RISK[r] || RISK.unknown)[1])}">${esc((r || "unknown").toUpperCase())}</span>${issue ? ` <span class="dim">${esc(issue)}</span>` : ""}`;
const RISK_RANK = ["broken", "failed", "weak", "legacy", "ok", "unknown"];
const rankOf = (r) => -RISK_RANK.indexOf(r.risk ?? r.worst);   // tables sort descending: worst first
const pq = (on) => (on ? ' <span class="badge new" title="Post-quantum hybrid key exchange: safe against recording now and decrypting later with a quantum computer">PQ</span>' : "");
const isIp = (s) => /:/.test(s) || /^\d{1,3}(\.\d{1,3}){3}$/.test(s);   // not "decade.de"
const serverEnt = (s) => (isIp(s) ? ent("ip", s) : ent("host", s));
const chips = (xs, f) => `<div class="list">${(xs || []).filter((x) => x !== "").map(f).join("")}</div>`;
const share = (a, b) => (b ? Math.round((100 * a) / b) + "%" : "—");

// One [ms, value] list per key, with every key at every time (0 where it had no row): ECharts stacks bars by
// position in the list, so a key missing a time would draw the bars stacked above it out of line.
function stackData(rows, keys) {
  const ts = [...new Set(rows.map((r) => r.t))].sort((a, b) => a - b);
  const m = new Map(rows.map((r) => [`${r.v}\u0000${r.t}`, r.n]));
  return keys.map((k) => ts.map((t) => [t * 1000, m.get(`${k}\u0000${t}`) || 0]));
}

// rows: {t (s), v (series key), n}. fmt (optional): how values print on the y axis and in the tooltip, e.g. bytes.
// name (optional): a series' label; TLS versions by default.
function stacked(el, rows, bucket, order, colors, fmt, name = tlsV) {
  const keys = [...new Set(rows.map((r) => r.v))].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const data = stackData(rows, keys);
  const c = chart(el);
  c.setOption({
    backgroundColor: "transparent", animation: false, grid: { left: fmt ? 60 : 50, right: 16, top: 28, bottom: 28 },
    tooltip: { trigger: "axis", ...(fmt ? { valueFormatter: fmt } : {}) }, legend: { top: 0, right: 0, textStyle: { color: css("--muted") } },
    xAxis: { type: "time", ...axisStyle() }, yAxis: { type: "value", ...axisStyle(), ...(fmt ? { axisLabel: { color: css("--muted"), fontSize: 11, formatter: fmt } } : {}) },
    series: keys.map((k, i) => ({ name: name(k), type: "bar", stack: "v", barCategoryGap: "10%", itemStyle: { color: colors[k] || "#6b7b85" },
      data: data[i] })),
  });
  c.on("click", (p) => { const t = p.value[0] / 1000; S.r = null; S.from = t - bucket; S.to = t + 2 * bucket; writeState(); render(); });
}

// Who lacks post-quantum (server.py PQ_CAUSE_DEVICE and the server rows' cause), as badges with an explanation.
const PQ_CAUSE = {"device": ["bad", "DEVICE?", "Classical even with servers that do post-quantum with your other devices: this device's TLS stack likely lacks it"], "some apps": ["new", "SOME APPS?", "Uses post-quantum, but some apps on it went classical with servers that offer it: an older library in those apps"], "sites": ["mut", "SITES", "Its classical connections all went to sites that never negotiated post-quantum: the sites don't offer it"], "untested": ["mut", "UNTESTED", "Never used post-quantum, but none of the sites it talks to offer it, so its own support can't be seen yet"], "ssh": ["new", "SSH", "Its TLS was all post-quantum; only its SSH sessions were classical"], "ssh only": ["mut", "SSH ONLY", "No TLS seen; its SSH sessions used classical key exchange"]};
const PQ_CAUSE_SERVER = { server: ["bad", "SERVER?", "Devices that use post-quantum elsewhere got classical from this server: it likely doesn't offer it (or only an older app on those devices talked to it)"],
  unclear: ["mut", "UNCLEAR", "None of its clients used post-quantum anywhere, so it could be the clients"] };
const cause = (c, m) => { const x = m[c] || ["mut", c, ""]; return `<span class="badge ${x[0]}" title="${esc(x[2])}">${esc(x[1])}</span>`; };

async function viewCrypto(m) {
  m.innerHTML = `<div class="kpis" id="ckpis"><div class="loading sm">Loading…</div></div><div id="cbody">${LOADING}</div>`;
  const d = await api("crypto");
  if (!m.isConnected) return;
  const s = d.summary;
  const weakCerts = s.weak_certs || 0;   // connections whose certificate fails any check, counted once
  // Every number is shown, zeros included: "TLS 1.0: 0" is an answer.
  const kpis = [
    ["TLS 1.3", `${num(s.tls13)} <small>${share(s.tls13, s.handshakes)}</small>`, ""],
    ["TLS 1.2", `${num(s.tls12)} <small>${share(s.tls12, s.handshakes)}</small>`, ""],
    ["TLS 1.0 / 1.1", num(s.tls10), s.tls10 ? "bad" : "ok"], ["SSL 2 / 3", num(s.ssl), s.ssl ? "bad" : "ok"],
    ["Broken / no-FS ciphers", num(s.bad_cipher), s.bad_cipher ? "bad" : "ok"],
    ["Weak certificates", num(weakCerts), weakCerts ? "bad" : "ok"],
    ["Not post-quantum", `${num(s.nonpq)} <small>${share(s.nonpq, s.handshakes)}</small>`, ""],
    ["Weak SSH", `${num(s.ssh_weak)} <small>of ${num(s.ssh)}</small>`, s.ssh_weak ? "bad" : "ok"]];
  m.querySelector("#ckpis").innerHTML = kpis.map(([l, v, c]) => `<div class="kpi"><div class="l">${l}</div><div class="v ${c}">${v}</div></div>`).join("");
  const body = m.querySelector("#cbody");
  if (!s.tls && !s.ssh && !d.plaintext.length) {
    body.innerHTML = `<div class="empty">No TLS or SSH handshakes in this range. They come from Zeek's ssl.log / ssh.log (README, "TLS and SSH crypto").</div>`;
    return;
  }
  const notes = [d.ignored.length && `TLS: ${d.ignored.map(esc).join(", ")}`, d.ignored_ssh.length && `SSH: ${d.ignored_ssh.map(esc).join(", ")}`].filter(Boolean);
  const note = notes.length ? `<p class="dim">Filters not applied (${notes.join("; ")}).</p>` : "";
  body.innerHTML = note +
    panel("Scorecard <span class='dim'>(every check, zeros included: connections and devices in range)</span>") +
    `<div class="panel"><h3>TLS versions <span class="ctl dim">click a bar to zoom</span></h3><div class="chart" id="cv">${LOADING}</div></div>` +
    panel("Devices on old crypto <span class='dim'>(TLS: broken, weak or legacy)</span>") +
    panel("Servers that negotiated old TLS <span class='dim'>(fine for other devices? then it's the client)</span>") +
    panel("Your own TLS servers <span class='dim'>(NAS, printer, camera, router UIs)</span>") +
    `<div class="grid2">${panel("Cipher suites")}${panel("Key exchange")}</div>` +
    `<div class="grid2">${panel("Not post-quantum: devices <span class='dim'>(classical key exchange only)</span>")}${panel("Not post-quantum: servers <span class='dim'>(never negotiated it with anyone)</span>")}</div>` +
    panel("SSH sessions") + panel("Certificates <span class='dim'>(TLS 1.2 and older: TLS 1.3 hides them)</span>") +
    panel("Other protocols <span class='dim'>(SMB, Kerberos, NTLM, RDP, SNMP)</span>") +
    panel("Unencrypted protocols <span class='dim'>(by port, from flows)</span>");
  const [scB, devB, srvB, ownB, cipB, kxB, npdB, npsB, sshB, certB, otherB, plainB] = body.querySelectorAll(".panel .body");
  otherB.innerHTML = '<p class="dim">Needs the sensor\'s SMB, Kerberos, NTLM, RDP and SNMP logs (README, "TLS and SSH crypto"). SMB between two devices on the same VLAN never crosses the router, so it isn\'t seen.</p><div></div>';
  table(otherB.lastElementChild, d.other, [
    { h: "Protocol", k: "protocol", f: (r) => `<b>${esc(r.protocol.toUpperCase())}</b>` },
    C.dev,
    { h: "Server", k: "addr", f: (r) => (r.server_mac ? devEnt(r.server_mac, r.server_device) + " " : "") + ent("ip", r.addr) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) },
    { h: "Version", k: "version", f: (r) => (r.version ? `<code>${esc(r.version)}</code>` : '<span class="dim">—</span>') },
    { h: "Encryption / cipher", f: (r) => [r.algo, r.detail].filter(Boolean).map((x) => `<code>${esc(x)}</code>`).join(" ") || '<span class="dim">—</span>' },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) + (r.failed ? ` <span class="badge mut" title="Failed authentications">${num(r.failed)} failed</span>` : "") },
    C.last,
  ], "risk");
  const status = (r) => (r.level === "bad" ? (r.conns ? '<span class="badge bad">FOUND</span>' : '<span class="badge mut">NONE ✓</span>')
    : r.level === "legacy" ? (r.conns ? '<span class="badge new">LEGACY</span>' : '<span class="badge mut">NONE ✓</span>')
    : r.level === "quantum" ? (r.conns ? '<span class="badge new" title="Safe today, but breakable by a future quantum computer. NIST IR 8547 schedules it: 112-bit (RSA-2048) deprecated after 2030, all classical RSA/ECC/x25519 disallowed after 2035. Key exchange matters first: recorded traffic can be decrypted later.">QUANTUM-VULNERABLE</span>' : '<span class="badge mut">NONE ✓</span>')
    : r.level === "good" ? '<span class="dim">good</span>' : '<span class="dim">info</span>');
  scB.innerHTML = `<div class="tablewrap"><table class="score"><thead><tr><th>Area</th><th>Check</th><th>Status</th><th class="num">Connections</th><th class="num">Devices</th></tr></thead><tbody>${
    d.scorecard.map((r, i) => `<tr class="${r.level === "bad" && r.conns ? "hit" : ""}"><td>${i && d.scorecard[i - 1].area === r.area ? "" : `<b>${esc(r.area)}</b>`}</td><td>${esc(r.check)}</td><td>${status(r)}</td><td class="num">${num(r.conns)}</td><td class="num">${num(r.devices)}</td></tr>`).join("")}</tbody></table></div>`;
  table(npdB, d.nonpq_devices, [
    C.dev, C.vlan,
    { h: "Who lacks it", k: "cause", v: (r) => -["device", "some apps", "untested", "sites"].indexOf(r.cause)   /* descending sort: device first */, f: (r) => cause(r.cause, PQ_CAUSE) },
    { h: "Post-quantum", k: "pq", cls: "num", f: (r) => (r.pq ? share(r.pq, r.handshakes) : '<span class="badge bad" title="This device never used post-quantum key exchange: its TLS stack likely lacks it">NEVER</span>') },
    { h: "Classical only", k: "nonpq", cls: "num", f: (r) => num(r.nonpq) },
    { h: "…to PQ-capable sites", k: "to_pq_servers", cls: "num", f: (r) => num(r.to_pq_servers) },
    { h: "Servers (classical)", f: (r) => chips(r.servers, serverEnt) }, C.last,
  ], "cause");
  table(npsB, d.nonpq_servers, [
    { h: "Server", k: "server", f: (r) => serverEnt(r.server) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Where", f: (r) => (r.server_vlan ? ent("vlan", r.server_vlan) : '<span class="dim">internet</span>') },
    { h: "Who lacks it", k: "cause", f: (r) => cause(r.cause, PQ_CAUSE_SERVER) },
    { h: "Groups", f: (r) => chips(r.groups, (g) => `<code>${esc(g || "none")}</code>`) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "devices");
  const VCOL = { TLSv13: "#4cc3d9", TLSv12: "#8fd694", TLSv11: "#e8c547", TLSv10: "#f0a35e", SSLv3: "#ef6f6c", SSLv2: "#ef6f6c", none: "#6b7b85" };
  if (d.versions.length) stacked(body.querySelector("#cv"), d.versions, d.bucket, Object.keys(TLS_V), VCOL); else body.querySelector("#cv").innerHTML = '<div class="empty">No TLS</div>';
  devB.innerHTML = '<p class="dim">One row per device and problem. The servers show what it was talking to: one old app, or the whole device?</p><div></div>';
  table(devB.lastElementChild, d.devices, [
    C.dev, C.vlan,
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) },
    { h: "Versions", f: (r) => esc(r.versions.map(tlsV).join(", ")) },
    { h: "Cipher suites", f: (r) => chips(r.ciphers, (c) => `<code>${esc(c)}</code>`) },
    { h: "Talking to", f: (r) => chips(r.servers, serverEnt) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "risk");
  table(srvB, d.servers, [
    { h: "Server", k: "server", f: (r) => serverEnt(r.server) + (r.named ? ` <span class="dim">${esc(r.ip)}</span>` : "") },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Where", f: (r) => (r.server_vlan ? ent("vlan", r.server_vlan) : '<span class="dim">internet</span>') },
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) },
    { h: "Versions", f: (r) => esc(r.versions.map(tlsV).join(", ")) },
    { h: "Cipher suites", f: (r) => chips(r.ciphers, (c) => `<code>${esc(c)}</code>`) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "risk");
  ownB.innerHTML = '<p class="dim">The worst each one negotiated. To see everything a server still <i>accepts</i>, scan it: <code>nmap --script ssl-enum-ciphers -p &lt;port&gt; &lt;address&gt;</code>.</p><div></div>';
  table(ownB.lastElementChild, d.own, [
    { h: "Server", k: "ip", f: (r) => (r.mac ? devEnt(r.mac, r.device) + " " : "") + ent("ip", r.ip) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") }, C.vlan,
    { h: "Worst", k: "worst", v: rankOf, f: (r) => riskBadge(r.worst) },
    { h: "Versions", f: (r) => esc(r.versions.map(tlsV).join(", ")) },
    { h: "Cipher suites", f: (r) => chips(r.ciphers, (c) => `<code>${esc(c)}</code>`) },
    { h: "Clients", k: "clients", cls: "num", f: (r) => num(r.clients) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "worst");
  table(cipB, d.ciphers, [
    { h: "Version", k: "version", f: (r) => esc(tlsV(r.version)) },
    { h: "Cipher suite", k: "cipher", f: (r) => `<code>${esc(r.cipher)}</code>` },
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
  ], "risk");
  const kxTotal = d.kx.reduce((a, r) => a + r.conns, 0);
  // The group Zeek logged, else what the suite says (RSA key transport, DHE, a resumed session). RSA key
  // transport encrypts the secret to the certificate's key, so that key is shown; the devices are listed for
  // anything not ok (who to look at).
  const noFs = (r) => r.issue === "no forward secrecy";
  table(kxB, d.kx, [
    { h: "Key exchange", k: "kx", f: (r) => `<code>${esc(r.kx)}</code>` + pq(r.pq) +
        (noFs(r) && r.cert_keys.length ? ` <span class="dim" title="The session secret is encrypted to this certificate key">to ${esc(r.cert_keys.join(", "))}</span>` : "") },
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) },
    { h: "Share", k: "conns", cls: "num", f: (r) => share(r.conns, kxTotal) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => (r.risk === "ok" ? num(r.devices)
        : chips(r.macs.map((m, i) => [m, r.names[i]]), ([m, n]) => devEnt(m, n)) + (r.devices > r.macs.length ? `<span class="dim">+${num(r.devices - r.macs.length)}</span>` : "")) },
  ], "risk");
  table(sshB, d.ssh, [
    C.dev,
    { h: "Server", k: "addr", f: (r) => (r.server_mac ? devEnt(r.server_mac, r.server_device) + " " : "") + ent("ip", r.addr) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Risk", k: "risk", v: rankOf, f: (r) => riskBadge(r.risk, r.issue) + pq(r.pq) },
    { h: "Software", f: (r) => `<div class="list"><span class="dim">${esc(r.client_sw || "?")}</span><span class="dim">→ ${esc(r.server_sw || "?")}</span></div>` },
    { h: "Key exchange", k: "kex_alg", f: (r) => `<code>${esc(r.kex_alg)}</code>` },
    { h: "Cipher / MAC", f: (r) => `<code>${esc(r.cipher_alg)}</code> <code class="dim">${esc(r.mac_alg)}</code>` },
    { h: "Host key", f: (r) => `<code>${esc(r.host_key)}</code>` },
    { h: "Sessions", k: "sessions", cls: "num", f: (r) => num(r.sessions) }, C.last,
  ], "risk");
  table(certB, d.certs, [
    { h: "Subject", k: "subject", f: (r) => esc(r.subject) },
    { h: "Issuer", f: (r) => `<span class="dim">${esc(r.issuer)}</span>` },
    { h: "Key", f: (r) => esc(`${r.key_type} ${r.key_length}`) },
    { h: "Signature", f: (r) => `<code>${esc(r.sig_alg)}</code>` },
    { h: "Expires", k: "expires", cls: "t", f: (r) => when(r.expires) },
    { h: "Problem", k: "issue", f: (r) => (r.issue ? `<span class="badge bad">${esc(r.issue.toUpperCase())}</span>` : '<span class="dim">—</span>') },
    { h: "Servers", f: (r) => chips(r.servers, serverEnt) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
  ], "issue");
  plainB.innerHTML = '<p class="dim">No crypto at all: connections to ports of protocols that send their contents (often logins) in the clear. A guess from the port; HTTP is usually harmless (redirects, OS checks), the rest deserves a look.</p><div></div>';
  table(plainB.lastElementChild, d.plaintext, [
    C.dev, C.vlan,
    { h: "Protocol", k: "rport", f: (r) => ent("port", r.rport, `${r.proto.toLowerCase()}/${r.rport}`, "", r.proto.toLowerCase()) },
    { h: "To", f: (r) => (r.internal ? "your network" : '<span class="dim">internet</span>') },
    { h: "Servers", f: (r) => chips(r.servers, (x) => (r.internal ? `<span>${esc(x)}</span>` : serverEnt(x))) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.bytes, C.last,
  ], "conns");
}

// ── Quantum (what isn't protected by post-quantum key exchange; server.py api_quantum) ─────────────────
async function viewQuantum(m) {
  m.innerHTML = `<div class="kpis" id="qkpis"><div class="loading sm">Loading…</div></div><div id="qbody">${LOADING}</div>`;
  const d = await api("quantum");
  if (!m.isConnected) return;
  const s = d.summary;
  const kpis = [
    ["Post-quantum TLS", `${num(s.pq)} <small>${share(s.pq, s.handshakes)}</small>`, ""],
    ["Classical TLS", `${num(s.nonpq)} <small>${share(s.nonpq, s.handshakes)}</small>`, s.nonpq ? "bad" : "ok"],
    ["Devices with classical TLS", `${num(s.nonpq_devices)} <small>of ${num(s.devices)}</small>`, s.nonpq_devices ? "bad" : "ok"],
    ["Devices never post-quantum", num(s.never_pq_devices), s.never_pq_devices ? "bad" : "ok"],
    ["Servers never post-quantum", num(s.never_pq_servers), s.never_pq_servers ? "bad" : "ok"],
    ["Classical SSH", `${num(s.ssh_nonpq)} <small>of ${num(s.ssh)}</small>`, s.ssh_nonpq ? "bad" : "ok"]];
  m.querySelector("#qkpis").innerHTML = kpis.map(([l, v, c]) => `<div class="kpi"><div class="l">${l}</div><div class="v ${c}">${v}</div></div>`).join("");
  const body = m.querySelector("#qbody");
  if (!s.handshakes && !s.ssh) {
    body.innerHTML = `<div class="empty">No TLS or SSH handshakes in this range. They come from Zeek's ssl.log / ssh.log (README, "TLS and SSH crypto").</div>`;
    return;
  }
  const notes = [d.ignored.length && `TLS: ${d.ignored.map(esc).join(", ")}`, d.ignored_ssh.length && `SSH: ${d.ignored_ssh.map(esc).join(", ")}`].filter(Boolean);
  body.innerHTML = (notes.length ? `<p class="dim">Filters not applied (${notes.join("; ")}).</p>` : "") +
    `<p class="dim">A connection without post-quantum key exchange (x25519, P-256, RSA, finite-field DHE) is safe today, but someone who records it can decrypt it once a large quantum computer exists ("harvest now, decrypt later"). NIST IR 8547 deprecates 112-bit classical crypto after 2030 and disallows all of it after 2035. Post-quantum here means a hybrid key exchange (X25519MLKEM768; for SSH mlkem768x25519 or sntrup761x25519). Certificates and signatures only need replacing before such a computer exists: they're on the Crypto tab.</p>` +
    `<div class="panel"><h3>Post-quantum vs classical connections <span class="ctl dim">click a bar to zoom</span></h3><div class="chart" id="qtrend">${LOADING}</div></div>` +
    panel("Devices <span class='dim'>(that used classical key exchange; who lacks post-quantum: the device, some apps on it, or the sites)</span>") +
    `<div class="grid2">${panel("Servers and sites: TLS <span class='dim'>(never negotiated post-quantum with anyone)</span>")}${panel("Servers: SSH <span class='dim'>(never negotiated post-quantum)</span>")}</div>` +
    panel("Classical connections <span class='dim'>(device → destination and key exchange, most first)</span>");
  const [devB, srvB, sshB, connB] = body.querySelectorAll(".panel .body");
  for (const b of [devB, srvB, sshB, connB]) b.closest(".panel").classList.add("scroll");
  const QCOL = { "TLS post-quantum": "#4cc3d9", "SSH post-quantum": "#8fd694", "TLS classical": "#f0a35e", "SSH classical": "#e8c547" };
  if (d.trend.length) stacked(body.querySelector("#qtrend"), d.trend, d.bucket, Object.keys(QCOL), QCOL);
  else body.querySelector("#qtrend").innerHTML = '<div class="empty">No handshakes</div>';
  const where = (v) => (v ? ent("vlan", v) : '<span class="dim">internet</span>');
  table(devB, d.devices, [
    C.dev, C.vlan,
    { h: "Who lacks it", k: "cause", v: (r) => -["device", "some apps", "untested", "sites", "ssh", "ssh only"].indexOf(r.cause), f: (r) => cause(r.cause, PQ_CAUSE) },
    { h: "TLS post-quantum", k: "pq", cls: "num", f: (r) => (!r.handshakes ? '<span class="dim">—</span>' : r.pq ? share(r.pq, r.handshakes) : '<span class="badge bad" title="This device never used post-quantum key exchange for TLS">NEVER</span>') },
    { h: "Classical TLS", k: "nonpq", cls: "num", f: (r) => num(r.nonpq) },
    { h: "…to PQ-capable sites", k: "to_pq_servers", cls: "num", f: (r) => num(r.to_pq_servers) },
    { h: "Classical SSH", k: "ssh_nonpq", cls: "num", f: (r) => (r.ssh_nonpq || r.ssh_pq ? `${num(r.ssh_nonpq)} <span class="dim">of ${num(r.ssh_nonpq + r.ssh_pq)}</span>` : '<span class="dim">—</span>') },
    { h: "Classical with", f: (r) => chips(r.servers, serverEnt) }, C.last,
  ], "cause");
  table(srvB, d.servers, [
    { h: "Server", k: "server", f: (r) => serverEnt(r.server) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Where", f: (r) => where(r.server_vlan) },
    { h: "Who lacks it", k: "cause", f: (r) => cause(r.cause, PQ_CAUSE_SERVER) },
    { h: "Groups", f: (r) => chips(r.groups, (g) => `<code>${esc(g || "none")}</code>`) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "devices");
  table(sshB, d.ssh_servers, [
    { h: "Server", k: "addr", f: (r) => (r.device ? `<b>${esc(r.device)}</b> ` : "") + ent("ip", r.addr) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", "tcp") },
    { h: "Where", f: (r) => where(r.server_vlan) },
    { h: "Software", f: (r) => `<span class="dim">${esc(r.software || "?")}</span>` },
    { h: "Key exchange", f: (r) => chips(r.kex, (k) => `<code>${esc(k)}</code>`) },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Sessions", k: "sessions", cls: "num", f: (r) => num(r.sessions) }, C.last,
  ], "devices");
  connB.innerHTML = '<p class="dim">"Device?" = this destination did post-quantum with some device in range (possibly this one, from another app), so the gap is on this device or the app that made the connection. "Site" = the destination never did post-quantum with anyone.</p><div></div>';
  table(connB.lastElementChild, d.connections, [
    { h: "Protocol", k: "proto", f: (r) => `<b>${esc(r.proto)}</b>` + (r.transport === "udp" ? ' <span class="badge mut" title="QUIC or DTLS">UDP</span>' : "") },
    C.dev,
    { h: "Destination", k: "dest", f: (r) => (r.dest_mac ? devEnt(r.dest_mac, r.dest_device) + " " : "") + serverEnt(r.dest) },
    { h: "Port", k: "port", f: (r) => ent("port", r.port, null, "", r.transport || "tcp") },
    { h: "Where", f: (r) => where(r.dest_vlan) },
    { h: "Key exchange", k: "kx", f: (r) => `<code>${esc(r.kx || "?")}</code>` },
    { h: "Who lacks it", k: "offers_pq", f: (r) => (r.offers_pq
      ? '<span class="badge bad" title="This destination negotiated post-quantum with some device in range: the gap is this device or the app">DEVICE?</span>'
      : '<span class="badge mut" title="This destination never negotiated post-quantum with any device in range">SITE</span>') },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) }, C.last,
  ], "conns");
}

// ── Apps (Snort OpenAppID; server.py api_apps) ──────────────────────────────────────────────────────
async function viewApps(m) {
  m.innerHTML = `<div class="kpis" id="akpis"><div class="loading sm">Loading…</div></div><div id="abody">${LOADING}</div>`;
  const d = await api("apps");
  if (!m.isConnected) return;
  const s = d.summary;
  const kpis = [
    ["Apps", num(s.apps), ""],
    ["Traffic Snort counted", bytes(s.snort_bytes), ""],
    [d.join_from ? `Bytes with an app <small>since ${when(d.join_from)}</small>` : "Bytes with an app", `${bytes(s.named_bytes)} <small>${share(s.named_bytes, s.flow_bytes)} of ${bytes(s.flow_bytes)}</small>`, ""],
    ["Connections with an app", `${num(s.named_conns)} <small>${share(s.named_conns, s.conns)}</small>`, ""],
    ["Devices", `${num(s.named_devices)} <small>of ${num(s.devices)}</small>`, ""]];
  m.querySelector("#akpis").innerHTML = kpis.map(([l, v, c]) => `<div class="kpi"><div class="l">${l}</div><div class="v ${c}">${v}</div></div>`).join("");
  const body = m.querySelector("#abody");
  if (!s.snort_bytes && !s.named_conns) {
    body.innerHTML = `<div class="empty">No Snort OpenAppID data in this range${S.f.length ? " with these filters" : ""}. It comes from Snort 2's AppID preprocessor on the router (README, "Snort OpenAppID").</div>`;
    return;
  }
  const ign = d.stats_ignored.map((k) => esc(LABELS[k] || k));
  if (d.scope !== "all") ign.push(d.scope === "internal" ? "Between devices" : "Internet");
  body.innerHTML = `<p class="dim">Two sources. <b>Snort's totals</b> count every app its AppID preprocessor recognised, for the whole network: they aren't split by device, so only the time range and app filters apply to them${ign.length ? ` (not applied here: ${ign.join(", ")})` : ""}. <b>Devices, connections, down and up</b> come from the flow records of connections an AppID <i>rule</i> fired for, with all your filters: connections without a matching rule, or that Snort didn't see, have no app. A connection here is one address-and-port pair in the range, so repeats on the same ports count once. A connection's app is looked up to ${dur(d.lookback)} before the range. ${d.join_from ? `<b>This range is long: devices, connections, down and up cover only ${when(d.join_from)} onwards</b> (<code>APPS_JOIN_MAX_S</code>). ` : ""}Click an app to see only it; the Connections tab shows apps for the last 2 days.</p>` +
    `<div class="panel"><h3>Traffic by app <span class="ctl dim">Snort's totals, whole network · click a bar to zoom</span></h3><div class="chart" id="atrend">${LOADING}</div></div>` +
    panel("Apps") + panel("Devices and apps <span class='dim'>(connections with an app, most bytes first)</span>");
  const [appB, devB] = body.querySelectorAll(".panel .body");
  for (const b of [appB, devB]) b.closest(".panel").classList.add("scroll");
  const pal = ["#4cc3d9", "#f0a35e", "#8fd694", "#c792ea", "#e8c547", "#ef6f6c", "#7aa2f7", "#5fd4b4"];
  const colors = Object.fromEntries(d.top.map((a, i) => [a, i < d.top.length - 1 ? pal[i % pal.length] : "#6b7b85"]));
  if (d.trend.length) stacked(body.querySelector("#atrend"), d.trend, d.bucket, d.top, colors, bytes, (k) => k);
  else body.querySelector("#atrend").innerHTML = '<div class="empty">No Snort app totals in this range</div>';
  table(appB, d.apps, [
    { h: "App", k: "app", f: (r) => appCell(r) },
    { h: "Snort total", k: "snort", cls: "num", f: (r) => (r.snort ? `<span title="${esc(`tx ${bytes(r.snort_tx)} · rx ${bytes(r.snort_rx)}, as Snort reports them`)}">${bytes(r.snort)}</span>` : '<span class="dim">—</span>') },
    { h: "Share", cls: "num", f: (r) => (r.snort ? share(r.snort, s.snort_bytes) : "") },
    { h: "Devices", k: "devices", cls: "num", f: (r) => num(r.devices) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
    C.down, C.up, C.last,
  ], "snort");
  table(devB, d.devices, [
    C.dev, C.vlan,
    { h: "App", k: "app", f: (r) => appCell(r) },
    { h: "Connections", k: "conns", cls: "num", f: (r) => num(r.conns) },
    C.down, C.up,
    { h: "Bytes", k: "bytes", cls: "num", v: (r) => r.down + r.up, f: (r) => bytes(r.down + r.up) }, C.last,
  ], "bytes");
}

function alertSummary(lt, e) {
  const ip = (x) => (x ? ent("ip", x) : "");
  if (lt === "snort") return `<b>${esc(e.msg)}</b> <span class="badge mut">sid ${esc(e.sid)}</span><br>${ip(e.src)}${e.src_host ? ` (${esc(e.src_host)})` : ""}:${esc(e.sport)} → ${ip(e.dst)}${e.dst_host ? ` (${esc(e.dst_host)})` : ""}:${esc(e.dport)} <span class="dim">${esc(e.proto)} · ${esc(e.classification)}</span>`;
  if (lt === "pfb_dnsbl") return `Blocked lookup of ${ent("host", e.domain)} by ${ip(e.client_ip)} <span class="dim">· ${esc(e.group)} / ${esc(e.feed)}</span>`;
  if (lt === "pfb_ip") return `${esc(e.action)} ${ip(e.src)} → ${ip(e.dst)}:${esc(e.dport)} <span class="dim">· ${esc(e.group)} ${esc(e.asn || "")} ${esc(e.domain || "")}</span>`;
  if (lt === "zeek_intel") return `Intel hit <b>${esc(e["seen.indicator"])}</b> (${esc(e["seen.indicator_type"])}) · ${ip(e["id.orig_h"])} → ${ip(e["id.resp_h"])} <span class="dim">· ${esc((e.sources || []).join(", "))}</span>`;
  if (lt === "zeek_notice") return `<b>${esc(e.note)}</b> ${esc(e.msg)} · ${ip(e.src || e["id.orig_h"])} → ${ip(e.dst || e["id.resp_h"])}`;
  return esc(JSON.stringify(e).slice(0, 300));
}
async function viewAlerts(m) {
  m.innerHTML = panel("Security events <span class='dim'>(Snort, pfBlockerNG, Zeek intel &amp; notices)</span>");
  const body = m.querySelector(".body");
  const d = await api("alerts");
  const head = d.needles.length ? `<p class="dim">Matching ${d.needles.map(esc).join(" or ")}. Filters on network, port or country don't apply here.</p>` : `<p class="dim">Most recent events in range. Filter by a device, IP or domain to narrow.</p>`;
  body.innerHTML = head + (d.rows.map((a) => `<div class="alert"><span class="t dim">${when(a.ts, true)}</span><span><span class="badge ${a.logtype === "snort" || a.logtype === "zeek_intel" ? "bad" : "mut"}">${esc(a.logtype)}</span></span>
    <div>${alertSummary(a.logtype, a.event)}<details><summary>raw</summary><pre>${esc(JSON.stringify(a.event, null, 1))}</pre></details></div></div>`).join("") || '<div class="empty">No security events match</div>');
}

const HUNT_COLS = {
  mac: null, device: (r) => devEnt(r.mac, r.device), vlan: (r) => ent("vlan", r.vlan),
  dest: (r) => (/^[0-9a-f:.]+$/i.test(r.dest) ? ent("ip", r.dest) : ent("domain", r.dest)),
  rip: (r) => ent("ip", r.rip), rport: (r) => ent("port", r.rport, null, "", r.proto), rname: (r) => (r.rname ? ent("host", r.rname) : '<span class="badge mut">no DNS</span>'),
  org: (r) => orgEnt(r.asn, r.org), asn: null, cc: (r) => ent("cc", r.cc), port: (r) => ent("port", String(r.port).split("/")[1], r.port),
  ports: (r) => `<div class="list">${r.ports.map((p) => ent("port", p.split("/")[1], p)).join("")}</div>`,
  to_dests: (r) => `<div class="list">${r.to_dests.map((x) => ent("domain", x)).join("")}</div>`,
  signals: (r) => r.signals.map(esc).join("<br>"),
  bytes: (r) => bytes(r.bytes), down: (r) => `<span class="down">${bytes(r.down)}</span>`, up: (r) => `<span class="up">${bytes(r.up)}</span>`,
  first: (r) => when(r.first), last: (r) => when(r.last), seconds: (r) => dur(r.seconds), mean_gap_s: (r) => dur(r.mean_gap_s),
  cv: (r) => `${r.cv} <span class="badge ${r.cv < 0.1 ? "bad" : "mut"}">${r.cv < 0.1 ? "very regular" : r.cv < 0.3 ? "regular" : "loose"}</span>`,
};
const SEV = { critical: "bad", high: "bad", medium: "new", low: "mut", none: "mut" };
const pct = (x) => (x ? Math.round(x * 100) + "%" : '<span class="dim">—</span>');
Object.assign(HUNT_COLS, {
  via: (r) => `<span class="badge mut">${esc(r.via)}</span>`,
  intel: (r) => intelBadge(r.intel) + ` <span class="dim">${esc((r.intel || "").split(" · ")[2] || "")}</span>`,
  severity: (r) => `<span class="badge ${SEV[r.severity] || "mut"}">${esc(r.severity.toUpperCase())}</span>`,
  score: (r) => r.score.toFixed(2), src: null,
  beacon: (r) => pct(r.beacon), long_conn: (r) => pct(r.long_conn), strobe: (r) => pct(r.strobe), c2_dns: (r) => pct(r.c2_dns),
  threat_intel: (r) => (r.threat_intel ? '<span class="badge bad">HIT</span>' : '<span class="dim">—</span>'),
  prevalence: (r) => pct(r.prevalence),
  // RITA formats services as port/proto/service (ICMP: type/code/icmp).
  services: (r) => `<div class="list">${[...new Set(r.services.map((x) => { const parts = x.split(/[:/]/); return parts.includes("icmp") ? "ICMP" : `${(parts[1] || "").toUpperCase()}/${parts[0]}`; }))]
    .map((lbl) => (lbl === "ICMP" ? '<span class="dim">ICMP</span>' : ent("port", lbl.split("/")[1], lbl))).join("")}</div>`,
});
const HUNT_HEAD = { via: "Seen as", intel: "Threat intel", severity: "Severity", score: "Score", beacon: "Beacon", long_conn: "Long conn", strobe: "Strobe", c2_dns: "C2 / DNS",
  threat_intel: "Intel", prevalence: "Prevalence", subdomains: "Subdomains", services: "Ports", device: "Device", dest: "Destination", rip: "Remote IP", rport: "Port", rname: "Looked up as", org: "Network", cc: "CC",
  bytes: "Bytes", records: "Flows", n: "Connections", mean_gap_s: "Every", cv: "Regularity", seconds: "Duration", ratio: "Up/down",
  to_dests: "Sending to", signals: "Signals", events: "Events", ips: "IPs", ports: "Ports" };
async function viewHunt(m) {
  const list = await api("hunt");
  m.innerHTML = `<div class="hunts">${Object.entries(list.hunts).map(([k, t]) => `<button class="hunt ${k === S.hunt ? "on" : ""}" data-h="${k}"><b>${k}</b><span>${esc(t)}</span></button>`).join("")}</div><div id="huntres"></div>`;
  m.querySelectorAll(".hunt").forEach((b) => (b.onclick = () => { S.hunt = b.dataset.h; writeState(); render(); }));
  if (!S.hunt) { m.querySelector("#huntres").innerHTML = '<div class="empty">Pick a hunt. Each one runs over the current time range and filters.</div>'; return; }
  const res = m.querySelector("#huntres");
  res.innerHTML = panel(esc(list.hunts[S.hunt]));
  const d = await api("hunt", { name: S.hunt });
  if (d.note) { res.querySelector(".body").innerHTML = `<div class="empty">${esc(d.note)}</div>`; return; }
  if (S.hunt === "rita") res.querySelector("h3").insertAdjacentHTML("beforeend", ` <span class="dim" style="text-transform:none;letter-spacing:0">· beacon = regular timing/size, long conn = total time connected, strobe = very high connection counts, prevalence = share of devices that talk to it. Scores need ~12h+ of data to settle.</span>`);
  const keys = d.rows.length ? Object.keys(d.rows[0]).filter((k) => !["mac", "asn", "proto"].includes(k) && HUNT_COLS[k] !== null) : [];
  table(res.querySelector(".body"), d.rows, keys.map((k) => ({ h: HUNT_HEAD[k] || k, k, cls: typeof d.rows[0][k] === "number" ? "num" : "", f: HUNT_COLS[k] || ((r) => (typeof r[k] === "number" ? num(r[k]) : esc(r[k]))) })));
}

// ── entity drawer ──────────────────────────────────────────────────────────────────────────
function intelLinks(t, v) {
  const e = encodeURIComponent(v);
  const L = {
    ip: [["VirusTotal", `https://www.virustotal.com/gui/ip-address/${e}`], ["AbuseIPDB", `https://www.abuseipdb.com/check/${e}`], ["GreyNoise", `https://viz.greynoise.io/ip/${e}`], ["Shodan", `https://www.shodan.io/host/${e}`], ["ipinfo", `https://ipinfo.io/${e}`], ["bgp.he.net", `https://bgp.he.net/ip/${e}`]],
    domain: [["VirusTotal", `https://www.virustotal.com/gui/domain/${e}`], ["urlscan", `https://urlscan.io/domain/${e}`], ["crt.sh", `https://crt.sh/?q=${e}`], ["WHOIS", `https://who.is/whois/${e}`]],
    asn: [["bgp.he.net", `https://bgp.he.net/AS${e}`], ["bgp.tools", `https://bgp.tools/as/${e}`], ["ipinfo", `https://ipinfo.io/AS${e}`]],
    device: [...(SITE.grafana_url ? [["Device dashboard", `${SITE.grafana_url}/d/netsight-device/netsight-device?var-device=${e}`]] : []), ["MAC vendor", `https://maclookup.app/search/result?mac=${e}`]],
  };
  L.host = [["VirusTotal", `https://www.virustotal.com/gui/domain/${e}`], ["urlscan", `https://urlscan.io/domain/${e}`], ["crt.sh", `https://crt.sh/?q=${e}`]];
  return (L[t] || []).map(([n, u]) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${n} ↗</a>`).join("");
}
// Blocklists provider: show what intel_sync stored (lists are matched in the cluster, never looked up live).
async function listsPanel(kind, v) {
  const el = document.getElementById("cytr");
  if (!el) return;
  if (kind === "ip" && !/^\d+\.\d+\.\d+\.\d+$/.test(v)) { settle(el.querySelector("div"), "Blocklists are checked for IPv4 only."); return; }
  try {
    const d = await api("intel", { v });
    const r = d.result;
    const verdict = !r ? '<span class="badge mut">NOT CHECKED YET</span> <span class="dim">(checked every 15 min for traffic from the last day)</span>'
      : r.listed ? `<span class="badge ${r.verdict === "malicious" ? "bad" : "new"}">${esc((r.verdict || "listed").toUpperCase())}</span> on ${r.feeds.map(esc).join(", ")}`
      : '<span class="badge mut">NOT LISTED</span> on any of your blocklists';
    el.innerHTML = `<h3>Threat intel <span class="ctl dim">${r ? "checked " + ago(r.checked) : ""}</span></h3><p>${verdict}</p>`;
  } catch (e) { settle(el.querySelector("div"), "Lookup failed: " + e.message); }
}
// Live lookup against your cytr.io feeds (public API, CORS-enabled). IPv4 and domains only.
async function cytrPanel(kind, v) {
  const el = document.getElementById("cytr");
  if (!el) return;
  if (SITE.intel?.provider === "lists") return listsPanel(kind, v);
  if (SITE.intel?.provider !== "cytr") { el.remove(); return; }
  if (kind === "ip" && !/^\d+\.\d+\.\d+\.\d+$/.test(v)) { settle(el.querySelector("div"), "cytr.io covers IPv4 only."); return; }
  try {
    const d = await fetch(`https://cytr.io/v1/${kind}/${encodeURIComponent(v)}`).then((r) => r.json());
    const verdict = d.listed ? `<span class="badge ${d.verdict === "malicious" ? "bad" : "new"}">${esc((d.verdict || "listed").toUpperCase())}</span> reputation <b>${esc(d.reputation)}</b>/100 · ${esc(d.feed_count)} feed(s)` : '<span class="badge mut">NOT LISTED</span> in any of your feeds';
    const cls = d.classification ? `<div class="dim">${esc(d.classification.provider || "")}${d.classification.trust ? " · trust: " + esc(d.classification.trust) : ""}</div>` : "";
    const feeds = (d.feeds || []).map((f) => `<tr><td>${esc(f.name)}</td><td>${esc(f.category)}</td><td class="num">${esc(f.confidence)}</td><td class="t">${esc((f.seen_first || "").slice(0, 10))} → ${esc((f.seen_last || "").slice(0, 10))}</td></tr>`).join("");
    el.innerHTML = `<h3>cytr.io threat intel <span class="ctl dim">snapshot ${esc(d.snapshot || "")}</span></h3><p>${verdict}</p>${cls}` +
      (feeds ? `<table><thead><tr><th>Feed</th><th>Category</th><th>Conf.</th><th>Seen</th></tr></thead><tbody>${feeds}</tbody></table>` : "") +
      `<p><a href="https://cytr.io/${kind}/${encodeURIComponent(v)}" target="_blank" rel="noopener">Open in cytr.io ↗</a></p>`;
  } catch (e) { settle(el.querySelector("div"), "cytr.io lookup failed: " + e.message); }
}
async function openEntity(t, v) {
  const dr = document.getElementById("drawer"), body = document.getElementById("drawer-body");
  drawerEntity = { type: t, value: v };
  dr.hidden = false;
  askCtxDraw();
  body.innerHTML = `<div class="kind">${esc(t)}</div><h2>${esc(v)}</h2><div class="loading">Loading 45 days of history…</div>`;
  try {
    const r = await fetch("api/entity?" + new URLSearchParams({ type: t, v })).then((x) => x.json());
    if (r.error) throw new Error(r.error);
    setTimeout(askCtxDraw);   // once the drawer shows the item's name
    const s = r.summary;
    const key = { ip: "ip", domain: "domain", host: "host", asn: "asn", device: "device" }[t];
    body.innerHTML = `<div class="kind">${esc(t)}</div><h2>${esc(t === "device" ? s.device_names?.[0] || v : t === "asn" ? `AS${v} ${s.org || ""}` : t === "domain" ? homeName(v) : v)}</h2>
      <div class="actions"><button class="ghost" data-k="${key}" data-v="${esc(v)}" id="f-in">Filter to this</button><button class="ghost" id="f-out">Exclude this</button><button class="ghost what" id="explain-btn" title="Ask your configured LLM to explain this, from the facts Netsight has">What is it?</button>${LABEL_FROM[t] ? '<button class="ghost" id="label-btn" title="Give this traffic a friendly name, e.g. Speedtest">Label this…</button>' : ""}</div>
      <div id="label-box" class="panel" hidden></div>
      <div id="explain" class="panel explain" hidden></div>
      <div class="intel">${intelLinks(t, v)}</div>
      ${intelOn() && ["ip", "domain", "host"].includes(t) ? `<div id="cytr" class="panel"><h3>Threat intel (${esc(SITE.intel.label)})</h3><div class="loading sm">Checking…</div></div>` : ""}
      <dl>
        ${(s.traffic_labels || []).length ? `<dt>Your label</dt><dd>${labelChips(s.traffic_labels)}</dd>` : ""}
        <dt>First seen</dt><dd>${s.first ? when(s.first) + ` <span class="dim">(${ago(s.first)})</span>` : "never in 45 days"}</dd>
        <dt>Last seen</dt><dd>${s.last ? when(s.last) + ` <span class="dim">(${ago(s.last)})</span>` : ""}</dd>
        <dt>Traffic</dt><dd><span class="down">↓ ${bytes(s.down)}</span> · <span class="up">↑ ${bytes(s.up)}</span> · ${num(s.records)} flows</dd>
        ${t !== "device" ? `<dt>Devices (${s.devices})</dt><dd class="list">${(s.macs || []).map((mac, i) => devEnt(mac, s.device_names[i])).join("")}</dd>` : `<dt>VLAN</dt><dd>${ent("vlan", s.vlan)}</dd>`}
        ${t !== "asn" ? `<dt>Network</dt><dd>${orgEnt(s.asn, s.org)} ${s.cc ? ent("cc", s.cc) : ""}</dd>` : ""}
        <dt>Hostnames</dt><dd class="list">${(s.names || []).map((n) => ent("host", n)).join("") || '<span class="dim">none (no DNS lookup seen)</span>'}</dd>
        ${t !== "ip" ? `<dt>IPs</dt><dd class="list">${(s.ips || []).map((n) => ent("ip", n)).join("")}</dd>` : ""}
        <dt>Ports</dt><dd class="list">${(s.ports || []).map((p) => ent("port", p.split("/")[1], p)).join("")}</dd>
      </dl>
      <div class="panel"><h3>Per day (45 days)</h3><div class="chart" id="ed"></div></div>
      <div class="panel"><h3>When (day × hour, local)</h3><div class="chart" id="eh"></div></div>`;
    if (["ip", "domain", "host"].includes(t)) cytrPanel(t === "ip" ? "ip" : "domain", v);
    document.getElementById("f-in").onclick = () => { addFilter(key, "=", v); dr.hidden = true; };
    document.getElementById("f-out").onclick = () => { addFilter(key, "!=", v); dr.hidden = true; };
    document.getElementById("explain-btn").onclick = () => explain(t, v);
    const lb = document.getElementById("label-btn");
    if (lb) lb.onclick = () => {
      const box = document.getElementById("label-box");
      box.hidden = false;
      labelForm(box, { label: "", match: { [LABEL_FROM[t]]: v } }, () => openEntity(t, v), (s.ports || []).map((p) => p.split("/")[1]));
    };
    const ed = echarts.init(document.getElementById("ed"));
    ed.setOption({ backgroundColor: "transparent", animation: false, grid: { left: 56, right: 8, top: 10, bottom: 24 },
      tooltip: { trigger: "axis", valueFormatter: (x) => bytes(x) }, xAxis: { type: "time", ...axisStyle() },
      yAxis: { type: "value", ...axisStyle(), axisLabel: { color: css("--muted"), formatter: (x) => bytes(x) } },
      series: [{ name: "down", type: "bar", stack: "a", itemStyle: { color: css("--down") }, data: r.daily.map((x) => [x.t * 1000, x.down]) },
        { name: "up", type: "bar", stack: "a", itemStyle: { color: css("--up") }, data: r.daily.map((x) => [x.t * 1000, x.up]) }] });
    const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const off = -new Date().getTimezoneOffset() / 60; // heat buckets are UTC; shift hours to local
    const cells = r.heat.map((h) => [((h.hour + off) % 24 + 24) % 24, h.dow - 1, h.records]);
    const eh = echarts.init(document.getElementById("eh"));
    eh.setOption({ backgroundColor: "transparent", animation: false, grid: { left: 40, right: 8, top: 8, bottom: 24 },
      tooltip: { formatter: (p) => `${days[p.value[1]]} ${p.value[0]}:00 — ${num(p.value[2])} flows` },
      xAxis: { type: "category", data: [...Array(24).keys()], ...axisStyle() }, yAxis: { type: "category", data: days, ...axisStyle() },
      visualMap: { show: false, min: 0, max: Math.max(1, ...cells.map((c) => c[2])), inRange: { color: [css("--sunk"), css("--accent")] } },
      series: [{ type: "heatmap", data: cells }] });
  } catch (e) { unload(body); body.innerHTML += err(e); }
}

// ── traffic labels ─────────────────────────────────────────────────────────────────────────
// Entity type -> the label-rule field it pre-fills. Devices aren't labelled (they have names).
const LABEL_FROM = { ip: "ip", domain: "domain", host: "host", asn: "asn" };
const MATCH_FIELDS = [["host", "Hostname contains", "speedtest"], ["domain", "Domain (incl. subdomains)", "ookla.com"], ["ip", "Remote IP is", ""], ["asn", "Network (ASN) is", "46844"], ["port", "Remote port is", "8080"]];
function matchText(m) {
  return MATCH_FIELDS.filter(([k]) => m[k] !== undefined && m[k] !== "").map(([k, h]) => `${h.toLowerCase()} <b>${esc(k === "asn" ? "AS" + m[k] : m[k])}</b>`).join(" and ");
}
// Rule editor. rule = {id?, label, match}; done() runs after a save or delete.
function labelForm(el, rule, done, ports = []) {
  const m = rule.match || {};
  el.innerHTML = `<h3>${rule.id ? "Edit label" : "Label this traffic"}</h3>
    <form class="settings" autocomplete="off">
      <label>Friendly name <input name="label" value="${esc(rule.label)}" placeholder="Speedtest" maxlength="60" required></label>
      <p class="dim small">Traffic gets this name when <b>all</b> the filled-in fields below match. Leave a field blank to ignore it.</p>
      ${MATCH_FIELDS.map(([k, h, ph]) => `<label>${h} <input name="${k}" value="${esc(m[k] ?? "")}" placeholder="${ph}" spellcheck="false"></label>`).join("")}
      ${ports.length ? `<p class="dim small">Ports seen here: ${ports.slice(0, 8).map(esc).join(", ")}. Add one to label only that kind of traffic.</p>` : ""}
      <div class="actions"><button type="submit">Save label</button>${rule.id ? '<button class="ghost" type="button" data-del>Delete</button>' : ""}<button class="ghost" type="button" data-cancel>Cancel</button></div>
      <div class="small status"></div>
    </form>`;
  const f = el.querySelector("form"), status = el.querySelector(".status");
  f.label.focus();
  f.onsubmit = async (e) => {
    e.preventDefault();
    const btn = f.querySelector('[type="submit"]');
    if (btn.disabled) return; // a second Enter/click while saving would create the rule twice
    btn.disabled = true;
    const match = {};
    MATCH_FIELDS.forEach(([k]) => { if (f[k].value.trim()) match[k] = f[k].value.trim(); });
    try {
      const r = await apiPost("labels", { id: rule.id, label: f.label.value, match });
      toast(r.matches_24h === 0
        ? `Saved “${f.label.value.trim()}”, but it matches no traffic in the last 24 hours. Every filled-in field has to match: clear the ones you don't need.`
        : `Labelled as “${f.label.value.trim()}”`, r.matches_24h === 0 ? 9000 : undefined);
      done(); render();
    }
    catch (x) { status.innerHTML = err(x); btn.disabled = false; }
  };
  el.querySelector("[data-cancel]").onclick = () => { if (el.id === "label-box") el.hidden = true; else done(); };
  const del = el.querySelector("[data-del]");
  if (del) del.onclick = async () => {
    try { await apiPost("labels/delete", { id: rule.id }); toast(`Removed “${rule.label}”`); done(); render(); } catch (x) { status.innerHTML = err(x); }
  };
}
async function openLabels() {
  const dr = document.getElementById("drawer"), body = document.getElementById("drawer-body");
  drawerEntity = null;
  dr.hidden = false;
  body.innerHTML = `<div class="kind">settings</div><h2>Traffic labels</h2><div class="loading">Loading…</div>`;
  let rules;
  try {
    const r = await fetch("api/labels"), d = await r.json().catch(() => ({ error: "bad response (" + r.status + ")" }));
    if (!r.ok) throw new Error(d.error || r.statusText);
    rules = d.rules || [];
  } catch (e) { unload(body); body.innerHTML += err(e); return; }
  body.innerHTML = `<div class="kind">settings</div><h2>Traffic labels</h2>
    <p class="dim">Friendly names for traffic, shared by everyone who uses Netsight. They show up as the <b>service</b> in “Who talks to what”, as chips in the tables, and in “What is it?” fact sheets. The first rule that matches wins. Tip: open any IP, hostname or network with <b>ⓘ</b> and use <b>Label this…</b>.</p>
    <div class="actions"><button type="button" id="label-new">New label</button></div>
    <div id="label-edit" class="panel" hidden></div>
    ${rules.length ? `<table><thead><tr><th>Name</th><th>When</th><th></th></tr></thead><tbody>${rules.map((r, i) => `<tr><td>${ent("service", r.label, r.label, "lbl")}</td><td class="small">${matchText(r.match)}<div class="dim">${esc(r.by)} · ${ago(r.updated)}</div></td><td><button class="ghost" data-edit="${i}">Edit</button></td></tr>`).join("")}</tbody></table>` : '<div class="empty">No labels yet</div>'}`;
  const box = document.getElementById("label-edit");
  const edit = (rule) => { box.hidden = false; labelForm(box, rule, openLabels); };
  document.getElementById("label-new").onclick = () => edit({ label: "", match: {} });
  body.querySelectorAll("[data-edit]").forEach((b) => (b.onclick = () => edit(rules[+b.dataset.edit])));
}

// ── network names ──────────────────────────────────────────────────────────────────────────
async function openVlans() {
  const dr = document.getElementById("drawer"), body = document.getElementById("drawer-body");
  drawerEntity = null;
  dr.hidden = false;
  body.innerHTML = `<div class="kind">settings</div><h2>Network names</h2><div class="loading">Loading…</div>`;
  let d;
  try {
    const r = await fetch("api/vlans");
    d = await r.json().catch(() => ({ error: "bad response (" + r.status + ")" }));
    if (!r.ok) throw new Error(d.error || r.statusText);
  } catch (e) { unload(body); body.innerHTML += err(e); return; }
  SITE.vlan_names = d.names || {};
  body.innerHTML = `<div class="kind">settings</div><h2>Network names</h2>
    <p class="dim">The names Netsight shows for your networks, shared by everyone who uses it. Renaming one changes how it's shown everywhere in this app, for all past traffic too; nothing stored changes. Leave a name blank to show the original again.</p>
    <p class="dim small">The original names come from <code>networks</code> in your <code>site.toml</code>, and every record keeps them, so Grafana dashboards still show those.</p>
    ${d.networks.length ? `<form class="settings vlans" autocomplete="off"><table><thead><tr><th>Network</th><th>Show as</th></tr></thead><tbody>${d.networks.map((n, i) => `<tr><td><b>${esc(n.name)}</b><div class="dim small">${n.gone ? "no longer in site.toml" : `${n.vlan ? "VLAN " + n.vlan + " · " : ""}${n.prefixes.map(esc).join(", ")}`}</div></td>
      <td><input name="v${i}" value="${esc(n.display)}" placeholder="${esc(n.name)}" maxlength="40" spellcheck="false" aria-label="Display name for ${esc(n.name)}"></td></tr>`).join("")}</tbody></table>
      <div class="actions"><button type="submit">Save names</button></div><div class="small status"></div></form>` : '<div class="empty">No networks found. They come from <code>networks</code> in site.toml.</div>'}`;
  const f = body.querySelector("form.vlans");
  if (!f) return;
  f.onsubmit = async (e) => {
    e.preventDefault();
    const btn = f.querySelector('[type="submit"]'), status = f.querySelector(".status");
    if (btn.disabled) return;
    btn.disabled = true;
    // One request per changed network, so one bad name doesn't block the rest.
    const changed = d.networks.map((n, i) => [n, f["v" + i].value.trim()]).filter(([n, v]) => v !== n.display);
    const errors = [];
    for (const [n, v] of changed) {
      try { SITE.vlan_names = (await apiPost("vlans", { name: n.name, display: v })).names; }
      catch (x) { errors.push(`${n.name}: ${x.message}`); }
    }
    btn.disabled = false;
    if (errors.length) { status.innerHTML = errors.map((m) => err(m)).join(""); render(); return; }
    toast(changed.length ? `Saved ${changed.length} network name${changed.length === 1 ? "" : "s"}` : "Nothing changed");
    openVlans(); render();
  };
}

// ── "What is it?" + AI settings ────────────────────────────────────────────────────────────
async function apiPost(path, body) {
  const r = await fetch("api/" + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const out = await r.json().catch(() => ({ error: "bad response (" + r.status + ")" }));
  if (!r.ok) throw new Error(out.error || r.statusText);
  return out;
}
// Model output is untrusted text: escape everything, then allow only **bold** headings.
const answerHtml = (text) => esc(text).replace(/\*\*([^*\n]{1,240})\*\*/g, "<b>$1</b>");
async function explain(t, v, refresh = false) {
  const el = document.getElementById("explain");
  if (!el) return;
  el.hidden = false;
  el.innerHTML = `<h3>What is it?</h3><div class="loading">Gathering facts and asking the model… <span class="elapsed"></span><div class="dim small">A reasoning model usually takes 15–60 s.</div></div>`;
  clearInterval(el._tick); // a second click while loading restarts the count instead of adding a timer
  const started = Date.now(), tick = el._tick = setInterval(() => {
    const s = el.querySelector(".elapsed");
    if (!s || !el.isConnected) return clearInterval(tick);
    s.textContent = Math.round((Date.now() - started) / 1000) + "s";
  }, 1000);
  try {
    const d = await apiPost("explain", { type: t, v, refresh }).finally(() => clearInterval(tick));
    if (document.getElementById("explain") !== el) return; // drawer moved on to something else
    const facts = `<details><summary>Fact sheet sent to the model</summary><pre>${esc(JSON.stringify(d.facts, null, 1))}</pre></details>`;
    if (!d.text) { el.innerHTML = `<h3>What is it?</h3><p>${esc(d.note)} <button class="ghost" id="explain-set">AI settings</button></p>${facts}`; document.getElementById("explain-set").onclick = openSettings; return; }
    const meta = `${esc(d.model)}${d.remote ? ' · <span class="badge new" title="This answer came from a cloud API: the fact sheet below left your network">CLOUD</span>' : ""} · ${d.cached ? "cached " + ago(d.at) : (d.ms / 1000).toFixed(1) + "s"}`;
    el.innerHTML = `<h3>What is it? <span class="ctl dim">${meta} <button class="ghost" id="explain-again">Regenerate</button></span></h3>
      <div class="answer">${answerHtml(d.text)}</div>
      <p class="dim small">AI-written from the facts below; it can be wrong. A threat-intel result in this drawer outranks it.</p>${facts}`;
    document.getElementById("explain-again").onclick = () => explain(t, v, true);
  } catch (e) { el.innerHTML = `<h3>What is it?</h3>` + err(e); }
}
const BUILTIN_PRESETS = {
  ollama: ["Ollama", "http://HOST:11434/v1", "llama3.1:8b"],
  llamacpp: ["llama.cpp server", "http://HOST:8080/v1", "local"],
  openrouter: ["OpenRouter", "https://openrouter.ai/api/v1", "openai/gpt-4o-mini"],
};
// Site presets (site.toml [investigator] llm_presets) come first.
const presets = () => Object.assign(Object.fromEntries((SITE.llm_presets || []).map((p, i) => [`site${i}`, [p.label, p.url, p.model]])), BUILTIN_PRESETS);
async function openSettings() {
  const dr = document.getElementById("drawer"), body = document.getElementById("drawer-body");
  drawerEntity = null;
  dr.hidden = false;
  body.innerHTML = `<div class="kind">settings</div><h2>AI settings</h2><div class="loading">Loading…</div>`;
  let s;
  try { s = (await fetch("api/settings").then((x) => x.json())).llm; } catch (e) { unload(body); body.innerHTML += err(e); return; }
  body.innerHTML = `<div class="kind">settings</div><h2>AI settings</h2>
    <p class="dim">“What is it?” sends a fact sheet about one IP, domain, network or device to an OpenAI-compatible chat API and shows its plain-English explanation. <b>Ask</b> sends your question, then lets the model run read-only queries and sends it their results; it needs a model that supports tool calling. Saved for <b>${esc(document.getElementById("who").textContent || "you")}</b> only.</p>
    <p class="presets">Start from: ${Object.entries(presets()).map(([k, p]) => `<button class="ghost" type="button" data-preset="${k}">${esc(p[0])}</button>`).join("")}</p>
    <form id="llmform" class="settings" autocomplete="off">
      <label>Base URL <input name="base_url" value="${esc(s.base_url)}" placeholder="not set: pick a preset above" spellcheck="false"></label>
      <label>Model <input name="model" value="${esc(s.model)}" placeholder="not set" spellcheck="false"></label>
      <label>API key <input name="api_key" type="password" placeholder="${s.has_key ? `saved (${esc(s.key_hint)}); leave blank to keep (same server only)` : "if the server needs one (oMLX, OpenRouter)"}"></label>
      ${s.has_key ? '<label class="check"><input type="checkbox" name="clear_key"> Remove the saved key</label>' : ""}
      <div id="remote-note"></div>
      <div class="actions"><button type="submit">Save</button><button class="ghost" type="button" id="llm-test">Save &amp; test</button><button class="ghost" type="button" id="llm-clear">Forget all</button></div>
      <div id="llm-status" class="small"></div>
    </form>
    ${s.source === "default" ? '<p class="dim small">Currently using the deployment default (LLM_URL). Saving here overrides it for you.</p>' : ""}
    <p class="dim small">The URL must be the API base (ending in <code>/v1</code> for Ollama and llama.cpp); the app calls <code>{base}/chat/completions</code>. Addresses inside the cluster, the node and private (LAN) addresses are refused unless your site allows them (<code>llm_allowed_nets</code>); the site's presets always work.</p>`;
  const f = document.getElementById("llmform"), status = document.getElementById("llm-status");
  const note = (remote) => (document.getElementById("remote-note").innerHTML = remote
    ? '<p class="warn">This is a cloud API. Each “What is it?” sends that item\'s hostnames, IPs, device names and traffic volumes to it, and each Ask sends your question and the results of every query the model runs (device names, hostnames, DNS lookups, traffic).</p>' : "");
  note(s.remote);
  body.querySelectorAll("[data-preset]").forEach((b) => (b.onclick = () => {
    const p = presets()[b.dataset.preset];
    f.base_url.value = p[1]; f.model.value = p[2];
    if (p[1].includes("HOST")) { f.base_url.focus(); f.base_url.setSelectionRange(p[1].indexOf("HOST"), p[1].indexOf("HOST") + 4); }
  }));
  const save = async () => {
    const r = await apiPost("settings", { base_url: f.base_url.value, model: f.model.value, api_key: f.api_key.value, clear_key: !!f.clear_key?.checked });
    f.api_key.value = "";
    f.api_key.placeholder = r.llm.has_key ? `saved (${r.llm.key_hint}); leave blank to keep (same server only)` : "if the server needs one (oMLX, OpenRouter)";
    note(r.llm.remote);
    return r;
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    try { await save(); status.innerHTML = '<span class="ok">Saved.</span>'; } catch (x) { status.innerHTML = err(x); }
  };
  document.getElementById("llm-test").onclick = async () => {
    status.textContent = "Saving and sending a test prompt…";
    try { await save(); const t = await apiPost("settings/test", {}); status.innerHTML = `<span class="ok">Works.</span> ${esc(t.model)} answered “${esc(t.reply)}” in ${(t.ms / 1000).toFixed(1)}s.`; }
    catch (x) { status.innerHTML = err(x); }
  };
  document.getElementById("llm-clear").onclick = async () => {
    try { await apiPost("settings", { base_url: "" }); openSettings(); toast("LLM settings removed"); } catch (x) { status.innerHTML = err(x); }
  };
}

// ── Ask ────────────────────────────────────────────────────────────────────────────────────
// A question answered by the user's LLM calling Netsight's read-only queries (POST /api/ask). The thread
// lives in this tab's sessionStorage; each answer keeps the steps behind it (tools, SQL, rows), shown
// under it, because the model can be misled or wrong and the rows are what to check it against.
const ASK_KEY = "netsight-ask";
const ASK_EXAMPLES = ["Which device uploaded the most in the last 24 hours, and to where?",
  "Did anything talk to a host on my threat lists this week?", "What was going on at 3 a.m. last night?",
  "Which devices use DNS servers that aren't mine?", "Is anything beaconing to the internet?"];
let askThread = (() => { try { return JSON.parse(sessionStorage.getItem(ASK_KEY)) || []; } catch (_) { return []; } })();
// The question in flight ({q, started}), or null. Module-level, so a re-render while it runs (a range
// click, the network-names redraw) draws it again, and the answer lands in whichever Ask view is showing.
let askPending = null;
function askSave() {
  // The newest 20 turns, with rows kept only in the newest 5: rows are most of the size.
  const keep = askThread.slice(-20).map((t, i, a) => (i >= a.length - 5 || !t.steps ? t
    : { ...t, steps: t.steps.map(({ rows, plain_dns, dns_over_tls, facts, ...s }) => s) }));
  try { sessionStorage.setItem(ASK_KEY, JSON.stringify(keep)); } catch (_) { /* full or blocked: the thread just won't survive a reload */ }
}
// The question bar is docked at the bottom of every tab, so a question can be about what's on screen. With
// "About this view" ticked, the question carries the page's state: tab, time range, scope, filters, hunt,
// and the item open in the details drawer (server: ask_view). Answers show in a panel above the bar; the
// Ask tab shows the same thread full-page.
let drawerEntity = null;   // {type, value} of the item the details drawer shows, null for a settings page
const drawerOpen = () => !document.getElementById("drawer").hidden;
const btnText = (sel) => document.querySelector(sel)?.textContent.trim();
// The open item, with the name the drawer shows for it (a device's name rather than its MAC).
function askEntity() {
  if (!drawerOpen() || !drawerEntity) return null;
  const name = document.querySelector("#drawer-body h2")?.textContent.trim();
  return name && name !== drawerEntity.value ? { ...drawerEntity, name } : drawerEntity;
}
function askView() {
  const [from, to] = timeRange();
  return { tab: S.tab, from: Math.floor(from), to: Math.floor(to), scope: S.scope, filters: S.f, hunt: S.hunt, entity: askEntity() };
}
// The view in words, as shown beside the checkbox and under each question asked about it.
function askViewText() {
  const parts = [btnText(`#tabs button[data-t="${S.tab}"]`) || S.tab, S.r ? "last " + S.r : "custom range",
    btnText(`#scope button[data-s="${S.scope}"]`) || S.scope];
  // A couple of filters by name; more as a count (the chips above list them).
  if (S.f.length > 2) parts.push(`${S.f.length} filters`);
  else S.f.forEach((f) => { const [k, op, ...v] = f.split(":"); parts.push(`${k} ${op === "=" ? "=" : "≠"} ${k === "vlan" ? vlanName(v.join(":")) : v.join(":")}`); });
  if (S.tab === "hunt" && S.hunt) parts.push("hunt " + S.hunt);
  const ent = askEntity();
  if (ent) parts.push(`${ent.type} ${ent.name || ent.value}`);
  return parts.join(" · ");
}
function askCtxDraw() { document.getElementById("ask-ctx-text").textContent = askViewText(); }
new MutationObserver(askCtxDraw).observe(document.getElementById("drawer"), { attributes: true, attributeFilter: ["hidden"] });

// Draw the thread where it shows: the Ask tab's page, else the panel above the bar.
function askDraw(scroll = false) {
  const thread = document.getElementById(S.tab === "ask" ? "ask-page-thread" : "ask-thread");
  if (thread) {
    thread.innerHTML = askThread.map((t) => `<div class="turn">${askTurn(t)}</div>`).join("") + (askPending
      ? `<div class="turn pending">${askQ(askPending)}<div class="loading">Working on it… <span class="elapsed">${Math.round((Date.now() - askPending.started) / 1000)}s</span><div class="dim small">The model plans, runs queries, then answers: usually 20 s to 2 min.</div></div></div>` : "");
    thread.querySelectorAll(".ask-set").forEach((b) => (b.onclick = openSettings));
    if (scroll) thread.lastElementChild?.scrollIntoView({ block: "start", behavior: "smooth" });
  }
  if (askThread.length || askPending) document.querySelector(".ask-examples")?.remove();
  document.getElementById("ask-go").disabled = !!askPending;
  document.getElementById("ask-new").hidden = !askThread.length || !!askPending;
  const panel = document.getElementById("askpanel"), show = document.getElementById("ask-show");
  show.hidden = S.tab === "ask" || !panel.hidden || !(askThread.length || askPending);
  show.textContent = askPending ? "Working on it… show" : `Show answers (${askThread.length})`;
}
function askPanel(open) { document.getElementById("askpanel").hidden = !open; askDraw(open); }
async function askSubmit(text) {
  if (!text || askPending) return;
  const withView = S.tab !== "ask" && document.getElementById("ask-ctx").checked;
  askPending = { q: text, started: Date.now(), about: withView ? askViewText() : "" };
  const view = withView ? askView() : null;
  document.querySelector(".ask-examples")?.remove();
  if (S.tab !== "ask") document.getElementById("askpanel").hidden = false;
  askDraw(true);
  const tick = setInterval(() => {
    const s = document.querySelector(".pending .elapsed");
    if (s && askPending) s.textContent = Math.round((Date.now() - askPending.started) / 1000) + "s";
  }, 1000);
  const history = askThread.filter((t) => !t.error).slice(-4).map((t) => ({ q: t.q, a: t.a.slice(0, 2000) }));
  let turn;
  try {
    const d = await apiPost("ask", { question: text, history, view, tz_offset: -new Date().getTimezoneOffset() });
    turn = { q: text, about: askPending.about, a: d.answer, steps: d.steps || [], model: d.model, remote: d.remote, ms: d.ms };
  } catch (x) { turn = { q: text, about: askPending.about, error: x.message || String(x) }; }
  clearInterval(tick);
  askPending = null;
  askThread.push(turn); askSave();
  const q = document.getElementById("ask-q");
  if (q.value.trim() === text) { q.value = ""; askGrow(); }
  if (S.tab !== "ask") document.getElementById("askpanel").hidden = false;   // show the answer, even if hidden meanwhile
  askDraw(true);
}
const askQ = (t) => `<div class="q">${esc(t.q)}</div>${t.about ? `<div class="about dim small">about ${esc(t.about)}</div>` : ""}`;
function askGrow() { const q = document.getElementById("ask-q"); q.style.height = "auto"; q.style.height = Math.min(q.scrollHeight + 2, 160) + "px"; }
const askCell = (v) => (v == null ? "" : Array.isArray(v) ? esc(v.join(", ")) : typeof v === "object" ? esc(JSON.stringify(v)) : esc(v));
function askRows(rows) {
  if (!rows || !rows.length) return '<div class="dim small">No rows</div>';
  const cols = [...new Set(rows.slice(0, 20).flatMap((r) => Object.keys(r)))].slice(0, 12);
  return `<div class="tablewrap"><table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${
    rows.map((r) => `<tr>${cols.map((c) => `<td>${askCell(r[c])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
const askArgs = (a) => Object.entries(a || {}).map(([k, v]) => `${esc(k)}=${esc(typeof v === "string" ? v : JSON.stringify(v))}`).join(" · ");
function askStep(s) {
  const status = s.error ? '<span class="badge bad">ERROR</span>' : s.row_count != null ? `${num(s.row_count)} row${s.row_count === 1 ? "" : "s"}` : "done";
  let body = "";
  if (s.tool === "sql") body += `<pre>${esc(s.sql || s.args?.query || "")}</pre>`;
  if (s.error) body += `<div class="err">${esc(s.error)}</div>`;
  if (s.note) body += `<div class="dim small">${esc(s.note)}</div>`;
  if (s.rows) body += askRows(s.rows);
  if (s.totals) body += askRows([s.totals]);
  if (s.plain_dns) body += '<div class="dim small">Plain DNS</div>' + askRows(s.plain_dns);
  if (s.dns_over_tls) body += '<div class="dim small">DNS-over-TLS</div>' + askRows(s.dns_over_tls);
  if (s.facts) body += `<pre>${esc(JSON.stringify(s.facts, null, 1))}</pre>`;
  return `<details class="step"><summary><b>${esc(s.tool)}</b> <span class="dim">${s.tool === "sql" ? "" : askArgs(s.args)} · ${status} · ${((s.ms || 0) / 1000).toFixed(1)}s</span></summary>${body}</details>`;
}
function askTurn(t) {
  const q = askQ(t);
  if (t.error) return q + err(t.error) + (/AI settings/.test(t.error) ? '<button class="ghost ask-set">AI settings</button>' : "");
  const n = t.steps.length;
  const meta = `${esc(t.model)}${t.remote ? ' · <span class="badge new" title="A cloud API answered: your question and every query result below left your network">CLOUD</span>' : ""} · ${(t.ms / 1000).toFixed(1)}s · ${n} quer${n === 1 ? "y" : "ies"}`;
  return q + `<div class="a"><div class="answer">${answerHtml(t.a)}</div><div class="dim small">${meta} · AI-written from the queries below; it can be wrong.</div>
    ${n ? `<details class="steps"><summary>How this was worked out (${n} step${n === 1 ? "" : "s"})</summary>${t.steps.map(askStep).join("")}</details>` : ""}</div>`;
}
async function viewAsk(m) {
  m.innerHTML = `<div class="ask"><p class="dim small">Ask from the bar at the bottom, on any tab. Your LLM (AI settings) runs read-only queries over all of Netsight's data and shows its work. Asked from another tab with “About this view” ticked, a question also carries that tab's time range, filters and open details, so “this” and “these” mean what you were looking at.${askThread.length ? ' <button type="button" class="ghost" id="ask-page-new">New conversation</button>' : ""}</p>
    <div id="ask-page-thread"></div>
    ${askThread.length || askPending ? "" : `<div class="ask-examples">${ASK_EXAMPLES.map((e) => `<button type="button" class="ghost">${esc(e)}</button>`).join("")}</div>`}</div>`;
  askDraw();
  const f = document.getElementById("ask-form"), q = document.getElementById("ask-q");
  m.querySelectorAll(".ask-examples button").forEach((b) => (b.onclick = () => { q.value = b.textContent; f.requestSubmit(); }));
  const nb = m.querySelector("#ask-page-new");
  if (nb) nb.onclick = () => document.getElementById("ask-new").click();
  q.focus();
}
(() => {
  const f = document.getElementById("ask-form"), q = document.getElementById("ask-q");
  // Enter sends, Shift-Enter is a new line; not while an input method is composing (Enter picks a candidate).
  q.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); f.requestSubmit(); } });
  q.addEventListener("input", askGrow);
  f.onsubmit = (e) => { e.preventDefault(); askSubmit(q.value.trim()); };
  document.getElementById("ask-new").onclick = () => { if (!askPending) { askThread = []; askSave(); askDraw(); if (S.tab === "ask") render(); } };
  document.getElementById("ask-hide").onclick = () => askPanel(false);
  document.getElementById("ask-show").onclick = () => askPanel(true);
  document.getElementById("ask-full").onclick = () => { document.getElementById("askpanel").hidden = true; S.tab = "ask"; writeState(); render(); };
})();

// ── shell ──────────────────────────────────────────────────────────────────────────────────
function toast(msg, ms = 3500) { const t = document.getElementById("toast"); t.textContent = msg; t.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => (t.hidden = true), ms); }
const VIEWS = { overview: viewOverview, connections: viewConnections, remotes: (m) => viewRemotes(m), devices: (m) => viewRemotes(m, "device"), dns: viewDNS, apps: viewApps, crypto: viewCrypto, quantum: viewQuantum, alerts: viewAlerts, hunt: viewHunt, ask: viewAsk };
let renderSeq = 0, askDrawnTab = null;
async function render() {
  const seq = ++renderSeq;
  renderChips();
  document.querySelectorAll("#range button").forEach((b) => b.classList.toggle("on", b.dataset.r === S.r));
  document.querySelectorAll("#scope button").forEach((b) => b.classList.toggle("on", b.dataset.s === S.scope));
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === S.tab));
  document.body.dataset.tab = S.tab;
  askCtxDraw();
  // Redraw the thread only when it moves (to or from the Ask tab), so a filter click doesn't collapse the
  // steps someone has open in the panel.
  if (askDrawnTab !== S.tab) { askDrawnTab = S.tab; askDraw(); }
  const [from, to] = timeRange();
  const local = (s) => { const d = new Date(s * 1000); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
  document.getElementById("from").value = local(from); document.getElementById("to").value = local(Math.min(to, Date.now() / 1000));
  disposeCharts();
  // Each render draws into its own container. A render that a newer one replaced (e.g. the redraw once the
  // network names arrive) is still waiting on its API calls; when they land it must not draw into the
  // newer render's page. Its container is no longer in the document, so its late writes go nowhere.
  const m = document.createElement("div");
  m.innerHTML = LOADING;
  main().replaceChildren(m);
  try { await (VIEWS[S.tab] || viewOverview)(m); } catch (e) { if (seq === renderSeq) m.innerHTML = err(e); }
}

document.addEventListener("click", (e) => {
  if (e.target.closest("#dnsother-go")) { e.preventDefault(); S.tab = "dns"; return addFilter("resolver", "=", "other"); }
  const en = e.target.closest(".ent");
  if (en) {
    e.preventDefault();
    // The unlisted-networks banner counts every flow, internet and between devices alike, so its links
    // open the "All" scope: under "Internet" a network seen only between devices would show nothing.
    // (Alt-click only hides that network, which needs no wider view.)
    if (!e.altKey && en.closest("#unlisted") && S.scope !== "all") { S.scope = "all"; S.levels = ""; }
    return addFilter(en.dataset.k, e.altKey ? "!=" : "=", en.dataset.v);
  }
  const inf = e.target.closest(".info");
  if (inf) return openEntity(inf.dataset.t, inf.dataset.v);
  const rm = e.target.closest("[data-rm]");
  if (rm) return removeFilter(rm.dataset.rm);
  const r = e.target.closest("#range button");
  if (r) { S.r = r.dataset.r; writeState(); return render(); }
  const sc = e.target.closest("#scope button");
  // A new scope gets its own default diagram (a pick made for the old scope may show nothing here).
  if (sc) { S.scope = sc.dataset.s; S.levels = ""; writeState(); return render(); }
  const tb = e.target.closest("#tabs button");
  if (tb) { S.tab = tb.dataset.t; writeState(); return render(); }
});
document.getElementById("ai-settings").onclick = openSettings;
document.getElementById("labels-btn").onclick = openLabels;
document.getElementById("vlans-btn").onclick = openVlans;
document.getElementById("drawer-close").onclick =() => (document.getElementById("drawer").hidden = true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") document.getElementById("drawer").hidden = true; });
document.getElementById("clear").onclick = () => { S.f = []; writeState(); render(); };
["from", "to"].forEach((id) => document.getElementById(id).addEventListener("change", () => {
  const f = Date.parse(document.getElementById("from").value) / 1000, t = Date.parse(document.getElementById("to").value) / 1000;
  if (f && t && t > f) { S.r = null; S.from = Math.floor(f); S.to = Math.floor(t); writeState(); render(); }
}));
document.getElementById("addform").addEventListener("submit", (e) => {
  e.preventDefault();
  const k = document.getElementById("fkey").value, op = document.getElementById("fop").value, v = document.getElementById("fval").value.trim();
  if (v) { document.getElementById("fval").value = ""; addFilter(k, op, v.split(" — ")[0]); }
});
let suggT;
document.getElementById("fval").addEventListener("input", (e) => {
  clearTimeout(suggT);
  suggT = setTimeout(async () => {
    try {
      const r = await fetch("api/suggest?" + new URLSearchParams({ key: document.getElementById("fkey").value, q: e.target.value })).then((x) => x.json());
      document.getElementById("fsugg").innerHTML = (r.values || []).map((v) => `<option value="${esc(v.value)}${v.label && v.label !== v.value ? " — " + esc(v.label) : ""}"></option>`).join("");
    } catch (_) { /* suggestions are best-effort */ }
  }, 200);
});
window.addEventListener("popstate", () => { S = readState(); render(); });
fetch("api").then((r) => r.json()).then((u) => {
  if (u.user) document.getElementById("who").textContent = u.user;
  SITE = u.site || {};
  // Traffic from private networks that site.toml doesn't list: counted (as "unlisted <subnet>"), but nameless.
  const un = SITE.unlisted || [], ub = document.getElementById("unlisted");
  if (un.length) {
    ub.innerHTML = `Traffic from network${un.length === 1 ? "" : "s"} not in your site.toml in the last day: ${un.map((r) => `${ent("vlan", "unlisted " + r.net, r.net)} <span class="dim">(${num(r.flows)} flow${r.flows === 1 ? "" : "s"})</span>`).join(", ")}. It's shown as “unlisted”; add ${un.length === 1 ? "it" : "them"} to <code>networks</code> in site.toml to give ${un.length === 1 ? "it a name" : "them names"}.`;
    ub.hidden = false;
  }
  // Devices that sent DNS lookups past your resolvers in the last day: always worth a look.
  const dk = (SITE.dns_other || {}).kinds || {}, db = document.getElementById("dnsother");
  const parts = [["public", "internet resolvers"], ["unlisted", "private addresses on no listed network"], ["local", "other devices on your networks"]]
    .filter(([k]) => dk[k]).map(([k, label]) => `${num(dk[k].lookups)} to ${label} (${num(dk[k].servers)} server${dk[k].servers === 1 ? "" : "s"})`);
  if (parts.length) {
    const n = SITE.dns_other.devices;
    db.innerHTML = `${num(n)} device${n === 1 ? "" : "s"} sent DNS lookups to servers that aren't yours in the last day: ${parts.join(", ")}. <a href="#" id="dnsother-go">Show them</a>`;
    db.hidden = false;
  }
  // A deep link may have opened the drawer before SITE arrived; redraw it so site links (Grafana) appear.
  if ((SITE.grafana_url || intelOn()) && !document.getElementById("drawer").hidden) render();
  // The first render ran before the network names arrived.
  else if (Object.keys(SITE.vlan_names || {}).length) render();
}).catch(() => {});
writeState(false);
render();
