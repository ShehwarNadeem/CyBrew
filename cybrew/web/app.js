import { accountUI } from "./profile.js";
import { createStudio } from "./studio.js";
// All scanner-controlled strings are escaped at the HTML boundary.
const $ = (s, el = document) => el.querySelector(s);
const app = $("#app"),
  modal = $("#modal");
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const ic = (name, size = 18) =>
  `<svg class="ic" width="${size}" height="${size}" aria-hidden="true"><use href="icons.svg#${name}"/></svg>`;
const btn = (label, icon, action, cls = "", value = "") =>
  `<button class="btn ${cls}" data-act="${action}" data-val="${esc(value)}">${ic(icon, 16)}${label}</button>`;
const iconBtn = (name, label, act, cls = "") =>
  `<button class="icon-btn ${cls}" title="${label}" aria-label="${label}" data-act="${act}">${ic(name)}</button>`;
const options = (list, chosen) =>
  list
    .map(
      (s) =>
        `<option ${chosen === s ? "selected" : ""} value="${esc(s)}">${esc(s)}</option>`,
    )
    .join("");
const select = (id, label, list, chosen) =>
  `<select id="${id}" aria-label="${label}"><option value="">${label}</option>${options(list, chosen)}</select>`;
const date = (val, short = false) =>
  new Date(val).toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    ...(!short && { year: "numeric" }),
    timeZone: "UTC",
  });
const time = (val) => date(val) + " · " + val.slice(11, 16) + " UTC";
const match = (text, query) =>
  text.toLowerCase().includes(query.toLowerCase().trim());
const active = (f) => ["Open", "In progress"].includes(f.status);
const severity = (s) => `<span class="tag ${s}"><i></i>${s}</span>`;
const status = (s) =>
  `<span class="state ${s.split(" ")[0]}">${ic({ "In progress": "circle-dot", Open: "circle-dashed", Resolved: "circle-check", Accepted: "shield-check" }[s], 15)}${s}</span>`;
const srcIcon = (s) =>
  ({
    ZAP: "zap",
    SARIF: "code-xml",
    Trivy: "box",
    Greenbone: "shield-check",
    Nmap: "network",
    ModSecurity: "shield-half",
  })[s] || "scan-line";
const source = (s) => `<span class="src">${ic(srcIcon(s), 15)}${esc(s)}</span>`;
const repository = "https://github.com/ShehwarNadeem/CyBrew";
const NAV = {
  overview: ["Overview", "layout-dashboard", "Security overview"],
  findings: ["Findings", "shield-alert"],
  assets: ["Assets", "boxes", "Asset inventory"],
  map: ["Asset map", "network"],
  reports: ["Reports", "file-text"],
  vapt: ["VAPT Lab", "shield-half"],
  scan: ["Scan center", "radar"],
  malware: ["Malware scanner", "bug"],
  siem: ["SIEM events", "activity"],
  score: ["CVSS calculator", "gauge"],
  mindmap: ["OSINT mind map", "workflow"],
  plan: ["Assessment plan", "list-checks"],
  history: ["Import history", "history"],
  headers: ["Header review", "scan-line"],
  hash: ["File integrity", "fingerprint"],
};
let data,
  page = "overview",
  filters = {},
  offset = 0,
  period = 30,
  assetName = "",
  toastTimer;
const studio = createStudio({
  $,
  esc,
  ic,
  btn,
  dialog,
  modal,
  options,
  api,
  toast,
  fail,
  navigate,
  draw,
  detail,
  destination,
  severity,
  time,
  empty,
  get data() {
    return data;
  },
  set data(value) {
    data = value;
  },
  get page() {
    return page;
  },
});
const token = location.hash.slice(1) || sessionStorage.getItem("token");
if (location.hash) {
  sessionStorage.removeItem("session");
  sessionStorage.removeItem("workspace");
  sessionStorage.setItem("token", token);
  history.replaceState(null, "", location.pathname);
}
function toast(message, error = false) {
  const el = $("#toast");
  el.textContent = message;
  el.hidden = false;
  el.className = error ? "error" : "";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 5000);
}
function fail(e) {
  const el = $("#error", modal);
  if (modal.open && el) el.textContent = e.message;
  else toast(e.message, true);
}
async function api(
  route,
  body = {},
  workspace = data?.workspace || "",
  extra = {},
) {
  const headers = {
    ...extra,
    "X-CyBrew": token,
    "X-Session": sessionStorage.getItem("session") || "",
    "X-Workspace": encodeURIComponent(workspace),
  };
  if (body instanceof File)
    headers["X-Filename"] = encodeURIComponent(body.name);
  else {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  let r;
  try {
    r = await fetch("/api/" + route, { method: "POST", headers, body });
  } catch {
    throw Error("Cannot connect. Check that CyBrew is still running.");
  }
  if ([401, 403].includes(r.status) && sessionStorage.getItem("session")) resetSession();
  if (!r.ok) throw Error((await r.json()).error);
  return ["export","saved"].includes(route) ? r.blob() : r.json();
}
function resetSession() {
  sessionStorage.removeItem("session");
  sessionStorage.removeItem("workspace");
  modal.close();
  modal.replaceChildren();
  app.replaceChildren();
  location.reload();
}

const account = accountUI({$, api, dialog, modal, esc, ic, btn, toast, fail, resetSession, state: () => data});
let legacy = false;
function welcome(register = false, reset = false) {
  const fresh = register || reset;
  document.documentElement.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.title = "Account · CyBrew";
  app.innerHTML = `<div class="gate"><section class="access">
    <div class="brand"><span class="logoMotion"><img src="mark.svg" alt="" width="44" height="44"></span><span>Cy<b>Brew</b></span></div>
    <h1>${reset ? "Reset password" : register ? "Create your account" : "Sign in to CyBrew"}</h1>
    <p>${reset ? "Enter the one-time code you saved in Account settings → Security." : register ? "Save workspaces and reports on this computer." : "Open your local workspaces and saved reports."}</p>
    ${legacy ? '<details><summary>Upgrading from an earlier CyBrew?</summary>To keep your existing workspaces, create your account in a terminal first. Replace NAME with your username.<pre>cybrew signup NAME --adopt-existing</pre>Then sign in here. Other accounts start empty.</details>' : ""}
    <form id="access" data-mode="${reset ? "reset" : register ? "register" : "login"}">
      <label>Username<input required name="username" autocomplete="username" maxlength="32" autocapitalize="none" spellcheck="false" placeholder="Your username"></label>
      ${reset ? '<label>Recovery code<input name="code" required autocomplete="off" spellcheck="false"></label>' : ""}
      <label>${reset ? "New password" : "Password"}<input required type="password" minlength="8" name="password" autocomplete="${fresh ? "new" : "current"}-password" placeholder="${fresh ? "At least 8 characters" : "Your password"}"></label>
      ${fresh ? '<label>Confirm password<input required type="password" name="confirm" autocomplete="new-password"></label>' : ""}
      <div role="alert" id="authError"></div>
      <button class="btn primary">${reset ? "Reset password" : register ? "Create account" : "Sign in"} ${ic("arrow-up-right")}</button>
    </form>
    <div class="accessLinks">
      <button class="altAccess" data-act="${fresh ? "signin" : "signup"}">${fresh ? "Back to sign in" : "Create an account"}</button>
      ${fresh ? "" : '<button class="altAccess" data-act="forgot">Forgot password?</button>'}
    </div>
    <div class="guestChoice"><button class="btn" data-act="guest">Continue as guest</button>
    <small>Guest work is temporary. Download reports before leaving.</small></div>
    </section></div>`;
}

async function enter(mode, values = {}) {
  const card = $(".access");
  if (card.inert) return;
  card.inert = true;
  try {
    if (["register","reset"].includes(mode) && values.password !== values.confirm)
      throw Error("Passwords do not match.");
    if (mode === "reset") {
      await api("reset",{username: values.username,code: values.code.trim(),password: values.password});
      welcome();
      toast("Password reset. Sign in and generate a new recovery code.");
      return;
    }
    const result = await api(mode, {username: values.username, password: values.password});
    sessionStorage.setItem("session", result.session);
    data = await api("state");
    draw();
  } catch (err) {
    $("#authError").textContent = err.message;
  } finally {
    card.inert = false;
  }
}

function dialog(title, body, wide = false) {
  modal.className = wide ? "wide" : "";
  modal.innerHTML = `<div class="dialog-title"><h2 id="modalTitle">${esc(title)}</h2>${iconBtn("x", "Close", "close")}</div>${body}<div id="error" role="alert"></div>`;
  if (!modal.open) modal.showModal();
  modal.scrollTop = 0;
  $("[autofocus]", modal)?.focus();
}
function empty(title, desc, action = "") {
  return `<section class="empty">${ic("folder-open", 30)}<h3>${title}</h3><p>${desc}</p>${action}</section>`;
}
function navigate(next, fields = {}) {
  page = next;
  filters = fields;
  offset = 0;
  modal.close();
  document.body.classList.remove("menu");
  draw();
  window.scrollTo(0, 0);
}
const importBtn = btn("Import report", "upload", "import", "primary");
const exportBtn = btn("Export report", "download", "export");
function nav(keys) {
  return keys
    .map(
      (k) =>
        `<button data-act="nav" data-val="${k}" ${page === k ? 'aria-current="page"' : ""}>${ic(NAV[k][1])}${NAV[k][0]}${k === "findings" ? `<small title="All findings">${data.findings.length}</small>` : ""}</button>`,
    )
    .join("");
}
function draw() {
  studio.prepare();
  sessionStorage.setItem("workspace", data.workspace);
  const [label, , title] = NAV[page];
  document.title = label + " · CyBrew";
  const keys = Object.keys(NAV);
  const actions = {
    overview:
      exportBtn +
      btn("Import report", "upload", "import") +
      btn("New scan", "radar", "nav", "primary", "scan"),
    findings: importBtn,
    assets: btn("Asset map", "network", "nav", "", "map") + importBtn,
    history: importBtn,
    map: btn("Asset inventory", "boxes", "nav", "", "assets"),
  };
  const captions = {
    ...studio.captions,
    overview: "Track active findings, asset coverage and remediation.",
    findings: "Review evidence, add notes, and track remediation.",
    assets: "Hosts, files, and workloads seen in imported reports.",
    history: "Track where records came from and how many were new.",
    map: "Explore how your sources, assets, and findings connect.",
    reports: "Create a report from the current workspace.",
    headers: "Check saved HTTPS response headers for an HTML page.",
    hash: "Compute a file checksum or compare it with a trusted value.",
  };
  app.innerHTML = `
 <button class="scrim" data-act="menu" aria-label="Close menu"></button>
 <aside>
 <button class="brand" data-act="nav" data-val="overview"><span class="logoMotion"><img src="mark.svg" alt="" width="40" height="40"></span><span>Cy<b>Brew</b></span></button>
 <button class="switch" data-act="workspaces"><span class="layers">${ic("layers", 17)}</span><b>${esc(data.workspace)}</b>${data.demo ? "<small>Demo</small>" : ""}${ic("chevrons-up-down", 15)}</button>
 <nav class="navMain"><h4>Workspace</h4>${nav(keys.slice(0, 5))}<h4>Security</h4>${nav(["scan", "vapt", "malware", "siem", "score"])}<h4>Investigate</h4>${nav(["mindmap", "plan", "history", "headers", "hash"])}</nav>
 <div class="spacer"></div>
 <nav class="extra"><button data-act="cli">${ic("square-terminal")}CLI guide ${ic("arrow-up-right", 15)}</button>
 <button data-act="about">${ic("circle-help")}About CyBrew</button></nav>
 <footer class="signature"><span>By <strong>Shehwar Nadeem</strong></span>
 <a class="icon-btn" href="${repository}" target="_blank" rel="noopener noreferrer" aria-label="Open CyBrew on GitHub in a new tab" title="CyBrew on GitHub">${ic("github", 21)}</a></footer>
 </aside>
 <div class="body">
 <header><div class="row crumbs">${iconBtn("panel-left", "Toggle navigation", "menu")}<span class="divider"></span><span>Workspace</span>${ic("chevron-right", 14)}<b>${label}</b></div>
 <div class="row actions"><button class="search" data-act="search" aria-label="Search workspace">${ic("search", 16)}<span>Search workspace</span><kbd>Ctrl K</kbd></button>
 <span class="divider"></span>${account.header()}${studio.themeButton()}${iconBtn("refresh-cw", "Refresh workspace", "refresh")}</div></header>
 <main><div class="heading"><div><h1>${title || label}</h1><p>${captions[page]}</p></div><div class="row">${actions[page] || ""}</div></div>
 <div id="content">${{ overview, findings, assets, map, reports, history: imports, headers, hash, ...studio.pages }[page]()}</div></main></div>`;
  studio.afterDraw();
}
function timeline(count) {
  const end = Date.parse(data.generated.slice(0, 10));
  const days = Array.from({ length: count }, (_, i) => ({
    date: new Date(end - (count - i - 1) * 86400000),
    active: 0,
    critical: 0,
    assets: 0,
    resolved: 0,
  }));
  const ix = (t) =>
    Math.max(0, count - 1 - (end - Date.parse(t.slice(0, 10))) / 86400000);
  for (const f of data.findings) {
    let open = 0,
      done = 0;
    for (const [t, s] of f.history) {
      const d = days[ix(t)];
      if (!d) continue;
      const a = +active({ status: s }),
        r = +(s === "Resolved");
      d.active += a - open;
      d.resolved += r - done;
      if (f.severity === "Critical") d.critical += a - open;
      open = a;
      done = r;
    }
  }
  for (const a of data.assets) {
    const d = days[ix(a.first_seen)];
    if (d) d.assets++;
  }
  for (let i = 1; i < count; i++)
    for (const k of ["active", "critical", "assets", "resolved"])
      days[i][k] += days[i - 1][k];
  return days;
}
function path(values, w, h, max, min = 0) {
  const x = (i) => (i * w) / (values.length - 1),
    y = (i) => h - (h * (values[i] - min)) / (max - min);
  let d = "M0," + y(0);
  for (let i = 1; i < values.length; i++) {
    const mid = (x(i) + x(i - 1)) / 2;
    d += ` C${mid},${y(i - 1)} ${mid},${y(i)} ${x(i)},${y(i)}`;
  }
  return d;
}
function plot(key, values, width, height, max, min = 0, stroke = 2) {
  const d = path(values, width, height, max, min);
  return `<g class="${key}"><defs><linearGradient id="fill-${key}" x1="0" x2="0" y1="0" y2="1"><stop stop-color="currentColor" stop-opacity=".24"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs>
 <path fill="url(#fill-${key})" d="${d} L${width} ${height} L0 ${height}Z"/><path d="${d}" fill="none" vector-effect="non-scaling-stroke" stroke="currentColor" stroke-width="${stroke}" stroke-linecap="round"/></g>`;
}
function metrics() {
  const days = timeline(30);
  return `<div class="metrics">${[
    ["active", "Active findings", "shield-alert"],
    ["critical", "Critical", "triangle-alert"],
    ["assets", "Total assets", "boxes"],
    ["resolved", "Resolved", "circle-check-big"],
  ]
    .map(([k, title, icon]) => {
      const vals = days.map((d) => d[k]),
        val = vals.at(-1),
        diff = val - vals.at(-8);
      const min = Math.min(...vals),
        max = Math.max(...vals);
      return `<button class="metric panel ${k}" data-act="metric" data-val="${k}">
   <span class="row"><span class="tile">${ic(icon, 17)}</span>${title}</span>
   <strong>${val}</strong>
   <span class="delta"><b>${(diff > 0 ? "+" : "") + diff}</b> over 7 days</span>
   <svg class="spark" viewBox="0 0 100 42" preserveAspectRatio="none" aria-hidden="true">${plot(k, vals, 100, 42, max || 1, min - 1, 1.7)}</svg>
   </button>`;
    })
    .join("")}</div>`;
}
function trend() {
  const days = timeline(period);
  const max = Math.max(4, ...days.flatMap((d) => [d.active, d.resolved]));
  const step = Math.ceil(max / 4);
  const ticks = Array.from({ length: 5 }, (_, i) => 4 - i);
  return `<div class="panel trend"><div class="panelHead"><h2>Finding trends</h2><select id="period" aria-label="Time range">${[7, 14, 30, 90].map((n) => `<option value="${n}" ${period === n ? "selected" : ""}>Last ${n} days</option>`).join("")}</select></div>
 <div class="legend"><span><i class="active"></i>Active</span><span><i class="resolved"></i>Resolved</span></div>
 <div class="chart">
 <div class="gridlines">${ticks.map((t) => `<div><span>${t * step}</span></div>`).join("")}</div>
 <svg viewBox="0 0 600 170" preserveAspectRatio="none" aria-label="Daily active and resolved totals" role="img">
 ${["active", "resolved"]
   .map((k) =>
     plot(
       "line-" + k,
       days.map((d) => d[k]),
       600,
       170,
       4 * step,
       0,
       2.2,
     ),
   )
   .join("")}</svg>
 <div class="chartHover">${days.map((d) => `<span><b>${date(d.date, true)}<br>${d.active} active<br>${d.resolved} resolved</b></span>`).join("")}</div>
 <div class="labels">${Array.from({ length: 6 }, (_, i) => `<span>${date(days[Math.round((i * (period - 1)) / 5)].date, true)}</span>`).join("")}</div>
 </div></div>`;
}
function donut(rows) {
  let start = 0;
  const counts = data.levels.map((k) => [
    k,
    rows.filter((f) => f.severity === k).length,
  ]);
  const circles = counts
    .map(([k, n]) => {
      if (!n) return "";
      const length = (n / rows.length) * 100;
      const html = `<circle class="${k}" cx="100" cy="100" r="83" fill="none" stroke="currentColor" pathLength="100" stroke-width="18" stroke-dasharray="${Math.max(0.02, length - 0.85)} 100" stroke-dashoffset="-${start}"/>`;
      start += length;
      return html;
    })
    .join("");
  return `<div class="panel severity"><div class="panelHead"><h2>Severity breakdown</h2>${iconBtn("arrow-up-right", "Show active findings", "metricActive")}</div>
 <div class="ringRow"><div class="ring"><svg viewBox="0 0 200 200"><circle cx="100" cy="100" r="83" stroke="#1e2937" fill="none" stroke-width="18"/>${circles}</svg>
 <div><strong>${rows.length}</strong><span>Active</span></div></div>
 <div class="levels">${counts.map(([k, n]) => `<button data-act="severity" data-val="${k}"><i class="${k}"></i>${k}<b>${n}</b></button>`).join("")}</div></div>
 </div>`;
}
function overview() {
  const rows = data.findings.filter(active);
  if (!data.imports.length)
    return `<div class="panel">${empty("Your workspace is ready", "Import a saved report or review a set of response headers to start.", btn("Review headers", "scan-line", "nav", "", "headers") + importBtn)}</div>`;
  return (
    metrics() +
    `<div class="charts">${trend()}${donut(rows)}</div><div class="panel priority">
 <div class="panelHead"><h2>Priority findings</h2><button class="link" data-act="metricActive">View all ${ic("arrow-right", 15)}</button></div>${table(rows.slice(0, 6), true)}</div>`
  );
}

function table(rows, priority = false) {
  if (!rows.length)
    return empty(
      priority ? "No active findings" : "No matches",
      priority
        ? "There are no active findings in this workspace."
        : "Try changing the filters or importing another report.",
    );
  return `<div class="scroll"><table><thead><tr><th>Severity</th><th>Score</th><th>Finding</th><th>Asset</th><th>Source</th><th>Status</th><th></th></tr></thead>
 <tbody>${rows.map((f) => `<tr data-act="finding" data-val="${f.id}"><td>${severity(f.severity)}</td><td class="scorecell" title="${f.score_origin || "Unscored"}"><button data-act="scoreFor" data-val="${f.id}" class="scoreLink" aria-label="Score ${esc(f.title)}">${f.cvss || "Rate"}</button></td><td><button class="title" title="${esc(f.title)}">${esc(f.title)}</button></td><td class="mono">${esc(f.asset)}</td><td>${source(f.source)}</td><td>${status(f.status)}</td><td>${ic("chevron-right", 15)}</td></tr>`).join("")}</tbody></table></div>`;
}
const searchBox = (value = "", placeholder = "Search findings") =>
  `<label class="input">${ic("search", 16)}<input type="search" id="query" aria-label="${placeholder}" placeholder="${placeholder}" value="${esc(value)}"></label>`;
function findings() {
  return `<div class="filters">${searchBox(filters.query)}${select("severity", "All severities", data.levels, filters.severity)}${select("status", "All statuses", ["Active", ...data.statuses], filters.status)}${select(
    "asset",
    "All assets",
    data.assets.map((a) => a.name),
    filters.asset,
  )}${select("source", "All sources", [...new Set(data.findings.map((f) => f.source))], filters.source)}
 <button class="link" data-act="nav" data-val="findings">Reset</button></div><div id="list" class="panel">${findingList()}</div>`;
}
function paging(items, render) {
  const n = 20;
  if (offset >= items.length) offset = 0;
  return (
    render(items.slice(offset, offset + n)) +
    `<div class="paging"><small>${items.length ? offset + 1 : 0}–${Math.min(offset + n, items.length)} of ${items.length}</small>
 <button class="icon-btn" aria-label="Previous page" data-act="prev" ${!offset ? "disabled" : ""}>${ic("chevron-left")}</button>
 <button class="icon-btn" aria-label="Next page" data-act="next" ${offset + n >= items.length ? "disabled" : ""}>${ic("chevron-right")}</button></div>`
  );
}
function findingList() {
  return paging(
    data.findings.filter((f) =>
      Object.entries(filters).every(
        ([k, v]) =>
          !v ||
          (k === "query"
            ? match(
                [
                  f.title,
                  f.asset,
                  f.id,
                  f.source,
                  f.note,
                  f.location,
                  f.rule,
                ].join(" "),
                v,
              )
            : k === "status" && v === "Active"
              ? active(f)
              : f[k] === v),
      ),
    ),
    table,
  );
}
function detail(id) {
  const f = data.findings.find((x) => x.id === id);
  dialog(
    "Finding details",
    `
 <div class="row">${severity(f.severity)}<code>#${f.id}</code></div><h2 class="detailTitle">${esc(f.title)}</h2>
 <dl>${[
   ["Asset", f.asset],
   ["Location", f.location],
   ["Source", f.source],
   ["Rule", f.rule],
   ["First seen", time(f.first_seen)],
   ["Last seen", time(f.last_seen)],
 ]
   .filter(([, v]) => v)
   .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
   .join("")}</dl>
 <section class="advice"><b>Remediation</b><p>${esc(f.advice || "See the source report for guidance.")}</p></section>
 <div class="scoringRow"><div><b>${f.cvss ? (f.vector ? "CVSS 3.1" : "Source score") + " · " + f.cvss : "Unscored"}</b><small>${f.vector ? esc(f.vector) : "Calculate a CVSS 3.1 base score"}</small></div>${btn("Score", "gauge", "scoreFor", "", id)}</div>
 <details><summary>History (${f.history.length})</summary>${f.history.map(([t, s]) => `<p>${time(t)} · ${s}</p>`).join("")}</details>
 <button class="btn" data-act="retestFor" data-val="${id}">${ic("shield-check",16)}Retest history (${f.retests?.length || 0})</button>
 <form id="edit" data-id="${id}">
 <label>Status<select name="status">${options(data.statuses, f.status)}</select></label>
 <label>Analyst note<textarea name="note" maxlength="2000" rows="3" placeholder="Document the decision or the next step…">${esc(f.note)}</textarea></label>
 <div class="formfoot"><button type="button" class="link" data-act="asset" data-val="${esc(f.asset)}">${ic("network", 16)}View on map</button>
 <button class="btn primary">Save changes</button></div></form>`,
    true,
  );
}
function assets() {
  return `<div class="filters">${searchBox(filters.query, "Search assets")}</div><div class="panel" id="list">${assetList()}</div>`;
}
function assetList() {
  return paging(
    data.assets.filter((a) =>
      match(
        [a.name, ...a.sources, ...a.details].join(" "),
        filters.query || "",
      ),
    ),
    (rows) =>
      rows.length
        ? `<div class="scroll"><table><thead><tr><th>Asset</th><th>Sources</th><th>Active</th><th>Last seen</th><th></th></tr></thead><tbody>${rows
            .map(
              (a) => `
 <tr data-act="asset" data-val="${esc(a.name)}"><td><button class="title">${esc(a.name)}</button><small class="block">${esc(a.details.join(" · "))}</small></td><td>${esc(a.sources.join(", "))}</td><td>${a.active}</td><td>${date(a.last_seen)}</td><td>${ic("network", 16)}</td></tr>`,
            )
            .join("")}</tbody></table></div>`
        : empty(
            "No assets found",
            "Assets are added when reports are imported.",
          ),
  );
}
function map() {
  const a = data.assets.find((a) => a.name === assetName) || data.assets[0];
  if (!a)
    return `<div class="panel">${empty("No assets yet", "Import a report to start exploring relationships.", importBtn)}</div>`;
  const rows = data.findings.filter((f) => f.asset === a.name);
  const branches = (items, left = false) =>
    `<div class="branches ${left ? "left" : "right"}">${items.map((v) => `<div>${v}</div>`).join("")}</div>`;
  return `<div class="filters"><select id="mapSelect" aria-label="Focus asset">${options(
    data.assets.map((a) => a.name),
    a.name,
  )}</select>${btn("Show findings", "list-filter", "forAsset", "", a.name)}</div>
 <div class="panel graph"><div class="graphHead"><h4>Sources</h4><h4>Asset</h4><h4>Findings</h4></div>
 <div class="tree">${branches(
   a.sources.map((s) => `<div class="node">${source(s)}</div>`),
   true,
 )}
 <div class="focus node">${ic("boxes", 26)}<b>${esc(a.name)}</b><small>${a.active} active · ${rows.length} total</small></div>
 ${branches(rows.length ? rows.slice(0, 12).map((f) => `<button class="node" data-act="finding" data-val="${f.id}"><i class="${f.severity}"></i><span>${esc(f.title)}<small>${esc(f.source)} · ${f.status}</small></span>${ic("chevron-right", 14)}</button>`) : ['<span class="node">Inventory only</span>'])}</div>
 ${rows.length > 12 ? "<p>First 12 shown. Use Show findings for the full list.</p>" : ""}<p>${esc(a.details.join(" · "))}</p></div>`;
}
function imports() {
  return `<div class="panel">${paging(data.imports, (rows) =>
    rows.length
      ? `<div class="scroll"><table><thead><tr><th>Report</th><th>Source</th><th>Assets</th><th>Records</th><th>New</th><th>Imported</th></tr></thead>
 <tbody>${rows.map((r) => `<tr><td>${esc(r.filename)}</td><td>${source(r.source)}</td><td>${r.assets}</td><td>${r.records}</td><td>${r.added}</td><td>${time(r.time)}</td></tr>`).join("")}</tbody></table></div>`
      : empty(
          "No imports",
          "Import a report or review saved headers to begin.",
        ),
  )}</div>`;
}
function reports() {
  return `<div class="panel utility"><h2>${esc(data.workspace)}${data.demo ? " · Fictional demo" : ""}</h2><p>${data.assets.length} assets · ${data.findings.length} findings · All statuses</p>
 ${[
   [
     "html",
     "file-text",
     "HTML report",
     "Formatted evidence and remediation. Open in a browser to print or save as PDF.",
   ],
   [
     "csv",
     "file-spreadsheet",
     "CSV table",
     "One row per finding, ready for spreadsheet review.",
   ],
   [
     "json",
     "file-json",
     "JSON snapshot",
     "All assets, findings, status changes, and import history.",
   ],
 ]
   .map(
     ([fmt, icon, name, text]) => `
 <button class="report" data-act="download" data-val="${fmt}"><span class="tile">${ic(icon, 22)}</span><span><b>${name}</b><small>${text}</small></span>${ic("download")}</button>`,
   )
   .join("")}
 <p class="notice">Exports include analyst notes and asset names. Review them before sharing.</p>
 ${data.username ? `<div class="library"><h2>Saved reports</h2><p>Exports from all your workspaces are saved here automatically.</p>
 ${data.savedReports.map(r => `<button class="report" data-act="saved" data-val="${r.id}"><span class="tile">${ic("file-text")}</span><span><b>${esc(r.ws)} · ${esc(r.format.toUpperCase())}</b><small>${time(r.created)} · #${r.id}</small></span>${ic("download")}</button>`).join("") || "<p>No exports yet.</p>"}</div>` : "<p>Guest exports are downloaded only.</p>"}</div>`;
}
function destination() {
  return `<label>Save to workspace<select name="ws">${options(
    data.workspaces.filter((n) => n !== data.sample),
    data.demo ? data.default : data.workspace,
  )}</select></label>`;
}
function headers() {
  return `<form class="panel utility" id="headers"><h2>Response headers</h2>
 <p>Paste one response block. Five checks cover CSP, HSTS, MIME sniffing, referrer policy, and framing. Review suggestions in context.</p>
 ${destination()}<label>Asset name<input name="asset" required maxlength="200" placeholder="portal.example.test"></label>
 <label>Headers<textarea name="text" class="mono" rows="8" required maxlength="65536" placeholder="HTTP/2 200&#10;Content-Type: text/html"></textarea></label>
 <p class="notice">Remove sensitive values first. Only the review results and asset name are saved.</p>
 <div class="formfoot"><button class="btn primary">${ic("scan-line")} Review and save</button></div></form>`;
}
function hash() {
  return `<form class="panel utility" id="hash"><h2>Verify a file</h2><p>Files up to 100 MiB are hashed in this browser. Use the CLI for larger files.</p>
 <label>Local file<input required type="file" name="file"></label><label>Algorithm<select name="algo">${options(["SHA-256", "SHA-512"])}</select></label>
 <label>Expected digest (optional)<input name="expect" class="mono" placeholder="Paste a trusted checksum"></label>
 <div class="formfoot"><button class="btn primary">${ic("fingerprint")}Calculate checksum</button></div><div id="result" aria-live="polite"></div></form>`;
}
function importDialog() {
  dialog(
    "Import report",
    `<form id="upload"><p>Choose a saved report from an authorized review. CyBrew detects the format locally.</p>${destination()}
 <label class="drop" id="drop">${ic("file-up", 32)}<b id="fileLabel">Choose a file or drop it here</b><span>JSON, JSONL, SARIF or XML · up to 10 MiB</span><input type="file" name="file" required></label>
 <p class="notice">Supports ZAP, Trivy, SARIF, ModSecurity, Greenbone and Nmap inventory.</p>
 <div class="formfoot"><button type="button" class="btn" data-act="close">Cancel</button><button class="btn primary">${ic("upload", 16)}Import report</button></div></form>`,
  );
  const drop = $("#drop");
  drop.ondragover = (e) => {
    e.preventDefault();
    drop.classList.add("over");
  };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    const files = e.dataTransfer.files;
    if (files.length !== 1) return fail(Error("Select one report at a time."));
    $("input", drop).files = files;
    $("#fileLabel").textContent = files[0].name;
  };
  $("input", drop).onchange = (e) => {
    $("#fileLabel").textContent =
      e.target.files[0]?.name || "Choose a file or drop it here";
  };
}
function searchResults(q) {
  const rows = data.findings
    .filter((f) =>
      match([f.title, f.asset, f.source, f.rule, f.id].join(" "), q),
    )
    .slice(0, 8);
  const items = data.assets.filter((a) => match(a.name, q)).slice(0, 4);
  return (
    rows
      .map(
        (f) =>
          `<button data-act="finding" data-val="${f.id}"><i class="${f.severity}"></i><span>${esc(f.title)}<small>${esc(f.asset)}</small></span></button>`,
      )
      .join("") +
      items
        .map(
          (a) =>
            `<button data-act="asset" data-val="${esc(a.name)}">${ic("boxes")}${esc(a.name)}</button>`,
        )
        .join("") || "<p>No matching findings or assets.</p>"
  );
}

async function click(action, val) {
  if (studio.clicks[action]) return studio.clicks[action](val);
  switch (action) {
    case "signup": return welcome(true);
    case "signin": return welcome();
    case "guest": return enter("guest");
    case "forgot": return welcome(false, true);
    case "account": return account.open();
    case "accountTab": return account.tab(val);
    case "copyRecovery": return account.copy();
    case "logout":
      await api("logout");
      return resetSession();
    case "nav":
      return navigate(val);
    case "close":
      return modal.close();
    case "menu":
      return document.body.classList.toggle(
        matchMedia("(max-width:900px)").matches ? "menu" : "collapsed",
      );
    case "refresh":
      data = await api("state");
      draw();
      return toast("Workspace refreshed");
    case "search":
      return dialog(
        "Search workspace",
        `<input type="search" id="global" autofocus placeholder="Find a title, ID, rule, source or asset…" aria-label="Search"><div class="choices" id="matches">${searchResults("")}</div>`,
      );
    case "workspaces":
      return dialog(
        "Switch workspace",
        `<div class="choices">${data.workspaces.map((n) => `<button data-act="switch" data-val="${esc(n)}">${ic("layers")}${esc(n)}${n === data.sample ? " · Fictional demo" : ""}${n === data.workspace ? ic("check") : ""}</button>`).join("")}</div>
 <form id="create"><label>New workspace<input name="name" maxlength="48" required placeholder="Workspace name"></label><div class="formfoot"><button class="btn primary">Create workspace</button></div></form>`,
      );
    case "switch":
      data = await api("state", {}, val);
      assetName = "";
      return navigate("overview");
    case "metric":
      if (val === "assets") return navigate("assets");
      return navigate(
        "findings",
        val === "critical"
          ? { severity: "Critical", status: "Active" }
          : { status: val === "active" ? "Active" : "Resolved" },
      );
    case "metricActive":
      return navigate("findings", { status: "Active" });
    case "severity":
      return navigate("findings", { severity: val, status: "Active" });
    case "finding":
      return detail(val);
    case "asset":
      assetName = val;
      return navigate("map");
    case "forAsset":
      return navigate("findings", { asset: val });
    case "next":
    case "prev":
      offset = Math.max(0, offset + (action === "next" ? 20 : -20));
      draw();
      return window.scrollTo(0, 0);
    case "import":
      return importDialog();
    case "export":
      return dialog("Export report", reports());
    case "saved":
    case "download": {
      const saved = action === "saved" && data.savedReports.find(r => String(r.id) === val);
      const file = saved ? await api("saved", {id: saved.id}) : await api("export", { format: val });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(file);
      link.download = saved ? `CyBrew-${saved.id}.${saved.format}` :
        "CyBrew-" +
        (data.demo ? "Demo-" : "") +
        new Date().toISOString().slice(0, 10) +
        "." +
        val;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
      modal.close();
      if (!saved && data.username) {
        data = await api("state");
        draw();
        toast("Saved to your report library.");
      }
      return;
    }
    case "cli":
      return dialog(
        "CLI guide",
        `<p>Open a terminal in the CyBrew folder. Enter your local username when prompted or leave it blank for a temporary guest command.</p>
 <pre>python -m cybrew --help
python -m cybrew overview
python -m cybrew import report.json
python -m cybrew findings --status Active
python -m cybrew report -o review.html
python -m cybrew scan system --asset Laptop
python -m cybrew malware sample.txt
python -m cybrew events
python -m cybrew lab
python -m cybrew retest --help</pre>
 <p>The CLI uses My workspace by default. To select the demo, put the workspace name before the command.</p>
 <pre>python -m cybrew -w "Atlas Lab" findings</pre>
 <p>Refresh the GUI after editing from a terminal.</p>`,
        true,
      );
    case "about":
      return dialog(
        "About CyBrew",
        `<img src="mark.svg" width="46" alt=""><h2>CyBrew ${data.version}</h2>
 <p>Created by <b>${esc(data.author)}</b> · MIT License</p>
 <p>CyBrew organizes saved security reports, tracks remediation, and connects findings to assets. Workspaces use local SQLite. Optional VirusTotal lookups send only a digest and your API key. Agents send the events you select to your configured collector. Atlas Lab contains fictional demo data.</p>
 <p>Use only evidence you have permission to review. Confirm findings with the asset owner.</p>
 <p>Phosphor Icons · Manrope · Geist &amp; Geist Mono · <a href="https://www.dicebear.com/styles/personas/" target="_blank" rel="noopener noreferrer">Personas by Draftbit via DiceBear</a> (CC BY 4.0)</p>
 <a href="${repository}" target="_blank" rel="noopener noreferrer">GitHub & documentation ↗</a>`,
      );
  }
}
async function submit(form) {
  const values = Object.fromEntries(new FormData(form));
  if (form.id === "access") return enter(form.dataset.mode, values);
  if (account.forms[form.id]) return account.forms[form.id](values, form);
  if (studio.forms[form.id]) return studio.forms[form.id](values, form);
  if (form.id === "hash") {
    const { file, algo, expect } = values;
    if (file.size > 100 * 1024 * 1024)
      throw Error("Use the CLI for files over 100 MiB.");
    const digest = await crypto.subtle.digest(algo, await file.arrayBuffer());
    const hex = Array.from(new Uint8Array(digest), (n) =>
      n.toString(16).padStart(2, "0"),
    ).join("");
    const expected = expect.trim().toLowerCase();
    if (
      expected &&
      (expected.length !== hex.length || !/^[a-f0-9]+$/.test(expected))
    )
      throw Error(`Expected ${hex.length} hexadecimal characters.`);
    $("#result", form).innerHTML =
      `<div class="advice"><b class="${expected && expected !== hex ? "Critical" : "active"}">${!expected ? algo : expected === hex ? "Checksum matches" : "Checksum mismatch"}</b><p class="mono">${hex}</p></div>`;
  } else if (form.id === "edit") {
    data = await api("update", { id: form.dataset.id, ...values });
    modal.close();
    draw();
    toast("Finding updated");
  } else if (form.id === "create") {
    data = await api("create", values);
    assetName = "";
    navigate("overview");
  } else {
    const { file, ws, ...body } = values;
    if (file && file.size > 10 * 1024 * 1024)
      throw Error("Report exceeds 10 MiB.");
    const log = await api(file ? "import" : "headers", file || body, ws);
    data = await api("state", {}, ws);
    assetName = "";
    if (file) navigate("overview");
    else
      navigate("findings", {
        asset: values.asset.trim().includes("://") ? "" : values.asset.trim(),
        source: "Header review",
      });
    toast(
      `${log.source} · ${log.records} records · ${log.added} new findings in ${ws}`,
    );
  }
}
document.addEventListener("click", (e) => {
  const control = e.target.closest("[data-act]");
  if (control) click(control.dataset.act, control.dataset.val).catch(fail);
});
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = e.submitter;
  if (button) button.disabled = true;
  if (modal.open) $("#error", modal).textContent = "";
  try {
    await submit(e.target);
  } catch (err) {
    fail(err);
  } finally {
    if (button) button.disabled = false;
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    document.body.classList.remove("menu");
    if (modal.open) {
      e.preventDefault();
      modal.close();
    }
  }
  if (
    (e.ctrlKey || e.metaKey) &&
    e.key.toLowerCase() === "k" &&
    data &&
    !modal.open
  ) {
    e.preventDefault();
    click("search");
  }
});
document.addEventListener("input", (e) => {
  const { id, value } = e.target;
  studio.onInput(e.target);
  if (id === "global") $("#matches").innerHTML = searchResults(value);
  if (id === "period") {
    period = Number(value);
    draw();
  }
  if (id === "mapSelect") {
    assetName = value;
    draw();
  }
  if (["query", "asset", "status", "severity", "source"].includes(id)) {
    filters[id] = value;
    offset = 0;
    $("#list").innerHTML = page === "assets" ? assetList() : findingList();
  }
  if (e.target.closest("#hash")) $("#result").textContent = "";
});
// Check expiry without keeping unattended sessions alive.
function checkSession() {
  if (data && sessionStorage.getItem("session"))
    api("session").catch(() => resetSession());
}
setInterval(checkSession, 30000);
window.addEventListener("pageshow", e => { if (e.persisted) checkSession(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) checkSession(); });
try {
  if (!sessionStorage.getItem("session")) {
    legacy = (await api("setup")).legacy;
    welcome();
    if (sessionStorage.getItem("passwordChanged")) {
      sessionStorage.removeItem("passwordChanged");
      toast("Password changed. Sign in again.");
    }
  } else {
    data = await api("state", {}, sessionStorage.getItem("workspace") || "");
    draw();
  }
} catch (e) {
  app.innerHTML = `<div class="loading"><h1>CyBrew</h1><p>${esc(e.message)}</p></div>`;
}
