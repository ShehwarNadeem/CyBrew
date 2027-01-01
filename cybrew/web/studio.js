// Page controllers share the workspace, HTTP client and dialog with app.js.
export function createStudio(app) {
  const {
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
  } = app;
  const captions = {
    scan: "Check this computer or review files from your environment.",
    malware:
      "Inspect a file with local antivirus engines and look up its SHA-256 report.",
    siem: "Review incoming system events and promote important alerts to findings.",
    score: "Calculate a CVSS v3.1 base score from the eight base metrics.",
    mindmap:
      "Plan a research question, organize sources and record what you verified.",
    vapt: "Practice with fictional cases or record a retest from your own evidence.",
    plan: "Track scope, evidence and retesting for an authorized assessment.",
  };
  const clicks = {},
    forms = {};
  const media = matchMedia("(prefers-color-scheme: dark)");
  let watcher,
    epoch = 0,
    scoreSeq = 0,
    lastWorkspace = "",
    selected = "",
    zoom = 100,
    mode = "system";
  function theme(pref) {
    const which = pref === "system" ? (media.matches ? "dark" : "light") : pref;
    document.documentElement.dataset.theme = which;
    document.querySelector("meta[name=theme-color]").content =
      which === "dark" ? "#090d13" : "#f4f7fb";
  }
  media.addEventListener("change", () => {
    if (mode === "system") theme(mode);
  });
  function prepare() {
    clearInterval(watcher);
    epoch++;
    mode = app.data.preferences.body || "system";
    theme(mode);
    if (lastWorkspace !== app.data.workspace) {
      selected = "";
      reviewId = "";
      eventFilters = {};
      lastWorkspace = app.data.workspace;
    }
  }
  const themes = { system: "monitor", light: "sun", dark: "moon" };
  const themeButton = () =>
    `<button class="icon-btn themeButton" title="Theme · ${mode}" aria-label="Appearance" data-act="appearance">${ic(themes[mode])}</button>`;
  clicks.appearance = () =>
    dialog(
      "Appearance",
      `<p>Follow this device or choose an appearance for CyBrew.</p><div class="choices">${Object.entries(
        themes,
      )
        .map(
          ([k, icon]) =>
            `<button data-act="setTheme" data-val="${k}">${ic(icon)}${k === "system" ? "Use system setting" : k === "light" ? "Light" : "Dark"}${mode === k ? ic("check") : ""}</button>`,
        )
        .join("")}</div>`,
    );
  async function saveDoc(kind, body) {
    const doc = kind === "theme" ? "preferences" : kind;
    const current = app.data;
    const result = await api("document", {
      kind,
      body,
      version: current[doc].version,
    });
    if (current.workspace === app.data.workspace) app.data[doc] = result;
  }
  clicks.setTheme = async (val) => {
    await saveDoc("theme", val);
    mode = val;
    theme(mode);
    $(".themeButton").outerHTML = themeButton();
    modal.close();
  };
  const submit = (label, icon = "check") =>
    `<button class="btn primary" type="submit">${ic(icon, 16)}${label}</button>`;
  const action = (label, icon, key, val = "", cls = "btn") =>
    `<button type="button" class="${cls}" data-act="${key}" data-val="${esc(val)}" ${label ? "" : 'aria-label="' + icon.replaceAll("-", " ") + '"'}>${ic(icon, 16)}${label}</button>`;
  const block = (title, txt, icon) =>
    `<div class="sectionIntro"><span class="tile">${ic(icon, 21)}</span><div><h2>${title}</h2><p>${txt}</p></div></div>`;
  const stats = (entries) =>
    `<div class="stats">${entries.map(([k, v]) => `<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join("")}</div>`;
  function download(content, file) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(content, null, 2)], {
        type: "application/json",
      }),
    );
    a.download = file + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 20000);
  }
  const kinds = {
    website: [
      "Website",
      "globe",
      "Response policy",
      "Use a saved header block or a HAR containing an HTTPS HTML response. Only the last matching successful response is checked. Redact private data first.",
      "Host name",
      "portal.example.test",
    ],
    application: [
      "Application",
      "box",
      "Dependency inventory",
      "Review a package.json, npm lockfile (v2 or v3) or CycloneDX JSON for missing versions, unrestricted dependencies and missing integrity metadata.",
      "Application name",
      "My storefront",
    ],
    system: [
      "System",
      "laptop",
      "Local protection",
      "Read protection settings on the computer running CyBrew. Checks depend on the operating system. An unknown result means the setting could not be read.",
      "Computer label",
      "My workstation",
    ],
    network: [
      "Network",
      "network",
      "Firewall decisions",
      "Summarize allow and block actions in a text firewall log. No devices are contacted. Counts are based on action keywords in each line.",
      "Network label",
      "Office firewall",
    ],
  };
  let kind = "website";
  function scan() {
    const [name, icon, title, copy, label, example] = kinds[kind];
    return `<div class="scanTiles">${Object.entries(kinds)
      .map(
        ([k, [n, i, s]]) =>
          `<button class="panel" data-act="chooseCheck" data-val="${k}" aria-pressed="${k === kind}">${ic(i, 23)}<b>${n}</b><small>${s}</small></button>`,
      )
      .join("")}</div>
 <div class="split"><form class="panel pad" id="localCheck">${block(title, copy, icon)}
 ${destination()}
 <label>${label}<input name="asset" required maxlength="180" placeholder="${example}" ${kind === "system" ? 'value="This computer"' : ""}></label>
 ${kind !== "system" ? '<label>Local evidence · up to 10 MiB<input type="file" required name="file"></label>' : ""}
 <div class="formfoot">${submit("Run check", "radar")}</div></form>
 <div class="panel pad" id="checkResult" aria-live="polite">${block("Results", "A completed check saves the asset and review items to the selected workspace.", "clipboard-list")}
 <div class="radarArt">${ic("radar", 66)}</div>
 <p class="notice">For a full assessment, import the results of an authorized review and score confirmed findings.</p>${btn("Import report", "upload", "import")}</div></div>`;
  }
  clicks.chooseCheck = (k) => {
    kind = k;
    draw();
  };
  forms.localCheck = async ({ file, asset, ws }) => {
    const id = epoch,
      dest = $("#checkResult"),
      selectedKind = kind;
    if (file?.size > 10485760) throw Error("Choose a file up to 10 MiB.");
    dest.innerHTML = `<p>Reading ${kinds[kind][0].toLowerCase()} data…</p>`;
    try {
      const r = await api("check", file || new File([], "system"), ws, {
        "X-Check": selectedKind,
        "X-Asset": encodeURIComponent(asset),
      });
      if (id !== epoch) return;
      if (ws === app.data.workspace) app.data = await api("state");
      dest.innerHTML =
        block(
          "Check complete",
          `Saved to ${esc(ws)} · ${r.log.added} new items`,
          "circle-check",
        ) +
        stats(r.details.map((x) => [x.label, x.value])) +
        r.records
          .map(
            (f) =>
              `<p class="resultLine">${severity(f.severity)}${esc(f.title)}</p>`,
          )
          .join("") +
        `<div class="formfoot">${action("Open asset", "arrow-right", "openChecked", JSON.stringify([ws, r.asset]))}</div>`;
    } catch (e) {
      dest.textContent = e.message;
    }
  };
  clicks.openChecked = async (val) => {
    const [ws, a] = JSON.parse(val);
    app.data = await api("state", {}, ws);
    clicks.openAsset(a);
  };
  clicks.openAsset = (a) => {
    navigate("findings", { asset: a });
  };
  function malware() {
    return `<div class="split"><div><form id="malwareForm" class="panel pad">
 ${block("Local file scan", "Windows AMSI and ClamAV are used when available. CyBrew reads the bytes without opening or running the file.", "shield-check")}
 <label class="drop" id="sampleDrop">${ic("file-up", 34)}<b id="picked">Choose a file or drop it here</b><span>One file · up to 25 MiB</span><input required name="sample" type="file"></label>
 <p class="notice">A result with no detections does not establish that a file is safe. Your security provider may use its own cloud settings.</p>
 <div class="formfoot">${submit("Scan file", "scan-line")}</div></form><div id="verdict" aria-live="polite"></div></div>
 <div class="panel pad" id="vt">${vtPanel()}</div></div>`;
  }
  function vtPanel(sha = "") {
    return (
      block(
        "VirusTotal report",
        "Check a previously analyzed file by its SHA-256 digest.",
        "cloud",
      ) +
      `<div class="statusCard">${ic(app.data.vt ? "check" : "key-round")}${app.data.vt ? "API key configured" : "API key not configured"}</div>
 <p>Only the SHA-256 digest and your API key go to VirusTotal, and only when you choose Lookup. A digest can identify a private file.</p>
 ${!app.data.vt ? '<p class="notice">Use a key for one lookup after scanning, or set <code>CYBREW_VT_KEY</code> before launch. Check that your API plan permits this use.</p>' : ""}
 ${sha && !app.data.vt ? '<label>One-time API key<input id="vtKey" type="password" maxlength="256" autocomplete="off" placeholder="Not saved by CyBrew"></label>' : ""}
 ${
   sha
     ? `<div class="formfoot"><button class="btn" data-act="vt" data-val="${sha}" ${!app.data.vt ? "disabled" : ""}>${ic("search", 16)}Lookup on VirusTotal</button></div>
 <p class="notice"><a href="https://www.virustotal.com/gui/file/${sha}" target="_blank" rel="noopener noreferrer">Open VirusTotal in a new tab ↗</a> (shares hash)</p>`
     : '<div class="radarArt">' +
       ic("fingerprint", 64) +
       "</div><small>Scan a file first to enable lookup.</small>"
 }
 <div id="vtResult" aria-live="polite"></div>`
    );
  }
  let fileSeq = 0;
  function changeFile(file) {
    fileSeq++;
    $("#picked").textContent = file?.name || "Choose a file or drop it here";
    $("#verdict").replaceChildren();
    $("#vt").innerHTML = vtPanel();
  }
  forms.malwareForm = async ({ sample }) => {
    if (sample.size > 25 * 1024 * 1024 || !sample.size)
      throw Error("Choose a non-empty file up to 25 MiB.");
    const id = ++fileSeq,
      dest = $("#verdict");
    dest.innerHTML = "<p>Waiting for local scanner…</p>";
    $("#vt").innerHTML = vtPanel();
    try {
      const result = await api("malware", sample);
      if (id !== fileSeq || !dest.isConnected) return;
      dest.innerHTML = `<section class="panel pad"><h2 class="${result.verdict === "Detected" ? "Critical" : result.verdict === "No detection" ? "active" : "High"}">${esc(result.verdict)}</h2>
  <p>${esc(sample.name)} · ${sample.size.toLocaleString()} bytes</p>
  ${stats(result.engines.map((e) => [e.engine, e.status]))}
  ${result.verdict === "Unavailable" ? "<p>Install ClamAV with current signatures or enable an AMSI provider. No scan verdict is available.</p>" : ""}
  <small>SHA-256</small><pre>${result.sha256}</pre></section>`;
      $("#vt").innerHTML = vtPanel(result.sha256);
    } catch (e) {
      dest.textContent = e.message;
    }
  };
  clicks.vt = async (digest) => {
    const el = $("#vtResult"),
      button = $("[data-act=vt]");
    button.disabled = true;
    el.textContent = "Requesting report…";
    try {
      const field = $("#vtKey");
      const key = field?.value.trim() || "";
      if (field) field.value = "";
      const r = await api("virustotal", { sha256: digest, key });
      if (!r.found) {
        el.textContent =
          "No existing report for this hash. No file was submitted.";
        return;
      }
      el.innerHTML =
        stats(Object.entries(r.stats)) +
        `<p>Last analysis · ${r.date ? esc(new Date(r.date * 1000).toLocaleString()) : "Unknown"}</p>` +
        r.detections
          .map(
            (d) =>
              `<div class="resultLine"><b>${esc(d.engine)}</b>${esc(d.label)}</div>`,
          )
          .join("");
    } catch (e) {
      el.textContent = e.message;
    } finally {
      button.disabled = !app.data.vt && !$("#vtKey")?.value.trim();
    }
  };
  const metrics = {
    AV: ["Attack vector", "Network", "Adjacent", "Local", "Physical"],
    AC: ["Attack complexity", "Low", "High"],
    PR: ["Privileges required", "None", "Low", "High"],
    UI: ["User interaction", "None", "Required"],
    S: ["Scope", "Unchanged", "Changed"],
    C: ["Confidentiality", "None", "Low", "High"],
    I: ["Integrity", "None", "Low", "High"],
    A: ["Availability", "None", "Low", "High"],
  };
  function score() {
    const f = app.data.findings.find((f) => f.id === selected);
    const current = Object.fromEntries(
      (f?.vector || "").split("/").map((p) => p.split(":")),
    );
    return `<div class="split calculator"><form id="rating" class="panel pad">
 <label>Finding<select id="chosenFinding"><option value="">Calculate without saving</option>${app.data.findings.map((x) => `<option value="${x.id}" ${x.id === selected ? "selected" : ""}>${esc(x.asset + " · " + x.title + " #" + x.id)}</option>`).join("")}</select></label>
 <div class="metricFields">${Object.entries(metrics)
   .map(
     ([key, [label, ...vals]]) =>
       `<fieldset><legend>${label} <small>${key}</small></legend><div>${vals.map((v, i) => `<label><input type="radio" name="${key}" value="${v[0]}" ${current[key] ? (current[key] === v[0] ? "checked" : "") : i === 0 ? "checked" : ""}><span>${v}</span></label>`).join("")}</div></fieldset>`,
   )
   .join("")}</div>
 ${f ? `<div class="formfoot">${f.vector ? action("Restore source", "refresh-cw", "clearScore", f.id) : ""}${submit("Apply score")}</div>` : ""}
 </form><div class="panel pad"><h2>CVSS v3.1 · Base</h2><div id="base" aria-live="polite"></div>
 <p>A score of zero maps to Info in the findings list. Scores reflect the metrics you select. Validate each choice against the evidence.</p>
 ${f ? `<p>Current rating · ${severity(f.severity)} ${f.cvss || ""}</p>` : '<p class="notice">Choose a finding to save this rating.</p>'}
 <a href="https://www.first.org/cvss/v3.1/specification-document" target="_blank" rel="noopener noreferrer">FIRST scoring specification ↗</a></div></div>`;
  }
  const vector = () => {
    const fields = new FormData($("#rating"));
    return (
      "CVSS:3.1/" +
      Object.keys(metrics)
        .map((k) => k + ":" + fields.get(k))
        .join("/")
    );
  };
  async function compute() {
    const id = ++scoreSeq,
      dest = $("#base"),
      r = await api("score", { vector: vector() });
    if (id !== scoreSeq) return;
    dest.innerHTML = `<div class="baseScore ${r.rating}"><strong>${r.score.toFixed(1)}</strong>${r.rating}</div><pre>${esc(r.vector)}</pre>`;
  }
  clicks.scoreFor = (id) => {
    selected = id;
    navigate("score");
  };
  async function applyScore(id, v) {
    await api("rate", { id, vector: v });
    app.data = await api("state");
    draw();
    detail(id);
  }
  forms.rating = () => (selected ? applyScore(selected, vector()) : compute());
  clicks.clearScore = (id) => applyScore(id, "");

  let exercise = "roles", labMode = "practice", reviewId = "";
  const symbols = {roles:"key-round", tenants:"layers", logs:"file-text", release:"box"};
  function vapt() {
    const cases = app.data.exercises;
    const done = cases.filter(c => c.completed).length;
    return `<div class="labMenu">
      <button data-act="labMode" data-val="practice" aria-pressed="${labMode === "practice"}">${ic("book-open")}Practice · ${done}/${cases.length}</button>
      <button data-act="labMode" data-val="compare" aria-pressed="${labMode === "compare"}">${ic("layers")}Compare report</button>
      <button data-act="labMode" data-val="review" aria-pressed="${labMode === "review"}">${ic("shield-check")}Retest findings</button>
      <button data-act="nav" data-val="plan">${ic("list-checks")}Assessment plan</button>
    </div>${labMode === "compare" ? comparison() : labMode === "review" ? retests() : practice(cases)}`;
  }
  function practice(cases) {
    const c = cases.find(item => item.id === exercise);
    return `<div class="scanTiles labTiles">${cases.map(item =>
      `<button class="panel" data-act="exercise" data-val="${item.id}" aria-pressed="${c === item}">
        ${ic(item.completed ? "circle-check" : symbols[item.id],24)}
        <b>${esc(item.title)}</b><small>${item.completed ? "Completed" : item.rows.length + " decisions"}</small>
      </button>`).join("")}</div>
      <div class="split labSplit"><form class="panel pad" id="labForm">
      ${block("Decision matrix","Choose whether the policy allows each fictional example.", "clipboard-list")}
      ${c.rows.map((row,i) => `<fieldset class="labRow"><legend>${esc(row)}</legend>
        ${["Allow","Deny"].map(v => `<label><input required type="radio" name="answer${i}" value="${v}"><span>${v}</span></label>`).join("")}
      </fieldset>`).join("")}
      <div class="formfoot">${submit("Check decisions","shield-check")}</div></form>
      <div class="panel pad policy">${block(esc(c.title),"Fictional policy · Offline",symbols[c.id])}
      <p>${esc(c.policy)}</p>
      <div id="labFeedback" aria-live="polite"></div></div></div>`;
  }
  clicks.labMode = mode => {
    labMode = mode;
    draw();
  };
  clicks.exercise = id => {
    exercise = id;
    labMode = "practice";
    draw();
  };
  forms.labForm = async (values, form) => {
    const c = app.data.exercises.find(item => item.id === exercise);
    const answers = c.rows.map((_,i) => values["answer" + i] === "Allow");
    const result = await api("lab", {exercise, answers});
    if (result.passed) c.completed = true;
    if (!form.isConnected) return;
    if (result.passed) {
      draw();
      answers.forEach((v,i) => {
        $("#labForm").elements["answer" + i].value = v ? "Allow" : "Deny";
      });
    }
    const next = app.data.exercises.find(item => !item.completed);
    document.querySelectorAll(".labRow").forEach((row,i) => {
      const r = result.results[i];
      row.querySelector(".labReason")?.remove();
      row.insertAdjacentHTML("beforeend", `<p class="labReason ${r.correct ? "right" : "wrong"}">${r.correct ? "Correct" : r.expected ? "Allow" : "Deny"} · ${esc(r.reason)}</p>`);
    });
    $("#labFeedback").innerHTML = `<h2>${result.correct} of ${answers.length} correct</h2><p>${result.passed ? next ? "Exercise complete." : "All exercises complete." : "Review the explanations and try again."}</p>${result.passed && next ? action("Next exercise","arrow-right","exercise",next.id) : ""}`;
  };
  clicks.retestFor = id => {
    reviewId = id;
    labMode = "review";
    navigate("vapt");
  };
  function comparison() {
    return `<div class="split"><form class="panel pad" id="compareForm">
      ${block("Follow-up report","Compare a saved scanner report against findings from the same source in this workspace. No data will be imported.","layers")}
      <label>Saved report · up to 10 MiB<input name="file" type="file" required></label>
      <div class="formfoot">${submit("Compare report","layers")}</div></form>
      <div class="panel pad" id="comparison" aria-live="polite">
      ${block("Review changes","Matches use the asset, rule and location. A missing result alone cannot verify a fix.","clipboard-list")}</div></div>`;
  }
  forms.compareForm = async ({file}, form) => {
    if (file.size > 10 * 1024 * 1024) throw Error("Report exceeds 10 MiB.");
    const dest = $("#comparison");
    dest.replaceChildren();
    const {source, groups} = await api("compare",file);
    if (!form.isConnected) return;
    dest.innerHTML = `<h2>${esc(source)} · Comparison</h2>
      ${stats(Object.entries(groups).map(([label,items]) => [label,items.length]))}
      <p>Not observed means the asset was included but the finding was absent. Outside report means the asset was absent. Confirm coverage before recording a fix.</p>
      ${Object.entries(groups).filter(([,items]) => items.length).map(([label,items]) =>
        `<details><summary>${label} · ${items.length}</summary>
        ${items.slice(0,50).map(f => `<div class="resultLine"><b>${esc(f.title)}</b><p>${esc(f.asset)} · ${esc(f.location)} · ${esc(f.severity)}</p>
        ${f.status ? action(esc(f.status) + " · Retest","shield-check","retestFor",f.id) : ""}</div>`).join("")}
        ${items.length > 50 ? "<p>Showing 50 entries. Use the CLI for the full list.</p>" : ""}</details>`).join("")}
      ${btn("Import report","upload","import")}`;
  };
  function retests() {
    const rows = app.data.findings;
    if (!rows.length) return empty("No findings yet", "Import a report into this workspace to start a review.", btn("Import report","upload","import"));
    const f = rows.find(item => item.id === reviewId) || rows[0];
    const history = f.retests || [];
    return `<div class="split"><form class="panel pad" id="retestForm">
      ${block("Record a retest","Use a redacted reference to evidence you have already reviewed.","shield-check")}
      <label>Finding<select id="reviewFinding" name="finding">${rows.map(item => `<option value="${item.id}" ${item === f ? "selected" : ""}>${esc(item.asset + " · " + item.title + " #" + item.id)}</option>`).join("")}</select></label>
      <p>${severity(f.severity)} · ${esc(f.status)} · ${esc(f.source)}</p>
      <p>${esc(f.advice || "Review the original report for remediation guidance.")}</p>
      <label>Outcome<select name="outcome" required><option value="">Choose an outcome</option>
      <option value="fixed">Fixed · Mark resolved</option><option value="persists">Persists · Mark open</option>
      <option value="inconclusive">Inconclusive · Keep current status</option></select></label>
      <label>Evidence or reference<textarea required name="evidence" maxlength="1200" rows="4" placeholder="Review date, build, evidence ID and observed result"></textarea></label>
      <p class="notice">Entries are retained in HTML and JSON reports. Omit secrets and personal information.</p>
      <div class="formfoot">${submit("Record retest")}</div></form>
      <div class="panel pad">${block("Retest history",esc(f.asset) + " · #" + f.id,"history")}
      ${history.slice().reverse().map(r => `<article class="resultLine"><b>${esc(r.outcome)} · ${esc(r.previous)} → ${esc(r.status)}</b><p>${esc(r.evidence)}</p><small>${time(r.time)}</small></article>`).join("") || "<p>No retests recorded for this finding.</p>"}
      <div class="formfoot">${action("Rate with CVSS","gauge","scoreFor",f.id)}${action("Reports","file-text","nav","reports")}</div></div></div>`;
  }
  forms.retestForm = async (values, form) => {
    const status = app.data.findings.find(f => f.id === values.finding).status;
    await api("retest",{id: values.finding, evidence: values.evidence, outcome: values.outcome, status});
    if (!form.isConnected) return;
    const fresh = await api("state");
    if (!form.isConnected) return;
    app.data = fresh;
    reviewId = values.finding;
    draw();
    toast("Retest recorded");
  };

  function plan() {
    const p = app.data.plan.body || {
      title: "",
      owner: "",
      scope: "",
      notes: "",
      done: [],
    };
    return `<form id="planForm" class="split">
 <div class="panel pad">${block("Assessment brief", "Document the agreed boundaries before reviewing the supplied evidence.", "book-open-check")}
 <label>Engagement<input name="title" required maxlength="120" value="${esc(p.title)}" placeholder="Quarterly application review"></label>
 <label>Owner and approver<input name="owner" maxlength="120" value="${esc(p.owner)}"></label>
 <label>Scope, exclusions and dates<textarea name="scope" maxlength="2400" rows="4">${esc(p.scope)}</textarea></label>
 <label>Evidence, findings and retest notes<textarea name="notes" maxlength="4000" rows="6" placeholder="Record evidence references and the review outcome.">${esc(p.notes)}</textarea></label></div>
 <div class="panel pad"><h2>VAPT review checklist</h2>
 <p id="progress"></p><progress max="8" value="0"></progress>
 ${app.data.steps.map((s, i) => `<label class="checkLine"><input type="checkbox" name="step${i}" ${p.done[i] ? "checked" : ""}>${esc(s)}</label>`).join("")}
 <div class="formfoot">${action("Export draft", "download", "planExport")}${submit("Save plan")}</div></div></form>`;
  }
  function getPlan() {
    const values = Object.fromEntries(new FormData($("#planForm")));
    return {
      title: values.title,
      owner: values.owner,
      scope: values.scope,
      notes: values.notes,
      done: app.data.steps.map((s, i) => !!values["step" + i]),
    };
  }
  function progress() {
    const n = getPlan().done.filter(Boolean).length;
    $("#progress").textContent = n + " of 8 steps complete";
    $("progress").value = n;
  }
  forms.planForm = async () => {
    await saveDoc("plan", getPlan());
    toast("Assessment plan saved");
  };
  clicks.planExport = () =>
    download(
      { ...getPlan(), steps: app.data.steps, workspace: app.data.workspace },
      "CyBrew-assessment",
    );

  const states = ["Planned", "Reviewing", "Verified"];
  const initial = [
    ["root", "", "Research question"],
    ["scope", "root", "Scope & permission"],
    ["sources", "root", "Public sources"],
    ["facts", "root", "Evidence review"],
    ["notes", "root", "Conclusions"],
    ["records", "sources", "Official records"],
    ["press", "sources", "Published reports"],
    ["quality", "facts", "Source confidence"],
    ["gaps", "facts", "Open questions"],
  ].map(([id, parent, title]) => ({
    id,
    parent,
    title,
    note: "",
    state: "Planned",
  }));
  const nodes = () => app.data.mindmap.body || initial;
  function treeNode(id) {
    const list = nodes(),
      item = list.find((n) => n.id === id),
      children = list.filter((n) => n.parent === id);
    return `<div class="branch"><button class="thought ${item.state}" data-act="editNode" data-val="${id}" title="${esc(item.note || item.title)}">
 <small><i></i>${item.state}</small>${esc(item.title)}</button>
 ${children.length ? `<div class="leaves">${children.map((c) => treeNode(c.id)).join("")}</div>` : ""}</div>`;
  }
  function mindmap() {
    return `<div class="mapTools">${btn("Add branch", "plus", "newNode", "primary", "root")}${btn("Export JSON", "download", "treeExport")}${btn("Import JSON", "file-up", "treeImport")}
 <span class="spacer"></span>${action("", "zoom-out", "zoom", "-1", "icon-btn")}<span id="scale">${zoom}%</span>${action("", "zoom-in", "zoom", "1", "icon-btn")}</div>
 <div class="mindGrid panel"><div id="canvas" class="z${zoom}">${treeNode("root")}</div></div>
 <p class="notice">${app.data.mindmap.body ? "Saved in this workspace." : "Starter map. Save a node to personalize it."} Select a node to add a branch, change its parent or record a source. Scroll to explore.</p>`;
  }
  function nodeDialog(id, parent) {
    const n = nodes().find((x) => x.id === id) || {
      id: "",
      title: "",
      parent,
      note: "",
      state: "Planned",
    };
    dialog(
      id ? "Edit node" : "Add branch",
      `<form id="nodeForm" data-id="${id}">
 <label>Title<input name="title" value="${esc(n.title)}" required maxlength="90" autofocus></label>
 ${
   id !== "root"
     ? `<label>Parent<select name="parent">${nodes()
         .filter((x) => x.id !== id)
         .map(
           (x) =>
             `<option value="${x.id}" ${x.id === n.parent ? "selected" : ""}>${esc(x.title)}</option>`,
         )
         .join("")}</select></label>`
     : ""
 }
 <label>State<select name="state">${options(states, n.state)}</select></label>
 <label>Source and notes<textarea rows="4" name="note" maxlength="800">${esc(n.note)}</textarea></label>
 <div class="formfoot">${id && id !== "root" && !nodes().some((x) => x.parent === id) ? action("Delete", "trash-2", "removeNode", id, "link") : ""}
 ${id ? action("Add child", "plus", "newNode", id) : ""}${submit("Save node")}</div></form>`,
    );
  }
  async function saveMap(list, id) {
    await saveDoc("mindmap", list);
    modal.close();
    const grid = $(".mindGrid");
    if (!grid) return;
    $("#canvas").innerHTML = treeNode("root");
    $(".notice", grid.parentNode).textContent =
      "Saved in this workspace. Select any node to edit or add branches.";
    const node = $(`.thought[data-val="${id}"]`);
    node?.scrollIntoView({ block: "nearest", inline: "nearest" });
    toast("Mind map saved");
  }
  forms.nodeForm = async (values, form) => {
    const id = form.dataset.id || crypto.randomUUID().replaceAll("-", "");
    const n = { id, parent: "", ...values };
    const next = form.dataset.id
      ? nodes().map((x) => (x.id === id ? n : x))
      : [...nodes(), n];
    await saveMap(next, id);
  };
  clicks.newNode = (parent) => nodeDialog("", parent);
  clicks.editNode = (id) => nodeDialog(id);
  clicks.removeNode = (id) => {
    const n = nodes().find((x) => x.id === id);
    if (confirm("Remove this leaf and its note?"))
      return saveMap(
        nodes().filter((x) => x.id !== id),
        n.parent,
      );
  };
  clicks.treeExport = () => download(nodes(), "CyBrew-mind-map");
  clicks.treeImport = () =>
    dialog(
      "Import a mind map",
      `<form id="importTree"><p>This replaces the current map. Export it first to keep a copy.</p><label>CyBrew JSON<input type="file" name="tree" accept=".json" required></label><div class="formfoot">${submit("Replace map", "file-up")}</div></form>`,
    );
  forms.importTree = async ({ tree }) => {
    if (tree.size > 512 * 1024) throw Error("Choose a map up to 512 KiB.");
    await saveMap(JSON.parse(await tree.text()), "root");
  };
  clicks.zoom = (val) => {
    zoom = Math.min(125, Math.max(50, zoom + Number(val) * 25));
    $("#scale").textContent = zoom + "%";
    $("#canvas").className = "z" + zoom;
  };

  let eventFilters = {},
    feedSeq = 0,
    events = [],
    delayed;
  function siem() {
    if (app.data.demo)
      return `<div class="panel">${empty("Connect an agent to your workspace", "Live logs stay separate from the fictional Atlas Lab.", btn("Open My workspace", "arrow-right", "personal", "primary"))}</div>`;
    return `<div class="panel pad agentPanel">
 <div class="panelHead"><div><h2>Agent connections</h2><p id="since">Waiting for the local collector…</p></div><div class="row">${action("Setup", "book-open", "setup")}${action("Enroll agent", "plus", "enroll", "", "btn primary")}</div></div>
 <div id="agentList"></div><div id="totals"></div></div>
 <div class="filters eventFilters"><input id="eventQuery" type="search" placeholder="Search events" aria-label="Search events" value="${esc(eventFilters.query)}">
 <select id="eventLevel" aria-label="Event severity"><option value="">All severities</option>${options(app.data.levels, eventFilters.level)}</select>
 <select id="eventAgent" aria-label="Agent"><option value="">All agents</option></select>
 <label class="checkLine"><input id="eventPending" type="checkbox" ${eventFilters.pending ? "checked" : ""}>Unreviewed</label>
 ${action("Export page", "download", "exportEvents")}</div>
 <div id="events" class="panel"></div>`;
  }
  clicks.personal = async () => {
    app.data = await api("state", {}, app.data.default);
    navigate("siem");
  };
  function setupText() {
    return `<p>Use this device's GUI process as the local collector. Set <code>CYBREW_AGENT_TOKEN</code> privately on the agent, then run one command from a source checkout.</p><pre>python -m cybrew agent ${location.origin} --file examples/events.jsonl
python -m cybrew agent ${location.origin} --system --follow</pre>
 <p>The second command forwards recent local system logs every 30 seconds while it runs. Review permissions and data sensitivity first. Stop with Ctrl+C.</p><p>Remote hosts need a separate HTTPS collector. <a target="_blank" rel="noopener noreferrer" href="https://github.com/ShehwarNadeem/CyBrew/blob/main/docs/SIEM.md">Read the agent guide ↗</a></p>`;
  }
  clicks.setup = () => dialog("Connect an agent", setupText(), true);
  clicks.enroll = () =>
    dialog(
      "Enroll an agent",
      `<form id="enrollForm"><p>Issue a write-only event token for ${esc(app.data.workspace)}. Use a separate name for each device.</p><label>Device name<input name="name" maxlength="48" required autofocus></label><div class="formfoot">${submit("Create token", "key-round")}</div></form>`,
    );
  forms.enrollForm = async (values) => {
    const key = await api("enroll", values);
    dialog(
      "Agent token",
      `<p>Save this token securely. It is shown only once.</p><pre id="secret">${esc(key.token)}</pre>${action("Copy token", "copy", "copyToken")}${setupText()}`,
      true,
    );
    await loadFeed();
  };
  modal.addEventListener("close", () => {
    if (!modal.open) modal.replaceChildren();
  });
  clicks.copyToken = async () => {
    await navigator.clipboard.writeText($("#secret").textContent);
    $("[data-act=copyToken]").textContent = "Copied";
  };
  clicks.revoke = async (agent) => {
    if (
      !confirm(
        "Stop accepting events for this agent? Its existing events will remain.",
      )
    )
      return;
    await api("revoke", { agent });
    await loadFeed();
  };
  async function loadFeed() {
    if (app.page !== "siem" || app.data.demo) return;
    const id = ++feedSeq,
      view = epoch;
    const r = await api("events", eventFilters);
    if (id !== feedSeq || view !== epoch) return;
    events = r.events;
    $("#since").textContent =
      "Refreshed " +
      new Date().toLocaleTimeString() +
      " · Polling every 10 seconds";
    $("#agentList").innerHTML = r.agents
      .map(
        (a) =>
          `<div class="agentLine">${ic("monitor", 18)}<b>${esc(a.name)}</b><small>${a.revoked ? "Revoked" : a.last_seen ? "Last delivery · " + time(a.last_seen) : "Awaiting first event"}</small>${!a.revoked ? action("Revoke", "unplug", "revoke", a.id, "link") : ""}</div>`,
      )
      .join("");
    $("#totals").innerHTML =
      stats([
        ["Enrolled", r.agents.filter((a) => !a.revoked).length],
        ["Retained events", r.total],
        ["Unreviewed high or critical", r.alerts],
      ]) +
      r.bursts
        .map(
          (x) =>
            `<div class="statusCard">${ic("triangle-alert")}${esc(x.name)} · ${esc(x.source)} · ${x.n} unreviewed high or critical events received in 10 minutes.</div>`,
        )
        .join("");
    $("#eventAgent").innerHTML =
      '<option value="">All agents</option>' +
      r.agents
        .map(
          (a) =>
            `<option value="${a.id}" ${eventFilters.agent === a.id ? "selected" : ""}>${esc(a.name)}</option>`,
        )
        .join("");
    $("#events").innerHTML =
      (events.length
        ? `<div class="scroll"><table><thead><tr><th>Severity</th><th>Agent</th><th>Event</th><th>Occurred</th><th>Review</th></tr></thead><tbody>${events.map((e) => `<tr data-act="event" data-val="${e.id}"><td>${severity(e.severity)}</td><td>${esc(e.name)}</td><td><button class="title">${esc(e.message)}</button><small class="block">${esc(e.source)}</small></td><td>${time(e.occurred)}</td><td>${e.acknowledged ? "Reviewed" : "New"}</td></tr>`).join("")}</tbody></table></div>`
        : empty(
            "No matching events",
            "Enroll a device, forward a log or adjust your filters.",
          )) +
      `<div class="paging">${eventFilters.before ? action("Latest", "refresh-cw", "latest") : ""}${r.more ? action("Older events", "chevron-right", "older") : ""}</div>`;
  }
  clicks.older = () => {
    eventFilters.before = events.at(-1).id;
    return loadFeed();
  };
  clicks.latest = () => {
    eventFilters.before = 0;
    return loadFeed();
  };
  clicks.exportEvents = () => download(events, "CyBrew-events");
  clicks.event = (id) => {
    const e = events.find((x) => x.id === Number(id));
    dialog(
      "Event review",
      `${severity(e.severity)}<p>${esc(e.name)} · ${esc(e.source)}</p><pre>${esc(e.message)}</pre>
 <p>Occurred ${time(e.occurred)}<br>Received ${time(e.received)}</p><p>Promoting copies the event summary into workspace reports.</p>
 <div class="formfoot">${e.acknowledged ? "" : action("Acknowledge", "check", "ack", id)}${action("Create finding", "flag", "promote", id, "btn primary")}</div>`,
    );
  };
  async function triage(id, promote) {
    await api("triage", { id: Number(id), promote });
    app.data = await api("state");
    modal.close();
    draw();
    toast(promote ? "Event saved to findings" : "Event reviewed");
  }
  clicks.ack = (id) => triage(id, false);
  clicks.promote = (id) => triage(id, true);
  function afterDraw() {
    const nav = $(".navMain"),
      current = $(".navMain [aria-current]");
    if (
      current &&
      current.offsetTop + current.offsetHeight >
        nav.offsetTop + nav.clientHeight
    )
      nav.scrollTop =
        current.offsetTop -
        nav.offsetTop -
        nav.clientHeight +
        current.offsetHeight +
        8;
    if (app.page === "plan") progress();
    if (app.page === "score") compute().catch(fail);
    if (app.page === "siem" && !app.data.demo) {
      loadFeed().catch(fail);
      watcher = setInterval(() => {
        if (!document.hidden && !modal.open) loadFeed().catch(fail);
      }, 10000);
    }
    if (app.page === "malware") {
      const zone = $("#sampleDrop");
      zone.ondragover = (e) => e.preventDefault();
      zone.ondrop = (e) => {
        e.preventDefault();
        if (e.dataTransfer.files.length !== 1)
          return fail(Error("Select one file."));
        $("input", zone).files = e.dataTransfer.files;
        changeFile(e.dataTransfer.files[0]);
      };
    }
  }
  function onInput(el) {
    if (el.id === "reviewFinding") {
      reviewId = el.value;
      draw();
    }
    if (el.closest("#labForm")) {
      $("#labFeedback").replaceChildren();
      for (const note of document.querySelectorAll(".labReason")) note.remove();
    }
    if (el.id === "vtKey") $("[data-act=vt]").disabled = !el.value.trim();
    if (el.id === "chosenFinding") {
      selected = el.value;
      draw();
    }
    if (el.closest("#rating") && el.type === "radio") compute().catch(fail);
    if (el.closest("#planForm")) progress();
    if (el.name === "sample") changeFile(el.files?.[0]);
    if (el.closest(".eventFilters")) {
      eventFilters = {
        query: $("#eventQuery").value,
        level: $("#eventLevel").value,
        agent: $("#eventAgent").value,
        pending: $("#eventPending").checked,
      };
      clearTimeout(delayed);
      delayed = setTimeout(() => loadFeed().catch(fail), 200);
    }
  }
  return {
    pages: { vapt, scan, malware, siem, score, plan, mindmap },
    clicks,
    forms,
    prepare,
    afterDraw,
    onInput,
    captions,
    themeButton,
  };
}
