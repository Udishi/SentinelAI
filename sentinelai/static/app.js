/* Dashboard logic. Data is written with textContent only (never innerHTML). */
"use strict";

const REFRESH_MS = 3000;
const LEVELS = ["low", "medium", "high", "critical"];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

// Only known level names become CSS classes, so data can't inject class names.
function levelBadge(level) {
  const safe = LEVELS.includes(level) ? level : "unknown";
  return el("span", "badge badge-" + safe, safe);
}

async function getJSON(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (response.status === 401) window.location.assign("/login");
  if (!response.ok) {
    throw new Error("HTTP " + response.status + " from " + url);
  }
  return response.json();
}

function setStatus(message, isError) {
  const status = document.getElementById("status");
  status.textContent = message;
  status.className = "status" + (isError ? " error" : "");
}

function renderCards(summary) {
  const container = document.getElementById("cards");
  container.replaceChildren();
  const cards = [
    ["Recent alerts", summary.alert_total, ""],
    ["Critical risk", summary.by_risk_level.critical, "critical"],
    ["High risk", summary.by_risk_level.high, "high"],
    ["Open incidents", summary.open_incidents, ""],
  ];
  for (const [label, value, level] of cards) {
    const card = el("div", "card" + (level ? " card-" + level : ""));
    const number = el("div", "card-value", value);
    countUp(number, value);
    card.append(number, el("div", "card-label", label));
    container.append(card);
  }
}

function countUp(node, target) {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const start = performance.now();
  function step(now) {
    const done = Math.max(0, Math.min(1, (now - start) / 700));
    node.textContent = String(Math.round(target * done));
    if (done < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function svg(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text) node.textContent = text;
  return node;
}

// One blip per source: its worst alert. Higher score means nearer the centre.
function renderRadar(alerts) {
  const worst = new Map();
  for (const a of alerts) {
    const key = a.event.src_ip || a.event.user;
    const score = Number(a.triage.risk_score) || 0;
    if (key && (!worst.has(key) || score > worst.get(key).triage.risk_score)) worst.set(key, a);
  }
  const sources = [...worst].sort((x, y) => y[1].triage.risk_score - x[1].triage.risk_score).slice(0, 12);
  const blips = document.getElementById("blips");
  blips.replaceChildren();
  for (const [key, a] of sources) {
    let angle = 0;
    for (const c of key) angle = (angle * 31 + c.charCodeAt(0)) % 360;
    const radius = 150 - Math.min(100, a.triage.risk_score) * 1.2;
    const x = 170 + radius * Math.cos((angle * Math.PI) / 180);
    const y = 170 + radius * Math.sin((angle * Math.PI) / 180);
    const level = LEVELS.includes(a.triage.risk_level) ? a.triage.risk_level : "low";
    const dot = svg("circle", { cx: x, cy: y, r: 8, class: "blip blip-" + level, tabindex: 0 });
    dot.addEventListener("click", () => openAlert(a));
    dot.addEventListener("keydown", (e) => { if (e.key === "Enter") openAlert(a); });
    blips.append(dot, svg("text", { x: x, y: y - 15 }, key.slice(0, 20)));
  }
  const top = sources[0];
  const level = top ? top[1].triage.risk_level : "";
  document.getElementById("hero").dataset.level = level;
  const titles = { critical: "Critical risk detected", high: "High risk detected", medium: "Worth a look", low: "All quiet" };
  document.getElementById("headline").textContent = titles[level] || "Waiting for events";
  document.getElementById("subline").textContent = top
    ? top[0] + " has the highest score: " + top[1].triage.risk_score + " out of 100. Click a blip to inspect it."
    : "Run python demo.py to send a test attack.";
}

function renderBars(byRisk) {
  const container = document.getElementById("risk-bars");
  container.replaceChildren();
  const max = Math.max(1, ...LEVELS.map((l) => byRisk[l] || 0));
  for (const level of LEVELS) {
    const count = byRisk[level] || 0;
    const row = el("div", "bar-row");
    row.append(levelBadge(level), el("span", "bar-count", count));
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill bar-" + level);
    fill.style.width = Math.round((count / max) * 100) + "%";
    track.append(fill);
    row.append(track);
    container.append(row);
  }
}

function renderRows(tbodyId, rows, columns, onOpen) {
  const tbody = document.getElementById(tbodyId);
  tbody.replaceChildren();
  if (!rows.length) {
    const tr = el("tr");
    const cell = el("td", "empty", "No data yet");
    cell.colSpan = columns.length;
    tr.append(cell);
    tbody.append(tr);
    return;
  }
  for (const row of rows) {
    const tr = el("tr");
    for (const column of columns) {
      const value = column.get(row);
      const td = el("td");
      if (value instanceof Node) {
        td.append(value);
      } else {
        td.textContent = value === null || value === undefined ? "-" : String(value);
      }
      tr.append(td);
    }
    if (onOpen) {
      tr.tabIndex = 0;
      tr.addEventListener("click", () => onOpen(row));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") onOpen(row); });
    }
    tbody.append(tr);
  }
}

let allAlerts = [];
let lastData = "";

function openAlert(alert) {
  const dialog = document.getElementById("detail");
  dialog.querySelector("h2").textContent = "Alert " + alert.id + ": " + alert.title;
  dialog.querySelector("pre").textContent = JSON.stringify({ event: alert.event, analysis: alert.triage }, null, 2);
  dialog.dataset.id = alert.id;
  document.getElementById("explanation").textContent = "";
  dialog.showModal();
  showEvidence(alert.id);
}

function showAlerts() {
  const query = document.getElementById("search").value.toLowerCase();
  const rows = allAlerts.filter((a) => JSON.stringify([a.title, a.event.src_ip, a.event.user, a.triage.risk_level, a.triage.mitre]).toLowerCase().includes(query));
  renderRows("alerts-body", rows, ALERT_COLUMNS, openAlert);
}
document.getElementById("search").addEventListener("input", showAlerts);

const TOP_RISK_COLUMNS = [
  { get: (r) => r.id },
  { get: (r) => r.title },
  { get: (r) => r.entity },
  { get: (r) => levelBadge(r.risk_level) },
  { get: (r) => r.risk_score },
];

const ALERT_COLUMNS = [
  { get: (a) => a.id },
  { get: (a) => levelBadge(a.severity) },
  { get: (a) => a.title },
  { get: (a) => a.event.src_ip || a.event.user || "-" },
  { get: (a) => levelBadge(a.triage.risk_level || "low") },
  { get: (a) => (a.triage.mitre ? a.triage.mitre.id + " " + a.triage.mitre.name : "-") },
  { get: (a) => ((a.event.raw || {}).threat_intel || []).map((m) => m.category).join(", ") || "-" },
  { get: (a) => a.created_at },
];

const INCIDENT_COLUMNS = [
  { get: (i) => i.id },
  { get: (i) => i.title },
  { get: (i) => i.status },
  { get: (i) => levelBadge(i.severity) },
  { get: (i) => i.assignee },
  { get: (i) => i.alert_count },
  { get: (i) => i.updated_at },
];

async function refresh() {
  try {
    const [summary, alerts, incidents] = await Promise.all([
      getJSON("/api/summary"),
      getJSON("/api/alerts?limit=50"),
      getJSON("/api/incidents?limit=50"),
    ]);
    setStatus("Updated " + new Date().toLocaleTimeString(), false);
    const data = JSON.stringify([summary, alerts, incidents]);
    if (data === lastData) return; // unchanged: do not replay animations
    lastData = data;
    renderCards(summary);
    renderBars(summary.by_risk_level);
    renderRows("top-risks", summary.top_risks, TOP_RISK_COLUMNS);
    allAlerts = alerts.alerts;
    showAlerts();
    renderRadar(allAlerts);
    renderRows("incidents-body", incidents.incidents, INCIDENT_COLUMNS, (i) => openCase(i.id));
    renderAttack();
    setStatus("Updated " + new Date().toLocaleTimeString(), false);
  } catch (err) {
    setStatus("Could not refresh: " + err.message, true);
  }
}

refresh();
setInterval(refresh, REFRESH_MS);

const lastScores = new Map();

function showScan(result) {
  const box = document.getElementById("scan-result");
  const before = lastScores.get(result.host);
  lastScores.set(result.host, result.score);
  const e = result.encryption;
  box.replaceChildren(
    el("div", "grade grade-" + result.grade, result.grade),
    el("h2", "", result.host + ": " + result.score + " out of 100" + (before === undefined ? "" : " (was " + before + ")")),
    el("p", "", e.protocol ? "Encrypted with " + e.protocol + ", " + e.cipher + ". Certificate valid for " + e.days_left + " more days." : "No trusted encryption.")
  );
  const lines = ["SentinelAI scan of " + result.host + ": grade " + result.grade];
  for (const f of result.findings) {
    const item = el("details");
    const title = el("summary", "", f.title + " ");
    title.append(levelBadge(f.level));
    item.append(title, el("p", "", f.why), el("pre", "", "Fix: " + f.fix));
    box.append(item);
    lines.push("[" + f.level + "] " + f.title + " | Fix: " + f.fix);
  }
  if (!result.findings.length) box.append(el("p", "", "No problems found by these checks."));
  const link = el("a", "", "Download report");
  link.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/plain" }));
  link.download = result.host + "-scan.txt";
  box.append(link);
}

document.getElementById("scan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const box = document.getElementById("scan-result");
  const button = event.target.querySelector("button");
  button.disabled = true;
  box.replaceChildren(el("p", "", "Scanning..."));
  try {
    const response = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: document.getElementById("scan-url").value }) });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    showScan(result);
  } catch (err) {
    box.replaceChildren(el("p", "", "Scan failed: " + err.message));
  }
  button.disabled = false;
});

async function showML() {
  try {
    const data = await getJSON("/api/ml");
    renderRows("ml-body", data.sources, [
      { get: (s) => s.ip },
      { get: (s) => s.score },
      { get: (s) => (s.unusual ? "Unusual" : "Normal") },
      { get: (s) => s.reasons.join("; ") || "-" },
    ]);
  } catch (err) {
    setStatus("Could not load ML results: " + err.message, true);
  }
}
showML();
setInterval(showML, REFRESH_MS);

document.getElementById("explain-btn").addEventListener("click", async () => {
  const out = document.getElementById("explanation");
  out.textContent = "Working...";
  try {
    const r = await getJSON("/api/explain?id=" + Number(document.getElementById("detail").dataset.id));
    const source = r.mode === "template" ? "Offline template, not AI" : "AI generated by " + r.mode;
    out.textContent = r.summary + " (" + source + ". Check it against the evidence.)";
  } catch (err) {
    out.textContent = "Could not explain: " + err.message;
  }
});

function showTab() {
  const tabs = [...document.querySelectorAll(".tab")];
  const wanted = tabs.some((t) => t.dataset.tab === location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  for (const t of tabs) t.hidden = t.dataset.tab !== wanted;
  for (const a of document.querySelectorAll(".nav a")) a.classList.toggle("active", a.hash === "#" + wanted);
}
window.addEventListener("hashchange", showTab);
showTab();

function renderAttack() {
  const techniques = [["T1110", "Brute force"], ["T1003", "Credential dumping"], ["T1059.001", "PowerShell"],
    ["T1003.008", "Shadow file access"], ["T1098", "Account manipulation"]];
  document.getElementById("attack").replaceChildren(...techniques.map(([id, name]) => {
    const count = allAlerts.filter((a) => a.triage.mitre && a.triage.mitre.id === id).length;
    const tile = el("div", "tile" + (count ? " hit" : ""));
    tile.append(el("strong", "", count), el("span", "", name + " (" + id + ")"));
    return tile;
  }));
}

function toast(message) {
  const box = el("div", "toast", message);
  box.setAttribute("role", "status");
  document.body.append(box);
  setTimeout(() => box.remove(), 4000);
}

async function post(url, body) {
  const response = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

document.getElementById("simulate").addEventListener("click", async (event) => {
  event.target.disabled = true;
  try {
    const r = await post("/api/simulate", {});
    await refresh();
    toast("Simulated attack: " + r.events + " events raised " + r.alerts + " alerts");
  } catch (err) {
    toast("Simulation failed: " + err.message);
  }
  event.target.disabled = false;
});

const NEXT = { open: ["investigating", "closed"], investigating: ["contained", "resolved"],
  contained: ["investigating", "resolved"], resolved: ["open", "closed"], closed: [] };

async function openCase(id) {
  try {
    const report = await getJSON("/api/incidents/" + id + "/report");
    const status = report.incident.status;
    const act = async (action, value) => {
      try {
        await post("/api/respond", { id: id, action: action, value: value });
        lastData = "";
        await refresh();
        await openCase(id);
      } catch (err) {
        toast(err.message);
      }
    };
    const button = (label, action, value) => {
      const b = el("button", "", label);
      b.addEventListener("click", () => act(action, value));
      return b;
    };
    const actions = el("div", "toolbar");
    actions.append(...(NEXT[status] || []).map((s) => button("Mark " + s, "status", s)),
      button("False positive", "disposition", "false_positive"), button("Confirm malicious", "disposition", "confirmed_malicious"));
    const playbook = el("div");
    for (const r of report.recommendations) {
      const line = el("label", "step");
      const tick = el("input");
      tick.type = "checkbox";
      tick.addEventListener("change", () => { if (tick.checked) act("note", "Playbook step done: " + r.action); });
      line.append(tick, el("span", "", r.action));
      playbook.append(line);
    }
    const trail = el("ul");
    trail.append(...report.timeline.map((t) => el("li", "", t.at.slice(0, 19) + " | " + t.actor + " | " + t.action + " " + (t.detail || ""))));
    document.getElementById("case").replaceChildren(
      el("h2", "", "Incident " + id + ": " + report.incident.title + " (" + status + ")"), actions,
      el("h2", "", "Response playbook"), playbook, el("h2", "", "Audit trail"), trail);
  } catch (err) {
    toast("Could not open incident: " + err.message);
  }
}

function table(headings, rows) {
  const t = el("table");
  const line = (tag, cells) => {
    const tr = el("tr");
    tr.append(...cells.map((c) => el(tag, "", c)));
    return tr;
  };
  t.append(line("th", headings), ...rows.map((r) => line("td", r)));
  return t;
}

document.getElementById("eval-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const out = document.getElementById("eval-result");
  out.replaceChildren(el("p", "", "Running scenarios..."));
  try {
    const r = await post("/api/evaluate", { threshold: document.getElementById("eval-threshold").value,
      window: document.getElementById("eval-window").value, ml: document.getElementById("eval-ml").checked });
    const a = r.current, b = r.proposed;
    const pct = (v) => Math.round(v * 100) + "%";
    const found = (s) => s.detected + "/" + s.runs;
    out.replaceChildren(
      table(["Metric", "Current rules", "Your version"], [
        ["Attacks detected (recall)", pct(a.recall), pct(b.recall)],
        ["Precision", pct(a.precision), pct(b.precision)],
        ["False-positive rate", pct(a.false_positive_rate), pct(b.false_positive_rate)]]),
      el("h2", "", "Confusion matrix, your version"),
      table(["", "Alerted", "Not alerted"], [["Attack", b.matrix.tp, b.matrix.fn], ["Benign", b.matrix.fp, b.matrix.tn]]),
      el("h2", "", "By scenario"),
      table(["Scenario", "Type", "Current", "Yours", "Events to detect", "Simulated seconds"],
        b.scenarios.map((s, i) => [s.scenario, s.attack ? "Attack" : "Benign", found(a.scenarios[i]), found(s), s.events ?? "-", s.seconds ?? "-"])));
  } catch (err) {
    out.replaceChildren(el("p", "", "Evaluation failed: " + err.message));
  }
});

async function showEvidence(id) {
  const box = document.getElementById("evidence");
  box.replaceChildren(el("p", "", "Loading evidence..."));
  try {
    const e = await getJSON("/api/evidence?id=" + Number(id));
    const part = (label, value) => el("p", "", label + ": " + [].concat(value).join("; "));
    const buttons = el("div", "toolbar");
    for (const [verdict, label] of [["true_positive", "True positive"], ["false_positive", "False positive"], ["needs_investigation", "Needs investigation"]]) {
      const b = el("button", "", label);
      b.addEventListener("click", async () => {
        try {
          await post("/api/feedback", { id: id, verdict: verdict });
          await showEvidence(id);
          await showFeedback();
        } catch (err) {
          toast(err.message);
        }
      });
      buttons.append(b);
    }
    box.replaceChildren(part("Rule", e.rule), part("Supporting events", e.events), part("Indicators", e.indicators),
      part("ML anomaly score", e.ml_score), part("Confidence", e.confidence), part("Why this severity", e.severity_rationale),
      part("Missing evidence", e.missing_evidence), part("Other explanations", e.alternatives),
      part("Your verdict", e.verdict ? e.verdict.verdict.replaceAll("_", " ") : "none yet"), buttons);
  } catch (err) {
    box.replaceChildren(el("p", "", "Could not load evidence: " + err.message));
  }
}

async function showFeedback() {
  try {
    const data = await getJSON("/api/feedback");
    if (!data.rules.length) return;
    document.getElementById("feedback-result").replaceChildren(table(
      ["Rule", "True", "False", "Investigate", "Precision", "Action"],
      data.rules.map((r) => [r.rule, r.true_positive, r.false_positive, r.needs_investigation,
        r.precision === null ? "-" : Math.round(r.precision * 100) + "%", r.review_rule ? "Review: recurring false positives" : "-"])));
  } catch (err) {
    toast("Could not load feedback: " + err.message);
  }
}
showFeedback();

async function showRules(fillInputs) {
  const r = await getJSON("/api/rules");
  if (fillInputs) {
    document.getElementById("eval-threshold").value = r.suggested_threshold || r.threshold;
    document.getElementById("eval-window").value = r.window;
  }
  const note = "Live brute-force rule: " + r.threshold + " failures in " + r.window + " seconds." +
    (r.suggested_threshold ? " Your verdicts show false positives; suggested threshold: " + r.suggested_threshold + "." : "");
  document.getElementById("versions").replaceChildren(el("p", "", note),
    table(["Version", "Threshold", "Window", "Approved by", "When"],
      r.versions.map((v) => [v.id, v.threshold, v.window, v.approved_by, v.at.slice(0, 19)])));
}

async function tune(approve) {
  const body = { threshold: document.getElementById("eval-threshold").value, window: document.getElementById("eval-window").value, approve: approve };
  if (approve && !window.confirm("Make " + body.threshold + " failures in " + body.window + " seconds the live rule?")) return;
  const out = document.getElementById("tune-result");
  out.replaceChildren(el("p", "", "Testing..."));
  try {
    const r = await post("/api/tune", body);
    const a = r.history.current, b = r.history.candidate;
    out.replaceChildren(el("h2", "", approve ? "Approved and now live" : "Test only, nothing changed"),
      table(["On your stored events", "Current", "Candidate"], [["Failed logins replayed", a.events, b.events],
        ["Brute-force alerts", a.alerts, b.alerts], ["Judged true: kept / lost", a.true_kept + " / " + a.true_lost, b.true_kept + " / " + b.true_lost],
        ["Judged false: removed / kept", a.false_removed + " / " + a.false_kept, b.false_removed + " / " + b.false_kept]]),
      table(["Synthetic scenarios", "Current", "Candidate"], ["recall", "precision", "false_positive_rate"].map(
        (k) => [k.replaceAll("_", " "), Math.round(r.synthetic.current[k] * 100) + "%", Math.round(r.synthetic.candidate[k] * 100) + "%"])));
    await showRules(false);
  } catch (err) {
    out.replaceChildren(el("p", "", "Failed: " + err.message));
  }
}
document.getElementById("tune-test").addEventListener("click", () => tune(false));
document.getElementById("tune-approve").addEventListener("click", () => tune(true));
showRules(true).catch((err) => toast("Could not load rules: " + err.message));


async function guardianAct(body) {
  try {
    await post("/api/guardian", body);
    toast("Done");
  } catch (err) {
    toast(err.message);
  }
  await showGuardian();
}

async function showGuardian() {
  const list = document.getElementById("guardian-list");
  try {
    const data = await getJSON("/api/guardian/assets");
    if (!data.assets.length) {
      list.replaceChildren(el("p", "", "No websites yet. Add one you own."));
      return;
    }
    list.replaceChildren(...data.assets.map((a) => {
      const box = el("div", "asset");
      const actions = el("div", "toolbar");
      box.append(el("h2", "", a.domain + " (" + a.verification_status + ")"));
      if (a.verification_status !== "verified") {
        box.append(el("p", "", "To prove ownership, publish a file at " + a.verification.url + " containing exactly:"),
          el("pre", "", a.verification.content));
        const verify = el("button", "", "Verify ownership");
        verify.addEventListener("click", () => guardianAct({ action: "verify", id: a.id }));
        actions.append(verify);
      }
      const monitor = el("button", "", a.monitoring_enabled ? "Pause monitoring" : "Enable monitoring");
      monitor.disabled = a.verification_status !== "verified";
      monitor.addEventListener("click", () => guardianAct({ action: "monitoring", id: a.id, enabled: !a.monitoring_enabled, minutes: a.scan_frequency_minutes }));
      if (a.verification_status === "verified") {
        const scanNow = el("button", "", "Scan now");
        scanNow.addEventListener("click", async () => {
          scanNow.disabled = true;
          try {
            const r = await post("/api/guardian", { action: "scan", id: a.id });
            toast(r.status === "completed" ? "Scan finished: score " + r.score + " (" + r.grade + ")" : "Scan failed: " + r.error);
          } catch (err) {
            toast(err.message);
          }
          scanNow.disabled = false;
        });
        actions.append(scanNow);
      }
      actions.append(monitor);
      box.append(actions);
      return box;
    }));
  } catch (err) {
    list.replaceChildren(el("p", "", "Could not load websites: " + err.message));
  }
}

document.getElementById("guardian-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await guardianAct({ action: "register", domain: document.getElementById("guardian-domain").value, name: document.getElementById("guardian-name").value });
  document.getElementById("guardian-domain").value = "";
});
window.addEventListener("hashchange", () => { if (location.hash === "#guardian") showGuardian(); });
if (location.hash === "#guardian") showGuardian();

// Shell: sidebar, global search, notifications, user, assets and reports pages
try { if (localStorage.getItem("sidebar") === "1") document.body.classList.add("collapsed"); } catch (e) { /* storage may be unavailable */ }
document.getElementById("collapse").addEventListener("click", () => {
  const collapsed = document.body.classList.toggle("collapsed");
  try { localStorage.setItem("sidebar", collapsed ? "1" : "0"); } catch (e) { /* ignore */ }
});
getJSON("/api/me").then((m) => { document.getElementById("user").textContent = m.username; }).catch(() => {});
document.getElementById("global-search").addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  document.getElementById("search").value = event.target.value;
  document.getElementById("cy-search").value = event.target.value;
  showAlerts();
  graphSearch();
  location.hash = "#graph";
});
function updateBell() {
  const n = allAlerts.filter((a) => ["high", "critical"].includes(a.triage.risk_level)).length;
  const dot = document.getElementById("bell-count");
  dot.hidden = !n;
  dot.textContent = n > 99 ? "99+" : String(n);
}
setInterval(updateBell, 3000);
document.getElementById("bell").addEventListener("click", () => {
  document.getElementById("search").value = allAlerts.some((a) => a.triage.risk_level === "critical") ? "critical" : "high";
  showAlerts();
  location.hash = "#findings";
});

async function showAssets() {
  try {
    const [g, sites] = await Promise.all([getJSON("/api/graph"), getJSON("/api/guardian/assets").catch(() => ({ assets: [] }))]);
    const rows = sites.assets.map((a) => ["Website", a.domain, "-", a.verification_status + (a.monitoring_enabled ? ", monitored" : "")])
      .concat(g.nodes.map((n) => [n.id.split(":")[0], n.id.slice(n.id.indexOf(":") + 1), n.count, "-"]));
    const body = document.getElementById("assets-body");
    body.replaceChildren(...(rows.length ? rows.map((r) => { const tr = el("tr"); tr.append(...r.map((c) => el("td", "", c))); return tr; }) : [el("tr")]));
    if (!rows.length) body.firstChild.append(el("td", "empty", "No assets yet. Simulate an attack or add a website."));
  } catch (err) {
    toast("Could not load assets: " + err.message);
  }
}
async function showReports() {
  const box = document.getElementById("reports-list");
  try {
    const data = await getJSON("/api/incidents?limit=50");
    box.replaceChildren(...(data.incidents.length ? data.incidents.map((i) => {
      const link = el("a", "", "Incident " + i.id + ": " + i.title + " (" + i.status + ")");
      link.href = "/api/incidents/" + i.id + "/report?format=markdown";
      link.target = "_blank";
      link.rel = "noopener";
      const line = el("p");
      line.append(link);
      return line;
    }) : [el("p", "empty", "No incidents yet.")]));
  } catch (err) {
    box.replaceChildren(el("p", "", "Could not load reports: " + err.message));
  }
}
const pageLoaders = { "#assets": showAssets, "#reports": showReports, "#history": showHistory, "#ai": loadAI };
window.addEventListener("hashchange", () => { (pageLoaders[location.hash] || (() => {}))(); });
(pageLoaders[location.hash] || (() => {}))();

// Monitoring history
async function showHistory() {
  try {
    const { runs } = await getJSON("/api/guardian/history");
    const done = runs.filter((r) => r.status === "completed");
    document.getElementById("history-summary").replaceChildren(...[["Scans", runs.length], ["Completed", done.length], ["Failed", runs.length - done.length],
      ["Websites", new Set(runs.map((r) => r.domain)).size]].map(([label, value]) => { const c = el("div", "card"); c.append(el("div", "card-value", value), el("div", "card-label", label)); return c; }));
    const trend = document.getElementById("history-trend");
    const domains = [...new Set(done.map((r) => r.domain))];
    if (done.length < 2) trend.replaceChildren(el("p", "empty", "The score trend appears after two completed scans."));
    else {
      const colors = ["#55C7F5", "#35C98A", "#F4B942", "#F05C69"];
      const lines = [svg("path", { d: "M30 10V130H590", fill: "none", stroke: "#2A3750" })];
      domains.forEach((domain, k) => {
        const mine = done.filter((r) => r.domain === domain).reverse();
        const points = mine.map((r, i) => (30 + (i * 560) / Math.max(1, mine.length - 1)) + "," + (130 - r.score * 1.2)).join(" ");
        lines.push(svg("polyline", { points: points, fill: "none", stroke: colors[k % 4], "stroke-width": 2 }), svg("text", { x: 36, y: 24 + k * 14, fill: colors[k % 4], "font-size": 11 }, domain));
      });
      const chart = svg("svg", { viewBox: "0 0 600 140", role: "img", "aria-label": "Security score over time, 0 to 100" });
      chart.append(...lines);
      trend.replaceChildren(chart);
    }
    const body = document.getElementById("history-body");
    body.replaceChildren(...(runs.length ? runs.map((r) => {
      const tr = el("tr");
      tr.tabIndex = 0;
      tr.append(...[r.started_at.slice(0, 19), r.domain, r.status + (r.error ? ": " + r.error : ""), r.score === null ? "-" : r.score + " (" + r.grade + ")", r.findings === null ? "-" : r.findings, r.seconds].map((c) => el("td", "", c)));
      tr.addEventListener("click", () => showRun(r.id));
      return tr;
    }) : [el("tr")]));
    if (!runs.length) body.firstChild.append(el("td", "empty", "No scans yet. Verify a website, then click Scan now."));
  } catch (err) {
    toast("Could not load history: " + err.message);
  }
}
async function showRun(id) {
  const box = document.getElementById("history-detail");
  try {
    const r = await getJSON("/api/guardian/run?id=" + Number(id));
    const e = (r.result && r.result.encryption) || {};
    box.replaceChildren(el("h2", "", "Scan " + r.id + ": " + r.domain), el("p", "", r.result ? "Encryption: " + (e.protocol || "none") + ", certificate days left: " + (e.days_left ?? "-") : "The scan failed: " + r.error),
      ...(r.result ? r.result.findings : []).map((f) => { const d = el("details"); d.append(el("summary", "", f.title + " (" + f.level + ")"), el("p", "", f.why), el("pre", "", "Fix: " + f.fix)); return d; }));
  } catch (err) {
    toast(err.message);
  }
}

// AI investigation
const AI_QUESTIONS = ["What happened?", "Which entities are involved?", "Which ATT&CK techniques were seen?", "What should I do first?", "What evidence is missing?"];
async function loadAI() {
  const select = document.getElementById("ai-incident");
  try {
    const data = await getJSON("/api/incidents?limit=50");
    const keep = select.value;
    select.replaceChildren(...data.incidents.map((i) => { const o = el("option", "", "Incident " + i.id + ": " + i.title + " (" + i.status + ")"); o.value = i.id; return o; }));
    if (keep) select.value = keep;
    if (!data.incidents.length) document.getElementById("ai-thread").replaceChildren(el("p", "empty", "No incidents yet. Click Simulate an attack on Overview."));
    else await loadThread();
  } catch (err) {
    toast("Could not load incidents: " + err.message);
  }
}
async function loadThread() {
  const box = document.getElementById("ai-thread");
  const { messages } = await getJSON("/api/investigate/history?id=" + Number(document.getElementById("ai-incident").value));
  box.replaceChildren(...(messages.length ? messages : []).map((m) => {
    const item = el("div", "claim");
    item.append(el("strong", "", "You: " + m.question), el("span", "", "  [" + m.mode + "]"));
    if (m.note) item.append(el("p", "", m.note));
    for (const c of m.claims) {
      const line = el("div", "claim");
      line.append(el("span", "kind kind-" + c.kind, c.kind), el("span", "", c.text));
      for (const ref of c.evidence) { const chip = el("span", "chip ref", ref); chip.title = m.evidence[ref].at + " " + m.evidence[ref].text; line.append(chip); }
      item.append(line);
    }
    if (Object.keys(m.evidence).length) {
      const details = el("details");
      details.append(el("summary", "", "Evidence cited"), ...Object.entries(m.evidence).map(([id, v]) => el("p", "", id + " | " + v.at.slice(0, 19) + " | " + v.text)));
      item.append(details);
    }
    const rating = el("div", "toolbar", m.rating ? "Your rating: " + m.rating.replace("_", " ") : "Was this useful?");
    for (const [value, label] of [["helpful", "Helpful"], ["not_helpful", "Not helpful"]]) {
      const b = el("button", "", label);
      b.addEventListener("click", async () => { try { await post("/api/investigate", { action: "rate", id: m.id, rating: value }); await loadThread(); } catch (err) { toast(err.message); } });
      rating.append(b);
    }
    item.append(rating);
    return item;
  }));
}
async function askAI(question) {
  try {
    await post("/api/investigate", { action: "ask", id: Number(document.getElementById("ai-incident").value), question: question });
    await loadThread();
  } catch (err) {
    toast(err.message);
  }
}
document.getElementById("ai-questions").append(...AI_QUESTIONS.map((q) => { const b = el("button", "chip on", q); b.type = "button"; b.addEventListener("click", () => askAI(q)); return b; }));
document.getElementById("ai-incident").addEventListener("change", () => loadThread().catch((err) => toast(err.message)));
document.getElementById("ai-form").addEventListener("submit", async (event) => { event.preventDefault(); await askAI(document.getElementById("ai-input").value); document.getElementById("ai-input").value = ""; });
