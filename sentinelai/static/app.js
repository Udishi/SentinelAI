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
  for (const a of document.querySelectorAll(".tabs a")) a.classList.toggle("active", a.hash === "#" + wanted);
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

async function showGraph() {
  const data = await getJSON("/api/graph");
  const columns = { ip: 130, user: 450, device: 770 };
  const place = new Map();
  for (const [kind, x] of Object.entries(columns)) {
    const list = data.nodes.filter((n) => n.id.startsWith(kind + ":")).slice(0, 10);
    list.forEach((n, i) => place.set(n.id, { x: x, y: ((i + 1) * 480) / (list.length + 1), count: n.count }));
  }
  const shapes = [];
  for (const e of data.edges) {
    const a = place.get(e.from), b = place.get(e.to);
    if (!a || !b) continue;
    const style = "edge " + e.kind + (e.review ? " " + e.review : "");
    const d = a.x === b.x ? "M" + a.x + " " + a.y + "Q" + (a.x - 110) + " " + (a.y + b.y) / 2 + " " + b.x + " " + b.y
      : "M" + a.x + " " + a.y + "L" + b.x + " " + b.y;
    shapes.push(svg("path", { d: d, class: style }));
  }
  for (const [id, p] of place) {
    const dot = svg("circle", { cx: p.x, cy: p.y, r: 14, class: "node " + id.split(":")[0], tabindex: 0 });
    dot.addEventListener("click", () => showStory(id, data.edges));
    dot.addEventListener("keydown", (e) => { if (e.key === "Enter") showStory(id, data.edges); });
    shapes.push(dot, svg("text", { x: p.x, y: p.y - 22 }, id.slice(id.indexOf(":") + 1, id.indexOf(":") + 25) + " (" + p.count + ")"));
  }
  document.getElementById("graph").replaceChildren(...shapes);
}

async function showStory(entity, edges) {
  try {
    const s = await getJSON("/api/story?entity=" + encodeURIComponent(entity));
    const links = edges.filter((e) => e.from === entity || e.to === entity).map((e) => {
      const line = el("div", "toolbar", e.kind.toUpperCase() + ": " + e.from + " " + e.label + " " + e.to +
        " | events " + e.events.join(", ") + (e.review ? " | " + e.review : ""));
      for (const [verdict, label] of [["confirmed", "Confirm"], ["rejected", "Reject"]]) {
        const b = el("button", "", label);
        b.addEventListener("click", async () => {
          try {
            await post("/api/review", { key: e.key, verdict: verdict });
            e.review = verdict;
            await showGraph();
            await showStory(entity, edges);
          } catch (err) {
            toast(err.message);
          }
        });
        line.append(b);
      }
      return line;
    });
    document.getElementById("story-detail").replaceChildren(
      el("h2", "", "Storyline for " + entity),
      el("p", "", "Possible progression (inferred from order): " + (s.progression.join(" \u2192 ") || "no techniques detected")),
      table(["Time", "What happened", "Detail", "ATT&CK", "Event IDs"], s.steps.map((t) =>
        [t.at.slice(0, 19), t.count + " \u00d7 " + t.type, t.message, t.techniques.join(", ") || "-", t.events.join(", ")])),
      el("h2", "", "Relationships"), ...links);
  } catch (err) {
    toast("Could not load storyline: " + err.message);
  }
}
const loadGraph = () => { if (location.hash === "#story") showGraph().catch((err) => toast(err.message)); };
window.addEventListener("hashchange", loadGraph);
loadGraph();
