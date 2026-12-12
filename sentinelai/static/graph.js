"use strict";
// Interactive relationship graph (Cytoscape.js). Every node and edge comes from backend APIs.
const NODE_STYLE = { domain: ["#35C98A", "round-rectangle"], ip: ["#55C7F5", "ellipse"], user: ["#397BE8", "ellipse"],
  device: ["#2BB5A8", "hexagon"], incident: ["#F05C69", "diamond"], finding: ["#F4B942", "triangle"] };
const TYPE_LABEL = { domain: "Domain", ip: "IP address", user: "User", device: "Device", incident: "Incident", finding: "Finding" };
const RANK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
const activeTypes = new Set(Object.keys(NODE_STYLE));
let cy = null;

async function graphElements() {
  const [g, sites, inc, alerts] = await Promise.all([getJSON("/api/graph"), getJSON("/api/guardian/assets").catch(() => ({ assets: [] })),
    getJSON("/api/incidents?limit=50"), getJSON("/api/alerts?limit=100")]);
  const nodes = new Map();
  const edges = [];
  const add = (id, label, type, extra) => nodes.set(id, { data: Object.assign({ id: id, label: label, type: type, severity: "none" }, extra) });
  const link = (id, source, target, label, kind, review) => edges.push({ data: { id: id, source: source, target: target, label: label, kind: kind, review: review || "" } });
  for (const n of g.nodes) { const type = n.id.split(":")[0]; add(n.id, n.id.slice(type.length + 1), type, { count: n.count }); }
  for (const e of g.edges) link(e.key, e.from, e.to, e.label, e.kind, e.review);
  for (const a of alerts.alerts) {
    const node = nodes.get("ip:" + a.event.src_ip);
    const level = a.triage.risk_level || "none";
    if (node && RANK[level] > RANK[node.data.severity]) node.data.severity = level;
  }
  for (const a of sites.assets) add("domain:" + a.domain, a.domain, "domain", { asset: a, severity: a.verification_status === "verified" ? "none" : "medium" });
  for (const i of inc.incidents) {
    add("incident:" + i.id, "Incident " + i.id, "incident", { severity: i.severity, incident: i });
    if (nodes.has(i.entity_key)) link("inc-" + i.id, "incident:" + i.id, i.entity_key, "involves", "observed");
  }
  for (const a of alerts.alerts.filter((x) => ["high", "critical"].includes(x.triage.risk_level)).slice(0, 12)) {
    add("finding:" + a.id, a.title.slice(0, 26), "finding", { severity: a.triage.risk_level, alert: a });
    if (nodes.has("ip:" + a.event.src_ip)) link("f-" + a.id, "finding:" + a.id, "ip:" + a.event.src_ip, "raised by", "observed");
  }
  return [...nodes.values(), ...edges];
}

function graphStyle() {
  const style = [
    { selector: "node", style: { width: 30, height: 30, label: "data(label)", color: "#E8EEF7", "font-size": 10, "text-wrap": "ellipsis", "text-max-width": 120, "font-family": "Inter, Segoe UI, sans-serif",
      "text-valign": "bottom", "text-margin-y": 6, "text-outline-width": 3, "text-outline-color": "#080D18", "border-width": 2, "border-color": "#080D18" } },
    { selector: "node[severity='medium']", style: { "border-color": "#F4B942", "border-width": 4 } },
    { selector: "node[severity='high']", style: { "border-color": "#F08A4B", "border-width": 4 } },
    { selector: "node[severity='critical']", style: { "border-color": "#F05C69", "border-width": 5 } },
    { selector: "edge", style: { width: 2, "line-color": "#3B4A63", "curve-style": "bezier", label: "data(label)", "font-size": 8, "min-zoomed-font-size": 9, color: "#94A3B8",
      "text-rotation": "autorotate", "text-background-color": "#080D18", "text-background-opacity": 1 } },
    { selector: "edge[kind='inferred']", style: { "line-style": "dashed", "line-color": "#F4B942" } },
    { selector: "edge[review='confirmed']", style: { "line-color": "#F05C69", width: 4 } },
    { selector: "edge[review='rejected']", style: { opacity: 0.3 } },
    { selector: ".dim", style: { opacity: 0.12 } },
    { selector: "node.hit", style: { "border-color": "#FFFFFF", "border-width": 5 } },
    { selector: "node:selected", style: { "border-color": "#FFFFFF", "border-width": 5 } },
  ];
  for (const [type, [color, shape]] of Object.entries(NODE_STYLE)) style.push({ selector: "node[type='" + type + "']", style: { "background-color": color, shape: shape } });
  return style;
}

function applyFilters() {
  if (!cy) return;
  const query = document.getElementById("cy-search").value.trim().toLowerCase();
  const severity = document.getElementById("cy-severity").value;
  cy.batch(() => cy.nodes().forEach((n) => {
    const d = n.data();
    const show = activeTypes.has(d.type) && (severity === "all" || d.severity === severity);
    n.style("display", show ? "element" : "none");
    n.removeClass("hit dim");
    if (show && query) n.addClass(d.label.toLowerCase().includes(query) ? "hit" : "dim");
  }));
}
function graphSearch() { applyFilters(); }

function runLayout() { cy.layout({ name: "cose", animate: true, animationDuration: 700, nodeRepulsion: () => 40000, idealEdgeLength: () => 170, nodeOverlap: 40, padding: 40 }).run(); }

function selectNode(node) {
  cy.elements().addClass("dim");
  node.closedNeighborhood().removeClass("dim");
  cy.nodes().unselect();
  node.select();
  showPanel(node.data(), node);
}

function initGraph(elements) {
  if (cy) cy.destroy();
  cy = cytoscape({ container: document.getElementById("cy"), elements: elements, style: graphStyle(), minZoom: 0.2, maxZoom: 3 });
  cy.on("tap", "node", (event) => selectNode(event.target));
  cy.on("tap", (event) => { if (event.target === cy) { cy.elements().removeClass("dim"); document.getElementById("node-panel").classList.remove("open"); } });
  runLayout();
  applyFilters();
}

async function fillDetails(d, node, box) {
  const rows = (pairs) => table(["Field", "Value"], pairs);
  if (["ip", "user", "device"].includes(d.type)) {
    const story = await getJSON("/api/story?entity=" + encodeURIComponent(d.id));
    box.replaceChildren(rows([["Events seen", d.count], ["Highest alert risk", d.severity], ["Possible progression", story.progression.join(" \u2192 ") || "none detected"]]),
      el("h2", "", "Recent activity"), table(["Time", "What", "ATT&CK", "Event IDs"], story.steps.slice(-8).map((t) => [t.at.slice(0, 19), t.count + " \u00d7 " + t.type, t.techniques.join(", ") || "-", t.events.join(", ")])));
    node.connectedEdges().filter((e) => e.data("kind") === "inferred").forEach((e) => {
      const line = el("div", "toolbar", "Inferred: " + e.data("label") + (e.data("review") ? " (" + e.data("review") + ")" : ""));
      for (const verdict of ["confirmed", "rejected"]) {
        const button = el("button", "", verdict === "confirmed" ? "Confirm" : "Reject");
        button.addEventListener("click", async () => {
          try { await post("/api/review", { key: e.id(), verdict: verdict }); await showGraph(); } catch (err) { toast(err.message); }
        });
        line.append(button);
      }
      box.append(line);
    });
  } else if (d.type === "domain") {
    const a = d.asset;
    box.replaceChildren(rows([["Verification", a.verification_status], ["Monitoring", a.monitoring_enabled ? "on" : "off"], ["Verified until", a.verified_until || "-"],
      ["Last scan", a.last_scanned_at || "never"], ["Security score", "Not available yet"]]),
      el("p", "", "IP addresses, certificates and DNS records appear here once Guardian monitoring is built."));
  } else if (d.type === "incident") {
    const r = await getJSON("/api/incidents/" + d.incident.id + "/report");
    const open = el("button", "", "Open in Incidents");
    open.addEventListener("click", () => { location.hash = "#incidents"; openCase(d.incident.id); });
    box.replaceChildren(rows([["Status", r.incident.status], ["Severity", r.incident.severity], ["Assignee", r.incident.assignee || "-"], ["Alerts", r.alerts.length], ["Disposition", r.disposition]]),
      el("h2", "", "Playbook"), ...r.recommendations.slice(0, 3).map((x) => el("p", "", x.action)),
      el("h2", "", "Latest timeline"), ...r.timeline.slice(-5).map((t) => el("p", "", t.at.slice(0, 19) + " " + t.actor + ": " + t.action)), open);
  } else {
    const a = d.alert;
    const open = el("button", "", "Open evidence");
    open.addEventListener("click", () => openAlert(a));
    box.replaceChildren(rows([["Title", a.title], ["Risk", a.triage.risk_level + " (" + a.triage.risk_score + ")"], ["Source", a.event.src_ip || "-"], ["Detected", a.created_at.slice(0, 19)], ["Message", a.event.message || "-"]]), open);
  }
}

async function showPanel(d, node) {
  const panel = document.getElementById("node-panel");
  panel.classList.add("open");
  const close = el("button", "", "Close");
  close.addEventListener("click", () => panel.classList.remove("open"));
  const head = el("div", "toolbar");
  head.append(el("h2", "", TYPE_LABEL[d.type] + ": " + d.label), close);
  const details = el("div");
  const related = el("div");
  related.hidden = true;
  details.append(el("div", "skeleton"), el("div", "skeleton"), el("div", "skeleton"));
  const tabs = el("div", "toolbar");
  for (const [name, box] of [["Details", details], ["Related", related]]) {
    const button = el("button", "chip on", name);
    button.addEventListener("click", () => { details.hidden = box !== details; related.hidden = box !== related; });
    tabs.append(button);
  }
  const search = el("input");
  search.type = "search";
  search.placeholder = "Filter related entities";
  const list = el("div");
  const draw = () => {
    const items = node.neighborhood("node").filter((n) => n.data("label").toLowerCase().includes(search.value.toLowerCase()));
    list.replaceChildren(...(items.length ? items.map((n) => {
      const button = el("button", "chip on", TYPE_LABEL[n.data("type")] + ": " + n.data("label"));
      button.addEventListener("click", () => selectNode(n));
      return button;
    }) : [el("p", "empty", "Nothing related.")]));
  };
  search.addEventListener("input", draw);
  draw();
  related.append(search, list);
  panel.replaceChildren(head, tabs, details, related);
  try { await fillDetails(d, node, details); } catch (err) { details.replaceChildren(el("p", "", "Could not load details: " + err.message)); }
}

async function showGraph() {
  const note = document.getElementById("cy-empty");
  note.textContent = "Loading graph...";
  try {
    const elements = await graphElements();
    note.textContent = elements.length ? "" : "No entities yet. Click Simulate an attack on Overview, send events or add a website in Website Guardian.";
    initGraph(elements);
  } catch (err) {
    note.textContent = "Could not load graph: " + err.message;
  }
}

const chips = document.getElementById("cy-chips");
for (const [type, [color]] of Object.entries(NODE_STYLE)) {
  const chip = el("button", "chip on", TYPE_LABEL[type]);
  chip.type = "button";
  chip.style.setProperty("--c", color);
  chip.addEventListener("click", () => { chip.classList.toggle("on"); if (activeTypes.has(type)) activeTypes.delete(type); else activeTypes.add(type); applyFilters(); });
  chips.append(chip);
}
document.getElementById("cy-search").addEventListener("input", applyFilters);
document.getElementById("cy-severity").addEventListener("change", applyFilters);
document.getElementById("cy-reload").addEventListener("click", showGraph);
document.getElementById("cy-zoom-in").addEventListener("click", () => cy && cy.zoom({ level: cy.zoom() * 1.25, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }));
document.getElementById("cy-zoom-out").addEventListener("click", () => cy && cy.zoom({ level: cy.zoom() / 1.25, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }));
document.getElementById("cy-reset").addEventListener("click", () => {
  if (!cy) return;
  Object.keys(NODE_STYLE).forEach((t) => activeTypes.add(t));
  chips.querySelectorAll(".chip").forEach((c) => c.classList.add("on"));
  document.getElementById("cy-search").value = "";
  document.getElementById("cy-severity").value = "all";
  cy.elements().removeClass("dim hit");
  applyFilters();
  runLayout();
  cy.fit(undefined, 30);
});
window.addEventListener("hashchange", () => { if (location.hash === "#graph") showGraph(); });
if (location.hash === "#graph") showGraph();
