import { insights } from "/insights.js";
import { roadmap, compare, sandbox, tutorControl, reportLink } from "/reports.js";
// All scanner text goes through textContent (h() below); there is no innerHTML anywhere.
const SEV = ["critical", "high", "medium", "low", "info"];
const $view = document.getElementById("view");
const state = { runId: localStorage.getItem("crashlab.run"), run: null, findings: [], filter: { sev: "", src: "", cat: "", multi: false, q: "" } };

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const sev = (s) => h("span", { class: `sev sev-${SEV.includes(s) ? s : "info"}` }, s);
const chips = (a) => a.map((s) => h("span", { class: "chip" }, s));

// Long-running POSTs (scan, sandbox runs) go as background jobs: 202 + job id, then poll /jobs/{id}.
const LONG = /^\/runs(\/[^/?]+\/(verify-whatif|arena|faults|breakpoint|replay|profile))?$/;

async function api(path, opts) {
  const bg = opts?.method === "POST" && LONG.test(path);
  const r = await fetch("/api" + path + (bg ? "?background=true" : ""), opts);
  if (!r.ok) {
    let d = r.statusText;
    try { d = (await r.json()).detail || d; } catch {}
    throw new Error(typeof d === "string" ? d : "request failed (" + r.status + ")");
  }
  const body = await r.json();
  if (!bg) return body;
  for (;;) {
    const j = await api(`/jobs/${body.job_id}`);
    if (j.status === "done") return j.result;
    if (j.status === "error") throw new Error(j.error || "job failed");
    await new Promise((res) => setTimeout(res, 1500));
  }
}

async function loadRun() {
  if (!state.runId) return false;
  if (state.run?.run_id === state.runId) return true;
  try {
    [state.run, state.findings] = await Promise.all([api(`/runs/${state.runId}`), api(`/runs/${state.runId}/findings`)]);
    state.findings.forEach((f, i) => (f.idx = i)); // index = position in the stored run (evidence endpoint key)
    return true;
  } catch (e) {
    state.runId = state.run = null; localStorage.removeItem("crashlab.run");
    return false;
  }
}

function setRun(id) { state.runId = id; state.run = null; localStorage.setItem("crashlab.run", id); }

// ---- Overview ----
// Shared by both import forms: start an import, then scan it and open the run.
async function importThenScan(msg, btn, start) {
  btn.disabled = true; msg.className = "muted"; msg.textContent = "Importing, then scanning. This can take a minute.";
  try {
    const imp = await start();
    const run = await api("/runs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ import_id: imp.import_id }) });
    setRun(run.run_id); route();
  } catch (err) { msg.className = "err"; msg.textContent = "Failed: " + err.message; btn.disabled = false; }
}

function importForm() {
  const msg = h("p", { role: "status" });
  const file = h("input", { type: "file", accept: ".zip", id: "zip", required: true });
  const btn = h("button", { class: "primary", type: "submit" }, "Import and scan");
  const zip = h("form", { onsubmit: (e) => {
    e.preventDefault();
    importThenScan(msg, btn, () => { const fd = new FormData(); fd.append("file", file.files[0]); return api("/imports", { method: "POST", body: fd }); });
  } },
    h("label", { for: "zip" }, "Repository ZIP"), h("div", { class: "row" }, file, btn));
  const url = h("input", { type: "url", id: "giturl", required: true, placeholder: "https://github.com/owner/repo" });
  const gbtn = h("button", { class: "primary", type: "submit" }, "Clone and scan");
  const git = h("form", { onsubmit: (e) => {
    e.preventDefault();
    importThenScan(msg, gbtn, () => api("/imports/github", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: url.value.trim() }) }));
  } },
    h("label", { for: "giturl" }, "GitHub repository (public, https only)"), h("div", { class: "row" }, url, gbtn));
  return h("div", {}, zip, git, msg,
    h("p", { class: "muted" }, "The server clones with hooks off and no LFS, then deletes the copy after the scan. Upload and file-count limits are reported here if exceeded."));
}

function skipped(run, findings) {
  const out = Object.entries(run.scanner_errors).map(([tool, why]) => h("li", {}, h("b", {}, tool), ": not run (", why, ")"));
  if (!out.length) return h("p", { class: "muted" }, "All four scanners ran (semgrep, bandit, gitleaks, osv).");
  return h("div", { class: "notice", role: "note" }, h("h2", {}, `${out.length} of 4 scanners did not run`),
    h("p", { class: "muted" }, "Results below are incomplete. Missing scanners found nothing because they never looked."), h("ul", {}, out));
}

async function overview() {
  document.title = "Overview - CrashLab";
  if (!(await loadRun())) return $view.replaceChildren(h("div", { class: "empty" }, h("h1", {}, "Scan a repository"),
    h("p", { class: "lede" }, "Find security problems and see what a change could break. Nothing in the repository is ever run."), importForm()));
  const { run, findings } = state;
  const by = Object.fromEntries(SEV.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  $view.replaceChildren(
    h("h1", {}, "Overview"),
    h("div", { class: "hero" }, h("div", {}, h("div", { class: "hero-n" }, findings.length), h("div", { class: "hero-t" }, findings.length === 1 ? "finding in this repository" : "findings in this repository")),
      sevBar(by, findings.length),
      h("div", { class: "counts", "aria-label": "Findings by severity" }, SEV.map((s) => h("div", {}, h("b", { class: `sev-${s}` }, by[s]), s)))),
    skipped(run),
    h("h2", {}, "Top findings by priority"),
    findings.length ? findingsTable(findings.slice(0, 10), false)
      : h("p", {}, `0 findings. Scanners that ran: ${["semgrep", "bandit", "gitleaks", "osv"].filter((t) => !(t in run.scanner_errors)).join(", ") || "none"}.`),
    findings.length > 10 ? h("p", {}, h("a", { href: "#/findings" }, `All ${findings.length} findings`)) : [],
    h("p", {}, reportLink(h, state.runId)),
    h("h2", {}, "Scan another repository"), importForm());
}

// Stacked bar drawn as SVG rects (attributes only: the CSP forbids inline style). Each segment has a text label via <title>.
function sevBar(by, total) {
  let x = 0;
  const segs = SEV.filter((k) => by[k]).map((k) => { const w = (by[k] / total) * 100, r = s("rect", { class: `s-${k}`, x: x.toFixed(2), y: 0, width: w.toFixed(2), height: 16 }, s("title", {}, `${by[k]} ${k}`)); x += w; return r; });
  return s("svg", { class: "sevbar", viewBox: "0 0 100 16", preserveAspectRatio: "none", role: "img", "aria-label": "Findings by severity, proportional bar" },
    total ? segs : s("rect", { class: "s-none", x: 0, y: 0, width: 100, height: 16 }));
}

// ---- Security Centre ----
function findingsTable(list, selectable, selected) {
  const tb = h("tbody");
  for (const f of list) {
    const tr = h("tr", { "data-idx": f.idx, tabindex: selectable ? "-1" : false, "aria-selected": selectable ? String(f.idx === selected) : false,
      onclick: () => (location.hash = `#/findings/${f.idx}`) },
      h("td", {}, sev(f.severity)),
      h("td", {}, h("a", { href: `#/findings/${f.idx}`, onclick: (e) => e.stopPropagation() }, f.category || f.evidence[0].rule_id)),
      h("td", { class: "mono" }, `${f.file}:${f.line}`),
      h("td", { class: "hide-sm" }, f.cwe.join(", ")),
      h("td", { class: "hide-sm" }, chips(sources(f))),
      h("td", { class: "hide-sm" }, f.confidence));
    tb.append(tr);
  }
  return h("div", { class: "scroll" }, h("table", { class: "ft" }, h("thead", {}, h("tr", {}, ["Severity", "Finding", "Location", "CWE", "Found by", "Confidence"].map((c, i) =>
    h("th", { scope: "col", class: i === 3 || i === 4 || i === 5 ? "hide-sm" : "" }, c)))), tb));
}
const sources = (f) => [...new Set(f.evidence.map((e) => e.source))].sort();

function filtered() {
  const { sev: s, src, cat, multi, q } = state.filter;
  return state.findings.filter((f) => (!s || f.severity === s) && (!src || sources(f).includes(src)) && (!cat || f.category === cat)
    && (!multi || sources(f).length > 1) && (!q || `${f.file} ${f.category} ${f.cwe}`.toLowerCase().includes(q.toLowerCase())));
}

function select(label, key, opts) {
  return h("label", {}, label + " ", h("select", { onchange: (e) => { state.filter[key] = e.target.value; route(true); } },
    h("option", { value: "" }, "all"), opts.map((o) => h("option", { value: o, selected: state.filter[key] === o }, o))));
}

async function centre(idxStr) {
  document.title = "Security Centre - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  const all = state.findings, list = filtered();
  const idx = idxStr == null ? null : Number(idxStr), cur = all[idx];
  const uniq = (fn) => [...new Set(all.flatMap(fn))].sort();
  const q = h("input", { id: "q", type: "search", placeholder: "Filter file or category ( / )", value: state.filter.q, "aria-label": "Filter by file or category",
    oninput: (e) => { state.filter.q = e.target.value; const pos = e.target.selectionStart; route(true).then(() => { const n = document.getElementById("q"); n.focus(); n.setSelectionRange(pos, pos); }); } });
  const empty = !all.length ? h("p", {}, "0 findings in this run. No scanner reported anything.")
    : !list.length ? h("p", {}, `No findings match these filters (${all.length} in the run). Clear a filter.`) : null;
  $view.replaceChildren(h("h1", {}, "Security Centre"),
    h("div", { class: "row" }, q, select("Severity", "sev", SEV.filter((s) => all.some((f) => f.severity === s))), select("Source", "src", uniq(sources)),
      select("Category", "cat", uniq((f) => [f.category]).filter(Boolean)),
      h("label", {}, h("input", { type: "checkbox", checked: state.filter.multi, onchange: (e) => { state.filter.multi = e.target.checked; route(true); } }), " Found by 2+ tools"),
      h("span", { class: "muted num" }, `${list.length} of ${all.length}`)),
    h("div", { class: "split" + (cur ? " open" : "") }, h("div", { class: "listpane" }, empty || findingsTable(list, true, idx)), cur ? inspector(cur) : h("aside", { class: "detail muted" }, "Select a finding to see its evidence. Use j and k to move, Esc to close.")));
}

// ---- Finding Inspector ----
// Excerpt is captured at scan time (secret lines already redacted by the API); text goes through h() only.
function excerpt(x) {
  if (!x) return h("p", { class: "note muted" }, "No source excerpt: the file could not be read at scan time.");
  return h("div", { class: "excerpt", role: "region", "aria-label": "Source excerpt" }, x.lines.map((t, i) => {
    const n = x.start + i, hit = n >= x.focus_start && n <= x.focus_end;
    return h("div", { class: hit ? "hit" : "" }, h("span", { class: "ln" }, String(n)), t);
  }));
}

function inspector(f) {
  const secret = f.category === "hardcoded-secret" || f.evidence.some((e) => e.source === "gitleaks");
  return h("aside", { class: "detail", "aria-label": "Finding detail" },
    h("button", { class: "close", onclick: () => (location.hash = "#/findings"), "aria-label": "Close detail (Esc)" }, "Close"),
    h("h2", {}, f.category || f.evidence[0].rule_id),
    h("p", {}, sev(f.severity), " ", h("span", { class: "muted" }, `confidence ${f.confidence}, ${f.verification}`)),
    h("p", { class: "mono loc" }, `${f.file}:${f.line}${f.end_line && f.end_line !== f.line ? "-" + f.end_line : ""}`),
    f.cwe.length || f.cve.length ? h("p", { class: "mono" }, [...f.cwe, ...f.cve].join(", ")) : null,
    secret ? h("p", { class: "note" }, "Secret value is never stored or shown. Type and location only.") : null,
    excerpt(f.excerpt),
    h("h2", {}, `Detected by ${sources(f).length} tool${sources(f).length > 1 ? "s" : ""}`),
    f.evidence.map((e) => h("div", { class: "ev" }, h("div", {}, chips([e.source]), sev(e.severity), " ", h("span", { class: "muted" }, `confidence ${e.confidence}`)),
      h("div", { class: "mono" }, e.rule_id), secret ? null : h("div", {}, e.message))),
    f.impact ? [h("h2", {}, "Impact"), h("p", {}, f.impact)] : null,
    f.remediation ? [h("h2", {}, "Remediation"), h("p", {}, f.remediation)] : null,
    f.alternatives.length ? [h("h2", {}, "Alternatives and trade-offs"),
      h("ul", {}, f.alternatives.map((a) => h("li", {}, h("b", {}, a.option), ". ", a.tradeoff)))] : null,
    tutorControl({ h, api, state }, f));
}

// ---- Blast Radius ----
// Static prediction from the stored import graph (POST /runs/{id}/what-if). Nothing is run; the label stays on screen with the result.
const LABEL = "predicted, no code run";
const KINDS = { delete_file: "Delete a file", remove_dependency: "Remove a third-party dependency", change_signature: "Change a function signature" };
const bl = { run: null, kind: "delete_file", path: "", dep: "", fn: "", result: null, err: "" };
const SVGNS = "http://www.w3.org/2000/svg";
// SVG twin of h(): attributes only (the CSP forbids inline style), text via text nodes.
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const kid of kids.flat(Infinity)) if (kid != null) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}

async function loadGraph() {
  if (state.graph?.run !== state.runId) state.graph = { run: state.runId, g: await api(`/runs/${state.runId}/graph`) };
  return state.graph.g;
}

function blastBody() {
  if (bl.kind === "remove_dependency") return bl.dep ? { kind: bl.kind, name: bl.dep } : null;
  if (bl.kind === "delete_file") return bl.path ? { kind: bl.kind, path: bl.path } : null;
  return bl.path && bl.fn ? { kind: bl.kind, path: bl.path, function: bl.fn } : null;
}

async function predict() {
  const body = blastBody();
  if (!body) return;
  bl.result = null; bl.err = "";
  try {
    bl.result = await api(`/runs/${state.runId}/what-if`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  } catch (e) { bl.err = e.message; }
  route();
}

function blastForm(g) {
  const pick = (id, label, opts, key, blank) => h("label", { for: id }, label + " ",
    h("select", { id, onchange: (e) => { bl[key] = e.target.value; if (key === "path") bl.fn = ""; bl.result = null; bl.err = ""; route(); } },
      h("option", { value: "" }, blank), opts.map((o) => h("option", { value: o, selected: bl[key] === o }, o))));
  const node = g.nodes.find((n) => n.path === bl.path);
  const files = g.nodes.filter((n) => bl.kind !== "change_signature" || n.defines?.length).map((n) => n.path).sort();
  const fields = bl.kind === "remove_dependency" ? [pick("b-dep", "Dependency (import name)", [...g.external].sort(), "dep", "choose")]
    : [pick("b-path", "File", files, "path", "choose"), bl.kind === "change_signature" ? pick("b-fn", "Function or class", node?.defines || [], "fn", "choose") : null];
  return h("form", { onsubmit: (e) => { e.preventDefault(); predict(); } },
    h("div", { class: "row" },
      h("label", { for: "b-kind" }, "Change ", h("select", { id: "b-kind", onchange: (e) => { bl.kind = e.target.value; bl.result = null; bl.err = ""; route(); } },
        Object.entries(KINDS).map(([k, v]) => h("option", { value: k, selected: bl.kind === k }, v)))),
      fields, h("button", { class: "primary", type: "submit", disabled: !blastBody() }, "Predict blast radius")));
}

// Layered drawing: column 0 = the change, 1 = direct (and possible) importers, 2 = transitive. Arrows run importer -> imported.
function blastGraph(g, r, roles) {
  const MAX = 40, W = 240, H = 24, GX = 90, TOP = 28;
  const col = { changed: 0, direct: 1, possible: 1, transitive: 2 }, heads = ["Changed", "Direct importers", "Transitive"];
  const cols = [[], [], []];
  if (r.kind === "remove_dependency") cols[0].push({ id: "dep:" + r.target, label: r.target, role: "changed" });
  for (const [p, role] of [...roles].sort()) cols[col[role]].push({ id: p, label: p, role });
  const hidden = cols.reduce((n, c) => n + Math.max(0, c.length - MAX), 0);
  const pos = new Map();
  cols.forEach((c, ci) => c.slice(0, MAX).forEach((n, i) => pos.set(n.id, { ...n, x: 10 + ci * (W + GX), y: TOP + i * (H + 10), ci })));
  const links = g.edges.filter((e) => (r.kind === "remove_dependency" && e.external ? e.target === r.target : !e.external))
    .map((e) => [pos.get(e.source), pos.get(e.external ? "dep:" + e.target : e.target)]).filter(([a, b]) => a && b && a !== b);
  const rows = Math.max(1, ...cols.map((c) => Math.min(c.length, MAX)));
  const path = ([a, b]) => {
    const y1 = a.y + H / 2, y2 = b.y + H / 2;
    if (a.ci === b.ci) return `M${a.x + W} ${y1} C${a.x + W + 60} ${y1} ${b.x + W + 60} ${y2} ${b.x + W} ${y2}`;
    const x1 = a.ci > b.ci ? a.x : a.x + W, x2 = a.ci > b.ci ? b.x + W : b.x, m = (x1 + x2) / 2;
    return `M${x1} ${y1} C${m} ${y1} ${m} ${y2} ${x2} ${y2}`;
  };
  const short = (t) => (t.length > 34 ? "…" + t.slice(-33) : t);
  const svg = s("svg", { class: "graph", viewBox: `0 0 ${3 * W + 2 * GX + 20} ${TOP + rows * (H + 10)}`, role: "img",
    "aria-label": `Import graph of the affected modules (${LABEL}). Arrows point from importer to imported.` },
    s("defs", {}, s("marker", { id: "arr", viewBox: "0 0 8 8", refX: "7", refY: "4", markerWidth: "7", markerHeight: "7", orient: "auto" }, s("path", { d: "M0 0L8 4L0 8z", class: "arrowhead" }))),
    heads.map((t, i) => s("text", { class: "gh", x: 10 + i * (W + GX), y: 14 }, t)),
    links.map((l) => s("path", { class: "ge", d: path(l), "marker-end": "url(#arr)" })),
    [...pos.values()].map((n) => s("g", {}, s("title", {}, `${n.label} (${n.role})`),
      s("rect", { class: `gn gn-${n.role}`, x: n.x, y: n.y, width: W, height: H, rx: 3 }),
      s("text", { class: "gt", x: n.x + 8, y: n.y + 16 }, short(n.label)))));
  return h("div", {}, h("div", { class: "scroll" }, svg),
    h("p", { class: "muted" }, `${LABEL}. Arrows point from importer to imported.`, hidden ? ` Showing ${MAX} per column; ${hidden} more modules are in the list.` : ""));
}

function blastResult(g, r) {
  const roles = new Map();
  for (const [role, list] of [["transitive", r.transitive], ["possible", r.possible], ["direct", r.direct], ["changed", r.changed]]) list.forEach((p) => roles.set(p, role));
  const nf = {};
  r.findings.forEach((f) => (nf[f.file] = (nf[f.file] || 0) + 1));
  const stat = (n, t) => h("div", {}, h("b", {}, n), t);
  const order = ["changed", "direct", "possible", "transitive"];
  const rows = [...roles].sort((a, b) => order.indexOf(a[1]) - order.indexOf(b[1]) || (a[0] < b[0] ? -1 : 1));
  return [
    h("h2", {}, `Affected by: ${KINDS[r.kind]}, ${r.target}`),
    h("div", { class: "counts", "aria-label": "Affected counts" }, stat(r.direct.length, "direct"), r.possible.length ? stat(r.possible.length, "possible") : null,
      stat(r.transitive.length, "transitive"), stat(r.findings.length, "findings"), stat(r.entry_points.length, "entry points")),
    !(r.direct.length + r.possible.length + r.transitive.length) ? h("p", {}, "No other module is predicted to break: nothing in the static import graph imports this. Dynamic imports, re-exports and non-Python references are not visible, so this is not proof it is safe.") : null,
    h("h2", {}, "Affected modules"),
    rows.length ? h("div", { class: "scroll" }, h("table", { class: "bt" }, h("thead", {}, h("tr", {}, ["Module", "Role", "Findings"].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, rows.map(([p, role]) => h("tr", {}, h("td", { class: "mono" }, p), h("td", {}, chips([role])), h("td", {}, nf[p] || "")))))) : null,
    h("h2", {}, "Graph of affected modules"), blastGraph(g, r, roles),
    r.findings.length ? [h("h2", {}, "Findings in affected files"), h("ul", {}, r.findings.map((f) => h("li", {}, sev(f.severity), " ",
      h("a", { href: `#/findings/${f.index}` }, `${f.file}:${f.line}`), f.status === "removed" ? " (file would be deleted)" : "")))] : null,
    r.entry_points.length ? [h("h2", {}, "Entry points reached"), h("ul", {}, r.entry_points.map((e) => h("li", {}, chips([e.kind]), h("span", { class: "mono" }, e.path), e.detail ? " " + e.detail : "")))] : null,
    r.referenced_by && r.referenced_by.length ? [h("h2", {}, "Also named in non-Python files"), h("ul", {}, r.referenced_by.map((p) => h("li", {}, p)))] : null,
    r.limits.length ? [h("h2", {}, "Limits of this prediction"), h("ul", {}, r.limits.map((l) => h("li", {}, l)))] : null,
  ];
}

async function blast() {
  document.title = "Blast Radius - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  if (bl.run !== state.runId) Object.assign(bl, { run: state.runId, path: "", dep: "", fn: "", result: null, err: "" });
  let g;
  try { g = await loadGraph(); } catch (e) {
    return $view.replaceChildren(h("h1", {}, "Blast Radius"), h("p", { class: "err" }, "No import graph for this run: " + e.message + ". Scan the repository again."));
  }
  $view.replaceChildren(h("h1", {}, "Blast Radius"),
    h("p", { class: "predicted", role: "note" }, h("b", {}, bl.result?.label || LABEL), ". Predicted from static imports in the stored graph. No code was run and nothing was re-scanned."),
    h("p", { class: "muted" }, "Pick a change to see which modules, findings and entry points it could break."),
    blastForm(g), bl.err ? h("p", { class: "err", role: "alert" }, "Failed: " + bl.err) : "", bl.result ? h("div", {}, blastResult(g, bl.result)) : "");
}

// ---- router + keyboard ----
async function route() {
  const [, page, arg] = location.hash.split("/");
  for (const [id, p] of [["nav-overview", ""], ["nav-findings", "findings"], ["nav-blast", "blast"], ["nav-insights", "insights"], ["nav-roadmap", "roadmap"], ["nav-compare", "compare"], ["nav-sandbox", "sandbox"]]) {
    const a = document.getElementById(id); (page || "") === p ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  }
  document.getElementById("runlabel").textContent = state.runId ? "run " + state.runId.slice(0, 8) : "";
  if (page === "findings") await centre(arg); else if (page === "blast") await blast(); else if (page === "insights") await insights({ h, api, sev, $view, state, loadRun }, arg); else if (page === "roadmap") await roadmap({ h, api, $view, state, loadRun }); else if (page === "compare") await compare({ h, api, $view, state }); else if (page === "sandbox") await sandbox({ h, api, $view, state, loadRun }); else await overview();
  document.getElementById("runlabel").textContent = state.runId ? "run " + state.runId.slice(0, 8) : "";
}
window.addEventListener("hashchange", () => route());

document.addEventListener("keydown", (e) => {
  const t = e.target;
  if (e.key === "Escape" && location.hash.startsWith("#/findings/")) return void (location.hash = "#/findings");
  if (/^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName) || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "/") { const q = document.getElementById("q"); if (q) { e.preventDefault(); q.focus(); } return; }
  if (!location.hash.startsWith("#/findings")) return;
  const rows = [...document.querySelectorAll("tbody tr")];
  const cur = rows.findIndex((r) => r.getAttribute("aria-selected") === "true");
  if (e.key === "j" || e.key === "k") { const n = rows[Math.max(0, Math.min(rows.length - 1, cur + (e.key === "j" ? 1 : -1)))]; if (n) { location.hash = `#/findings/${n.dataset.idx}`; } }
});

route();
