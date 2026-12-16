import { insights } from "./insights.js";
import { flow } from "./flow.js";
import { roadmap, compare, sandbox, tutorControl, reportLink } from "./reports.js";
import { DEMO, INSTALL, demoApi, demoRunId } from "./demo.js";
// All scanner text goes through textContent (h() below); there is no innerHTML anywhere.
const SEV = ["critical", "high", "medium", "low", "info"];
const $view = document.getElementById("view");
const state = { runId: DEMO ? null : localStorage.getItem("crashlab.run"), run: null, findings: [], filter: { sev: "", src: "", cat: "", multi: false, q: "" } };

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
  if (DEMO) return demoApi(path, opts);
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
const SCANNERS = [["Semgrep", "unsafe code patterns"], ["Bandit", "Python security issues"], ["Gitleaks", "secrets committed to the repo"], ["OSV", "dependencies with known CVEs"]];
const EXAMPLE_REPO = "https://github.com/appsecco/dvna"; // a deliberately vulnerable Node app, public
const fmtSize = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

// Import then scan, with a live panel instead of a frozen button. `root` is replaced; failure rebuilds the forms with the error.
function intake() {
  const root = h("div", { class: "intake" });
  const post = (path, body) => api(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  async function go(start) {
    const t0 = Date.now(), clock = h("b", { class: "mono" }, "0 s"), phase = h("p", { class: "phase" }, "Importing the repository");
    root.replaceChildren(h("div", { class: "progress", role: "status" }, h("h2", {}, "Scanning"), phase,
      h("ul", { class: "scanlist" }, SCANNERS.map(([n, d]) => h("li", {}, h("b", {}, n), h("span", { class: "muted" }, d)))),
      h("p", { class: "muted" }, "Elapsed ", clock, ". Large repositories can take a few minutes.")));
    const tick = setInterval(() => { clock.textContent = Math.round((Date.now() - t0) / 1000) + " s"; }, 1000);
    try {
      const imp = await start();
      phase.textContent = "Running the scanners";
      const run = await post("/runs", { import_id: imp.import_id });
      setRun(run.run_id); route();
    } catch (err) { show("Scan failed: " + err.message + ". Check the file or URL and try again."); }
    finally { clearInterval(tick); }
  }

  function show(error) {
    const msg = h("p", { class: error ? "err" : "muted", role: "status" }, error || "");
    const input = h("input", { type: "file", accept: ".zip", id: "zip", class: "sr" });
    const zbtn = h("button", { class: "primary", type: "submit", disabled: true }, "Scan this ZIP");
    const dt = h("b", { class: "drop-t" }, "Drop a repository ZIP here"), ds = h("span", { class: "muted" }, "or click to choose a file");
    const pick = (f) => {
      if (!f || !/\.zip$/i.test(f.name)) { msg.className = "err"; msg.textContent = "That is not a .zip file. Zip the repository folder and try again."; zbtn.disabled = true; return; }
      msg.textContent = ""; dt.textContent = f.name; ds.textContent = fmtSize(f.size) + ". Click to choose a different file."; zbtn.disabled = false;
    };
    const drop = h("label", { class: "drop", for: "zip",
      ondragover: (e) => { e.preventDefault(); drop.classList.add("over"); }, ondragleave: () => drop.classList.remove("over"),
      ondrop: (e) => { e.preventDefault(); drop.classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) { input.files = e.dataTransfer.files; pick(f); } } }, dt, ds);
    input.addEventListener("change", () => pick(input.files[0]));
    const zip = h("form", { onsubmit: (e) => { e.preventDefault(); go(() => { const fd = new FormData(); fd.append("file", input.files[0]); return api("/imports", { method: "POST", body: fd }); }); } },
      input, drop, h("div", { class: "row end" }, zbtn));

    const url = h("input", { type: "url", id: "giturl", required: true, placeholder: "https://github.com/owner/repo" });
    const gbtn = h("button", { class: "primary", type: "submit" }, "Clone and scan");
    const git = h("form", { hidden: true, onsubmit: (e) => { e.preventDefault(); go(() => post("/imports/github", { url: url.value.trim() })); } },
      h("label", { for: "giturl" }, "Public GitHub repository, https only"),
      h("div", { class: "row" }, url, gbtn),
      h("p", { class: "muted" }, "No repository to hand? ", h("button", { type: "button", class: "link", onclick: () => { url.value = EXAMPLE_REPO; url.focus(); } }, "Use a deliberately vulnerable example"), "."));

    const tabs = [["ZIP file", zip], ["GitHub URL", git]].map(([name, panel], i) => {
      const b = h("button", { type: "button", role: "tab", "aria-selected": String(i === 0), onclick: () => {
        tabs.forEach((t, j) => { t.setAttribute("aria-selected", String(i === j)); });
        zip.hidden = i !== 0; git.hidden = i !== 1; msg.textContent = ""; } }, name);
      return b;
    });
    root.replaceChildren(h("div", { class: "tabs", role: "tablist", "aria-label": "Where the repository comes from" }, tabs), zip, git, msg);
  }
  show();
  return root;
}

// Decorative: a dependency graph with the logo's crack through it. No data, so aria-hidden.
function crackArt() {
  const N = [[56, 48, ""], [150, 28, ""], [254, 64, ""], [104, 128, "high"], [214, 142, "critical"], [310, 186, ""], [64, 214, "medium"], [160, 246, ""], [262, 262, ""]];
  const E = [[0, 1], [1, 2], [0, 3], [1, 3], [1, 4], [2, 4], [2, 5], [3, 4], [3, 6], [4, 5], [4, 7], [6, 7], [7, 8], [5, 8], [4, 8]];
  return s("svg", { class: "art", viewBox: "0 0 360 300", "aria-hidden": "true", focusable: "false" },
    E.map(([a, b]) => s("line", { class: "edge", x1: N[a][0], y1: N[a][1], x2: N[b][0], y2: N[b][1] })),
    s("path", { class: "crack", pathLength: "1", d: "M188 0 L168 58 L204 108 L172 168 L206 226 L184 300", fill: "none" }),
    N.map(([x, y, k]) => s("circle", { class: "node" + (k ? " n-" + k : ""), cx: x, cy: y, r: k ? 9 : 6 })));
}

function lastScan() {
  const { findings, run } = state, urgent = findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  return h("section", { class: "last", "aria-label": "Your last scan" },
    h("h2", {}, "Your last scan"),
    h("p", {}, h("span", { class: "mono" }, "run " + state.runId.slice(0, 8)), ` found ${findings.length} ${findings.length === 1 ? "finding" : "findings"}, ${urgent} critical or high.`),
    run.scanner_errors && Object.keys(run.scanner_errors).length ? h("p", { class: "muted" }, `${Object.keys(run.scanner_errors).length} scanner(s) did not run.`) : null,
    h("a", { class: "btn", href: "#/" }, "Open results"));
}

function landing(last) {
  return h("div", { class: "landing" },
    h("section", { class: "intro" },
      h("h1", {}, "See what's weak in a repository, and what a change would break."),
      h("p", { class: "lede" }, "Four scanners look for security problems. A dependency graph shows what each fix touches. Nothing in the repository is ever run."),
      last ? lastScan() : null,
      intake()),
    h("aside", { class: "stage", "aria-label": "What a scan covers" }, crackArt(),
      h("ul", { class: "scanlist" }, SCANNERS.map(([n, d]) => h("li", {}, h("b", {}, n), h("span", { class: "muted" }, d)))),
      h("p", { class: "muted fine" }, "The server clones with hooks off and no LFS, then deletes the copy after the scan. Every finding is labelled STATIC or MEASURED.")));
}

function skipped(run) {
  const out = Object.entries(run.scanner_errors).map(([tool, why]) => h("li", {}, h("b", {}, tool), ": not run (", why, ")"));
  if (!out.length) return h("p", { class: "muted" }, "All four scanners ran (semgrep, bandit, gitleaks, osv).");
  return h("div", { class: "notice", role: "note" }, h("h2", {}, `${out.length} of 4 scanners did not run`),
    h("p", { class: "muted" }, "Results below are incomplete. Missing scanners found nothing because they never looked."), h("ul", {}, out));
}

// Files worth opening first: severity-weighted, one row per file, linked to its worst finding.
const WEIGHT = { critical: 16, high: 8, medium: 4, low: 2, info: 0.25 };
function fixFirst(findings) {
  const g = new Map();
  for (const f of findings) {
    const e = g.get(f.file) || { file: f.file, score: 0, by: {}, worst: f };
    e.score += WEIGHT[f.severity] ?? 0; e.by[f.severity] = (e.by[f.severity] || 0) + 1;
    if ((WEIGHT[f.severity] ?? 0) > (WEIGHT[e.worst.severity] ?? 0)) e.worst = f;
    g.set(f.file, e);
  }
  const top = [...g.values()].sort((a, b) => b.score - a.score).slice(0, 5);
  return h("ol", { class: "fixfirst" }, top.map((e) => h("li", {},
    h("a", { class: "mono", href: `#/findings/${e.worst.idx}` }, e.file),
    h("span", { class: "pips" }, SEV.filter((k) => e.by[k]).map((k) => h("span", { class: `sev sev-${k}` }, `${e.by[k]} ${k}`))))));
}

async function overview() {
  document.title = "Overview - CrashLab";
  if (!(await loadRun())) return $view.replaceChildren(landing(false));
  const { run, findings } = state;
  const by = Object.fromEntries(SEV.map((k) => [k, findings.filter((f) => f.severity === k).length]));
  const urgent = by.critical + by.high;
  $view.replaceChildren(...[
    h("div", { class: "hero" },
      h("div", { class: "hero-head" },
        h("div", {}, h("div", { class: "hero-n" }, findings.length), h("div", { class: "hero-t" }, findings.length === 1 ? "finding in this repository" : "findings in this repository")),
        h("p", { class: "verdict" }, findings.length ? (urgent ? `${urgent} critical or high. Start there.` : "Nothing critical or high. Review the rest at your pace.") : "No findings from the scanners that ran.")),
      sevBar(by, findings.length),
      h("div", { class: "counts", "aria-label": "Findings by severity" }, SEV.map((k) => h("div", {}, h("b", { class: `sev-${k}` }, by[k]), k)))),
    skipped(run),
    findings.length ? [h("h2", {}, "Fix first"), fixFirst(findings),
      h("h2", {}, "Top findings by priority"), findingsTable(findings.slice(0, 10), false),
      findings.length > 10 ? h("p", {}, h("a", { href: "#/findings" }, `All ${findings.length} findings`)) : []]
      : h("p", {}, `0 findings. Scanners that ran: ${["semgrep", "bandit", "gitleaks", "osv"].filter((t) => !(t in run.scanner_errors)).join(", ") || "none"}.`),
    h("p", {}, reportLink(h, state.runId), " ", h("a", { href: "#/new" }, "New scan")),
    h("details", { class: "another" }, h("summary", {}, "Scan another repository"), intake())].flat());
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
    h("div", { class: "row filters" }, q, select("Severity", "sev", SEV.filter((s) => all.some((f) => f.severity === s))), select("Source", "src", uniq(sources)),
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
    h("p", { class: "predicted", role: "note" }, h("b", {}, "Predicted, no code run"), h("span", {}, "Built from the static imports stored with this run. Nothing was executed or re-scanned.")),
    h("p", { class: "muted" }, "Pick a change to see which modules, findings and entry points it could break."),
    blastForm(g), bl.err ? h("p", { class: "err", role: "alert" }, "Failed: " + bl.err) : "", bl.result ? h("div", {}, blastResult(g, bl.result)) : "");
}

// ---- router + keyboard ----
async function setupNotice() {
  if (DEMO) { document.getElementById("setup")?.remove(); $view.before(h("div", { id: "setup", class: "notice", role: "status" }, h("p", { class: "muted" }, "Demo: one real scan of a public sample repo (Vulnerable-Flask-App). Scanning your own ZIP or URL, the Sandbox tab and What-If on other files need CrashLab running on your Windows PC (Python 3.12 + uv, Node 18+; Docker for the Sandbox). ", h("a", { href: INSTALL }, "How to install")))); return; }
  let s; try { s = await api("/setup"); } catch { return; }
  const bits = [];
  const missing = Object.entries(s.tools).filter(([, ok]) => !ok).map(([k]) => k);
  if (s.fetch.state === "running") bits.push("First-run setup is downloading scanners (" + missing.join(", ") + "). Scans started now will skip them; re-scan when this clears.");
  else if (s.fetch.state === "failed") bits.push("First-run download failed: " + (s.fetch.error || "unknown") + ". Check your internet connection and restart the API, or run scripts/fetch_tools.py and scripts/fetch_rules.py.");
  else if (missing.length) bits.push("Scanners not installed: " + missing.join(", ") + ".");
  if (!s.sandbox) bits.push("Measured tests (Sandbox tab) are off: they need Docker running. Static analysis works without it.");
  document.getElementById("setup")?.remove();
  if (bits.length) $view.before(h("div", { id: "setup", class: "notice", role: "status" }, ...bits.map((b) => h("p", { class: "muted" }, b))));
  if (s.fetch.state === "running") setTimeout(setupNotice, 4000);
}

async function route() {
  const [, page, arg] = location.hash.split("/");
  for (const [id, p] of [["nav-overview", ""], ["nav-findings", "findings"], ["nav-blast", "blast"], ["nav-insights", "insights"], ["nav-roadmap", "roadmap"], ["nav-compare", "compare"], ["nav-sandbox", "sandbox"], ["nav-flow", "flow"]]) {
    const a = document.getElementById(id); (page || "") === p ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  }
  document.getElementById("runlabel").textContent = state.runId ? "run " + state.runId.slice(0, 8) : "";
  if (page === "new") { document.title = "New scan - CrashLab"; $view.replaceChildren(landing(await loadRun())); } else if (page === "findings") await centre(arg); else if (page === "blast") await blast(); else if (page === "insights") await insights({ h, api, sev, $view, state, loadRun }, arg); else if (page === "roadmap") await roadmap({ h, api, $view, state, loadRun }); else if (page === "compare") await compare({ h, api, $view, state }); else if (page === "sandbox") await sandbox({ h, api, $view, state, loadRun }); else if (page === "flow") await flow({ h, api, $view, state, loadRun }); else await overview();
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

if (DEMO) state.runId = await demoRunId();
route();
setupNotice();
