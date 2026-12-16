// Flow tab: the uploaded repo as an animated import diagram. Click a box, "Remove this", and the
// predicted break spreads along the imports (POST /runs/{id}/what-if; nothing is run). Text goes
// through textContent / setAttribute; no innerHTML.
const NS = "http://www.w3.org/2000/svg";
const MAX_FILES = 60, MAX_EXT = 8, COL = 240, BOX_W = 196, ROW = 32, BOX_H = 24, PAD = 16;
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null && v !== false) el.setAttribute(k, v);
  for (const k of kids.flat()) if (k != null) el.append(k.nodeType ? k : document.createTextNode(String(k)));
  return el;
}
const clip = (t, n) => (t.length > n ? "…" + t.slice(t.length - n + 1) : t);

// Columns by import depth: files nobody imports are on the left, what they import to the right.
function layout(graph, findings) {
  const entry = new Set((graph.entry_points || []).map((e) => e.path));
  const deg = new Map(), out = new Map();
  const internal = graph.edges.filter((e) => !e.external);
  for (const e of internal) {
    deg.set(e.source, (deg.get(e.source) || 0) + 1);
    deg.set(e.target, (deg.get(e.target) || 0) + 1);
  }
  let nodes = graph.nodes.map((n) => n.path);
  const hidden = Math.max(0, nodes.length - MAX_FILES);
  if (hidden) nodes = nodes.sort((a, b) => (deg.get(b) || 0) - (deg.get(a) || 0)).slice(0, MAX_FILES);
  const keep = new Set(nodes);
  const edges = internal.filter((e) => keep.has(e.source) && keep.has(e.target));
  for (const e of edges) (out.get(e.source) || out.set(e.source, []).get(e.source)).push(e.target);
  const inc = new Set(edges.map((e) => e.target));
  const depth = new Map();
  const bfs = (roots) => {
    let q = roots.filter((r) => !depth.has(r));
    q.forEach((r) => depth.set(r, 0));
    while (q.length) {
      const nx = [];
      for (const u of q) for (const v of out.get(u) || []) if (!depth.has(v)) { depth.set(v, depth.get(u) + 1); nx.push(v); }
      q = nx;
    }
  };
  bfs(nodes.filter((n) => !inc.has(n)));
  for (const n of nodes) if (!depth.has(n)) bfs([n]); // cycles
  const maxD = Math.max(0, ...depth.values());
  const extCount = new Map();
  for (const e of graph.edges) if (e.external && keep.has(e.source)) extCount.set(e.target, (extCount.get(e.target) || 0) + 1);
  const exts = [...extCount].sort((a, b) => b[1] - a[1]).slice(0, MAX_EXT).map(([n]) => n);
  const extKeep = new Set(exts);
  const extEdges = graph.edges.filter((e) => e.external && keep.has(e.source) && extKeep.has(e.target));

  const worst = new Map();
  for (const f of findings) {
    const r = SEV_RANK[f.severity || f.evidence?.[0]?.severity] ?? 0;
    if (f.file && r > (worst.get(f.file) ?? -1)) worst.set(f.file, r);
  }
  const cols = [];
  const place = new Map();
  const add = (id, label, col, extra) => {
    (cols[col] ||= []).push(id);
    place.set(id, { id, label, col, row: cols[col].length - 1, ...extra });
  };
  nodes.sort();
  for (const n of nodes) add(n, n, depth.get(n), { kind: "file", entry: entry.has(n), sev: worst.get(n) });
  for (const x of exts) add("ext:" + x, x, maxD + 1, { kind: "ext" });
  const links = [...edges.map((e) => [e.source, e.target]), ...extEdges.map((e) => [e.source, "ext:" + e.target])];
  return { place, links, ncols: cols.length, nrows: Math.max(1, ...cols.map((c) => c.length)), hidden };
}

export async function flow({ h, api, $view, state, loadRun }) {
  document.title = "Flow - CrashLab";
  const have = await loadRun();
  $view.replaceChildren();
  const head = h("h2", {}, "Flow");
  if (!have) {
    $view.append(head, h("p", { class: "muted" }, "Scan a ZIP, folder or GitHub URL first. Its imports are drawn here as an animated diagram."),
      h("a", { href: "#/new" }, "New scan"));
    return;
  }
  let graph, failed = null;
  try { graph = await api(`/runs/${state.runId}/graph`); } catch (e) { failed = e.message; }
  if (failed) {
    $view.append(head, h("p", { class: "err", role: "alert" }, "Could not load the import graph: " + failed));
    return;
  }
  if (!graph || !graph.nodes?.length) {
    $view.append(head, h("p", { class: "muted" }, "No import graph for this run: no Python or JavaScript files were parsed."));
    return;
  }
  const L = layout(graph, state.findings || []);
  const W = PAD * 2 + (L.ncols - 1) * COL + BOX_W, H = PAD * 2 + L.nrows * ROW;
  const pos = (id) => { const p = L.place.get(id); return { x: PAD + p.col * COL, y: PAD + p.row * ROW }; };

  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "flowsvg", role: "img", "aria-label": "Import diagram of the scanned repo" });
  const edgeEls = [];
  for (const [a, b] of L.links) {
    const A = pos(a), B = pos(b), x1 = A.x + BOX_W, y1 = A.y + BOX_H / 2, x2 = B.x, y2 = B.y + BOX_H / 2;
    const back = x2 <= x1;
    const dx = back ? 70 : Math.max(40, (x2 - x1) / 2);
    const d = `M${x1} ${y1} C${x1 + dx} ${y1} ${x2 - dx} ${y2} ${x2} ${y2}`;
    const el = s("path", { d, class: "fedge", pathLength: 1 });
    el.style.setProperty("--d", L.place.get(a).col * 0.35 + "s"); // CSSOM, not a style attribute: CSP is style-src 'self'
    svg.append(el);
    edgeEls.push({ a, b, el });
  }
  const nodeEls = new Map();
  for (const p of L.place.values()) {
    const { x, y } = pos(p.id);
    const g = s("g", { class: `fnode ${p.kind}${p.entry ? " entry" : ""}${p.sev != null ? " sev" + p.sev : ""}`, tabindex: 0, role: "button",
      "aria-label": p.label }, s("title", {}, p.label), s("rect", { x, y, width: BOX_W, height: BOX_H, rx: 5 }),
      s("text", { x: x + 8, y: y + 16 }, clip(p.label, 28)));
    g.style.setProperty("--d", p.col * 0.35 + "s");
    g.addEventListener("click", () => pick(p));
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(p); } });
    svg.append(g);
    nodeEls.set(p.id, g);
  }

  const panel = h("aside", { class: "fpanel" });
  const scroller = h("div", { class: "fscroll" }, svg);
  const wrap = h("div", { class: "flowwrap play" }, scroller, panel);
  const replay = h("button", { type: "button", onclick: () => { clear(); wrap.classList.remove("play"); void wrap.offsetWidth; wrap.classList.add("play"); } }, "Replay");
  const reset = h("button", { type: "button", onclick: () => { selected = null; clear(); showHelp(); } }, "Reset");
  const legend = h("p", { class: "muted flegend" }, "Files you can import are drawn left to right: a file points at what it imports. Orange outline = has findings. Click a box to remove it and see what breaks.",
    L.hidden ? ` Showing the ${MAX_FILES} most connected of ${graph.nodes.length} files.` : "");
  $view.append(head, h("p", {}, replay, " ", reset), legend, wrap);

  function clear() {
    wrap.classList.remove("hit");
    for (const g of nodeEls.values()) g.classList.remove("sel", "gone", "direct", "trans");
    for (const e of edgeEls) e.el.classList.remove("hot");
  }
  function showHelp() {
    panel.replaceChildren(h("p", { class: "muted" }, "Nothing selected. Click a box."));
  }
  showHelp();

  let busy = false, selected = null;
  function pick(p) {
    selected = p.id;
    clear();
    nodeEls.get(p.id).classList.add("sel");
    const ext = p.kind === "ext";
    const btn = h("button", { type: "button", class: "danger", onclick: () => remove(p, ext, btn, out) }, "Remove this");
    const out = h("div", { class: "fout" });
    const imports = L.links.filter(([a]) => a === p.id).length, importedBy = L.links.filter(([, b]) => b === p.id).length;
    panel.replaceChildren(h("h3", {}, p.label), h("p", { class: "muted" }, ext ? "External package" : "File", `: imports ${imports}, imported by ${importedBy}.`), btn, out);
  }
  async function remove(p, ext, btn, out) {
    if (busy) return;
    busy = true; btn.disabled = true; out.textContent = "Predicting…";
    const name = ext ? p.label : null;
    const body = ext ? { kind: "remove_dependency", name } : { kind: "delete_file", path: p.id };
    let r;
    try {
      r = await api(`/runs/${state.runId}/what-if`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    } catch (e) {
      out.textContent = "Could not predict: " + e.message; busy = false; btn.disabled = false; return;
    }
    busy = false; btn.disabled = false;
    if (selected !== p.id) return; // another box was picked while this was in flight: drop the stale answer
    clear();
    nodeEls.get(p.id).classList.add("sel");
    wrap.classList.add("hit");
    const changed = new Set(ext ? [p.id] : (r.changed?.length ? r.changed : [p.id]));
    const direct = new Set(r.direct || []), trans = new Set(r.transitive || []);
    const all = new Set([...changed, ...direct, ...trans]);
    const mark = (set, cls, base) => {
      let i = 0;
      for (const id of set) {
        const g = nodeEls.get(id) || nodeEls.get("ext:" + id);
        if (g) { g.style.setProperty("--b", (base + 0.12 * Math.min(i++, 12)) + "s"); g.classList.add(cls); }
      }
    };
    mark(ext ? new Set([p.id]) : changed, "gone", 0);
    mark(direct, "direct", 0.5);
    mark(trans, "trans", 1.1);
    for (const e of edgeEls) {
      const hit = all.has(e.b) || e.b === p.id ? all.has(e.a) || e.a === p.id : false;
      if (hit) e.el.classList.add("hot");
    }
    const list = (title, arr) => arr?.length ? [h("h4", {}, `${title} (${arr.length})`), h("ul", {}, arr.slice(0, 12).map((x) => h("li", {}, x)), arr.length > 12 ? h("li", { class: "muted" }, `+${arr.length - 12} more`) : null)] : [];
    const fr = r.findings || [];
    out.replaceChildren(
      h("p", { class: "fresult" }, `Removing ${p.label} breaks ${direct.size} file${direct.size === 1 ? "" : "s"} directly and ${trans.size} more through them.`),
      ...list("Break on import", r.direct), ...list("Break through those", r.transitive), ...list("Named by Dockerfile / CI / scripts", r.referenced_by),
      fr.length ? h("p", {}, `Findings: ${fr.filter((f) => f.status === "removed").length} removed, ${fr.filter((f) => f.status === "affected").length} affected.`) : null,
      (r.entry_points || []).length ? h("p", {}, "Entry points hit: ", r.entry_points.map((e) => e.path).join(", ")) : null,
      h("p", { class: "muted" }, r.label + ". ", (r.limits || []).join(" ")));
  }
}
