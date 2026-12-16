// Pipeline tab: the scan as a sequence of stages, each filled with the real numbers from the loaded run.
// Text goes through h() (textContent); no innerHTML.
// [scanner id (error key), evidence source, label]
const SCANNERS = [["semgrep", "semgrep", "Semgrep"], ["bandit", "bandit", "Bandit"], ["gitleaks", "gitleaks", "Gitleaks"], ["osv", "osv-scanner", "OSV"]];
const SEVS = ["critical", "high", "medium", "low", "info"];

export async function pipeline({ h, api, $view, state, loadRun }) {
  document.title = "Pipeline - CrashLab";
  const have = await loadRun();
  let graph = null, analyses = [], setup = null;
  if (have) {
    [graph, analyses] = await Promise.all([
      api(`/runs/${state.runId}/graph`).catch(() => null),
      api(`/runs/${state.runId}/analyses`).catch(() => []),
    ]);
  }
  setup = await api("/setup").catch(() => null);

  const fs = have ? state.findings : [];
  const errs = have ? state.run.scanner_errors || {} : {};
  const bySrc = {};
  let evCount = 0, multi = 0;
  for (const f of fs) {
    const srcs = new Set(f.evidence.map((e) => e.source));
    evCount += f.evidence.length;
    if (srcs.size > 1) multi++;
    for (const s of srcs) bySrc[s] = (bySrc[s] || 0) + 1;
  }
  const bySev = Object.fromEntries(SEVS.map((s) => [s, fs.filter((f) => (f.severity || f.evidence[0]?.severity) === s).length]));
  const n = (x) => (have ? String(x) : "-");
  const nodes = graph?.nodes?.length ?? 0, edges = graph?.edges?.length ?? 0;
  const engOk = analyses.filter((a) => !a.error).length;

  const stages = [
    { t: "Import", d: "Your ZIP, local folder or GitHub URL is copied into a private import. Paths are checked so nothing escapes it.",
      facts: [["run", have ? state.runId.slice(0, 8) : "-"]] },
    { t: "Scan", d: "Four scanners read the code. One failing never stops the rest; its error is recorded instead.",
      facts: SCANNERS.map(([id, src, label]) => [label, errs[id] ? "did not run" : have ? (bySrc[src] || 0) + " findings" : "-"]),
      warn: Object.entries(errs).map(([k, v]) => `${SCANNERS.find((x) => x[0] === k)?.[2] || k}: ${v}`) },
    { t: "Normalise", d: "Every scanner's output becomes one shape. Hits on the same spot from different tools merge into one finding with several pieces of evidence.",
      facts: [["evidence", n(evCount)], ["findings", n(fs.length)], ["confirmed by 2+ tools", n(multi)]] },
    { t: "Prioritise", d: "Each finding gets a severity, a confidence and a fix-first rank, with a short explanation of the risk.",
      facts: SEVS.filter((s) => bySev[s]).map((s) => [s, String(bySev[s])]) },
    { t: "Map", d: "Imports and dependencies become a graph, so you can see what a file or package touches (Blast Radius).",
      facts: [["files and packages", n(nodes)], ["links", n(edges)]] },
    { t: "Analyse", d: "Eight engines read the findings and the graph: quality, architecture, testing, performance, readiness, repo intel, config security, AI/ML. One crashing is recorded, not fatal.",
      facts: [["engines ok", have ? `${engOk} of ${analyses.length}` : "-"]],
      warn: analyses.filter((a) => a.error).map((a) => `${a.engine}: ${a.error}`) },
    { t: "Measure", d: "Optional. With Docker running, CrashLab runs the repo's own tests in a sandbox to check a fix really helps.",
      facts: [["sandbox", setup ? (setup.sandbox ? "on" : "off (needs Docker)") : "unknown"]], optional: !(setup && setup.sandbox) },
    { t: "Report", d: "Everything is saved to a local database and rendered in the tabs, plus a Markdown report you can download.",
      facts: [], link: have ? [`/api/runs/${state.runId}/report.md`, "Open report.md"] : null },
  ];

  const list = h("ol", { class: "pipe" });
  const play = () => {
    list.classList.remove("play"); void list.offsetWidth; list.classList.add("play");
  };
  stages.forEach((s, i) => {
    const det = h("details", { class: "stage" + (s.optional ? " opt" : "") + (s.warn?.length ? " warn" : ""), style: `--i:${i}` },
      h("summary", {}, h("span", { class: "step" }, String(i + 1)), h("span", { class: "st" }, s.t),
        h("span", { class: "sum muted" }, s.facts.slice(0, 3).map(([k, v]) => `${k} ${v}`).join("  ·  "))),
      h("div", { class: "body" }, h("p", {}, s.d),
        s.facts.length ? h("dl", {}, s.facts.flatMap(([k, v]) => [h("dt", {}, k), h("dd", { class: "mono" }, v)])) : null,
        ...(s.warn || []).map((w) => h("p", { class: "pwarn" }, w)),
        s.link ? h("a", { href: s.link[0], target: "_blank", rel: "noopener" }, s.link[1]) : null));
    list.append(h("li", {}, det));
  });

  $view.replaceChildren(
    h("h1", {}, "Pipeline"),
    h("p", { class: "muted" }, have ? "What happened to your code, in order. Numbers are from your latest scan; open a stage for detail." : "What happens to your code, in order. Run a scan to fill in the numbers."),
    h("p", {}, h("button", { class: "btn", onclick: play }, "Replay"), " ", have ? null : h("a", { href: "#/new" }, "New scan")),
    list);
  play();
}
