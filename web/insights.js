// Generic Insights view: renders any engine Result {title,label,summary,metrics,items,error}. No innerHTML.
export async function insights({ h, api, sev, $view, state, loadRun }, engine) {
  document.title = "Insights - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  let list;
  try { list = await api(`/runs/${state.runId}/analyses`); } catch (e) {
    return $view.replaceChildren(h("h1", {}, "Insights"), h("p", { class: "err" }, "Could not load analyses: " + e.message));
  }
  if (!list.length) return $view.replaceChildren(h("h1", {}, "Insights"), h("p", { class: "muted" }, "No analyses stored for this run. Scan the repository again."));
  const cur = list.find((r) => r.engine === engine) || list[0];
  const tabs = h("nav", { class: "tabs", "aria-label": "Engines" }, list.map((r) =>
    h("a", { href: `#/insights/${r.engine}`, "aria-current": r === cur ? "page" : null }, r.title || r.engine)));
  const body = cur.error ? h("p", { class: "err", role: "alert" }, "This engine failed: " + cur.error) : h("div", {},
    h("p", { class: "predicted", role: "note" }, h("b", {}, cur.label)),
    cur.summary ? h("p", {}, cur.summary) : "",
    Object.keys(cur.metrics).length ? h("dl", { class: "metrics" }, Object.entries(cur.metrics).map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))) : "",
    cur.items.length ? h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Severity", "Item", "Where", "Detail"].map((c) => h("th", {}, c)))),
      h("tbody", {}, cur.items.map((i) => h("tr", {}, h("td", {}, sev(i.severity)), h("td", {}, i.title),
        h("td", { class: "mono" }, i.path ? i.path + (i.line ? ":" + i.line : "") : ""), h("td", {}, i.detail)))))) : h("p", { class: "muted" }, "Nothing to report."));
  $view.replaceChildren(h("h1", {}, "Insights"), tabs, body);
}
