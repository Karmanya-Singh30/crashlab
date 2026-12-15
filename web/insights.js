// Generic Insights view: renders any engine Result {title,label,summary,metrics,items,error}. No innerHTML.
export async function insights({ h, api, sev, $view, state, loadRun }, engine) {
  document.title = "Insights - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  let list;
  try { list = await api(`/runs/${state.runId}/analyses`); } catch (e) {
    return $view.replaceChildren(h("h1", {}, "Insights"), h("p", { class: "err" }, "Could not load analyses: " + e.message));
  }
  if (!list.length) return $view.replaceChildren(h("h1", {}, "Insights"), h("p", { class: "muted" }, "No analyses are stored for this run. Runs scanned before analyses existed have none. ", h("a", { href: "#/new" }, "Scan the repository again"), "."));
  const cur = list.find((r) => r.engine === engine) || list[0];
  const tabs = h("nav", { class: "engines", "aria-label": "Engines" }, list.map((r) =>
    h("a", { href: `#/insights/${r.engine}`, "aria-current": r === cur ? "page" : null }, r.title || r.engine,
      r.error ? h("span", { class: "count" }, "failed") : r.items.length ? h("span", { class: "count" }, r.items.length) : null)));
  const body = cur.error ? h("p", { class: "err", role: "alert" }, "This engine failed: " + cur.error) : h("div", {},
    h("p", { class: "predicted", role: "note" }, h("b", {}, cur.label)),
    cur.summary ? h("p", { class: "summary" }, cur.summary) : "",
    Object.keys(cur.metrics).length ? h("dl", { class: "metrics" }, Object.entries(cur.metrics).map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))) : "",
    cur.items.length ? h("div", { class: "scroll" }, h("table", { class: "it" },
      h("thead", {}, h("tr", {}, ["Severity", "Item", "Where", "Detail"].map((c) => h("th", {}, c)))),
      h("tbody", {}, cur.items.map((i) => h("tr", {}, h("td", {}, sev(i.severity)), h("td", {}, i.title),
        h("td", { class: "mono" }, i.path ? i.path + (i.line ? ":" + i.line : "") : ""), h("td", {}, i.detail)))))) : h("p", { class: "muted" }, "This engine found nothing to report in the stored scan."));
  $view.replaceChildren(h("h1", {}, "Insights"), tabs, body);
  tabs.querySelector("[aria-current]")?.scrollIntoView({ inline: "center", block: "nearest" });
}
