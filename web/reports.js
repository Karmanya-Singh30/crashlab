import { DEMO, demoReport } from "./demo.js";
// Roadmap, tutor, compare, sandbox views. Same rules as app.js: all text goes through h() (text nodes only).
const JSON_HDR = { "content-type": "application/json" };
const post = (api, path, body) => api(path, { method: "POST", headers: JSON_HDR, body: JSON.stringify(body) });
const loading = (h, what) => h("p", { class: "muted", role: "status" }, "Loading " + what + "...");
const table = (h, cols, rows, cls = "") => h("div", { class: "scroll" }, h("table", { class: "wrap " + cls },
  h("thead", {}, h("tr", {}, cols.map((c) => h("th", { scope: "col" }, c)))), h("tbody", {}, rows)));
export const reportLink = (h, id) => h("a", { href: DEMO ? demoReport : `/api/runs/${encodeURIComponent(id)}/report.md`, download: "crashlab-report.md" }, "Download report (Markdown)");

// ---- Tutor: lives inside the finding detail view ----
const LEVELS = ["beginner", "intermediate", "advanced"];
export function tutorControl({ h, api, state }, f) {
  const out = h("div", { "aria-live": "polite" });
  const sel = h("select", { id: "tutor-level" }, LEVELS.map((l) => h("option", { value: l }, l)));
  const btn = h("button", { type: "button", onclick: async () => {
    btn.disabled = true; out.replaceChildren(loading(h, "lesson"));
    try {
      const l = await api(`/runs/${state.runId}/tutor/${f.idx}?level=${encodeURIComponent(sel.value)}`);
      out.replaceChildren(h("p", { class: "note" }, "Rule-based lesson, no AI. Level: " + l.level + "."), h("h3", {}, l.title),
        ...[["What it is", l.what_it_is], ["Why it matters", l.why_it_matters], ["How to fix", l.how_to_fix], ["How to prevent", l.how_to_prevent]]
          .flatMap(([t, x]) => [h("h4", {}, t), h("p", {}, x)]),
        ...(l.further_reading.length ? [h("h4", {}, "Further reading"), h("ul", {}, l.further_reading.map((u) => h("li", {}, u)))] : []));
    } catch (e) { out.replaceChildren(h("p", { class: "err", role: "alert" }, "Could not load lesson: " + e.message)); }
    btn.disabled = false;
  } }, "Explain this finding");
  return h("div", {}, h("h2", {}, "Explain"), h("div", { class: "row" }, h("label", { for: "tutor-level" }, "Level ", sel), btn), out);
}

// ---- Roadmap ----
export async function roadmap({ h, api, $view, state, loadRun }) {
  document.title = "Roadmap - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  const head = h("h1", {}, "Roadmap");
  $view.replaceChildren(head, loading(h, "roadmap"));
  let steps;
  try { steps = await api(`/runs/${state.runId}/roadmap`); } catch (e) {
    return $view.replaceChildren(head, h("p", { class: "err", role: "alert" }, "Could not load roadmap: " + e.message));
  }
  $view.replaceChildren(head,
    h("p", { class: "muted" }, "Ordered, rule-based steps derived from stored findings and analyses (no AI). Effort: S small, M medium, L large."),
    h("p", {}, reportLink(h, state.runId)),
    steps.length ? table(h, ["#", "Step", "Why", "Effort", "Findings / files linked"], steps.map((s) => h("tr", {},
      h("td", {}, s.order), h("td", {}, h("b", {}, s.title), h("div", { class: "muted" }, s.impact)), h("td", {}, s.why),
      h("td", {}, ({ S: "S (small)", M: "M (medium)", L: "L (large)" })[s.effort] || s.effort), h("td", {}, s.refs.length))))
      : h("p", {}, "No steps: nothing in this run needs a roadmap item."));
}

// ---- Compare ----
const SEVS = ["critical", "high", "medium", "low", "info"];
const wording = (d) => (d < 0 ? `decreased by ${-d}` : d > 0 ? `increased by ${d}` : "no change");
export async function compare({ h, api, $view, state }) {
  document.title = "Compare - CrashLab";
  const after = h("input", { id: "cmp-after", required: true, value: state.runId || "", autocomplete: "off" });
  const before = h("input", { id: "cmp-before", required: true, autocomplete: "off" });
  const out = h("div", { "aria-live": "polite" });
  const btn = h("button", { class: "primary", type: "submit" }, "Compare runs");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); btn.disabled = true; out.replaceChildren(loading(h, "comparison"));
    try {
      const r = await api(`/compare?before=${encodeURIComponent(before.value.trim())}&after=${encodeURIComponent(after.value.trim())}`);
      out.replaceChildren(renderCompare(h, r));
    } catch (err) { out.replaceChildren(h("p", { class: "err", role: "alert" }, "Compare failed: " + err.message)); }
    btn.disabled = false;
  } }, h("div", { class: "row" }, h("label", { for: "cmp-before" }, "Before (older run id)", before), h("label", { for: "cmp-after" }, "After (newer run id)", after), btn));
  $view.replaceChildren(h("h1", {}, "Compare runs"),
    h("p", { class: "muted" }, "Static findings and analysis metrics only. Fewer findings is not proof the code is correct. The current run id is prefilled as After."),
    form, out);
}

function renderCompare(h, r) {
  const fl = (list, title) => [h("h2", {}, `${title} (${list.length})`), list.length ? table(h, ["Severity", "Finding", "Location"], list.map((f) => h("tr", {},
    h("td", {}, h("span", { class: `sev sev-${f.severity}` }, f.severity)), h("td", {}, f.category || f.evidence[0].rule_id), h("td", { class: "mono" }, `${f.file}:${f.line}`)))) : h("p", { class: "muted" }, "None.")];
  return [h("p", { class: "predicted", role: "note" }, h("b", {}, "Verdict (static, predicted): "), r.verdict || "no verdict"),
    h("h2", {}, "Findings by severity"),
    table(h, ["Severity", "Before", "After", "Change"], SEVS.map((s) => {
      const d = (r.severity_after[s] || 0) - (r.severity_before[s] || 0);
      return h("tr", {}, h("td", {}, h("span", { class: `sev sev-${s}` }, s)), h("td", {}, r.severity_before[s] || 0), h("td", {}, r.severity_after[s] || 0),
        h("td", {}, d < 0 ? `Improved: ${-d} fewer` : d > 0 ? `Worse: ${d} more` : "No change"));
    })),
    h("h2", {}, "Metric changes"),
    r.metric_deltas.length ? [table(h, ["Engine", "Metric", "Before", "After", "Change"], r.metric_deltas.map((m) => h("tr", {}, h("td", {}, m.engine), h("td", {}, m.metric),
      h("td", {}, m.before), h("td", {}, m.after), h("td", {}, wording(m.delta))))),
      h("p", { class: "muted" }, "Whether a metric moving up is better depends on the metric, so these say only increased or decreased.")]
      : h("p", { class: "muted" }, "No shared numeric metric changed."),
    fl(r.fixed, "Fixed"), fl(r.new, "New"), h("p", { class: "muted" }, `${r.unchanged.length} findings unchanged.`)];
}

// ---- Sandbox: measured results. Every call is a user action; nothing runs on page load except GET regression-tests. ----
const MEASURED = "measured (self-reported by the repo's own tests, in a locked-down container)";
function explain(e) {
  const m = e.message;
  if (/^sandbox (disabled|unavailable)|source copy not stored/.test(m)) return "Unavailable (409). Measured tests run in Docker. Start Docker Desktop, then re-import and re-scan so the source copy is kept. Everything static still works without it. Server said: " + m;
  return m;
}
const sres = (h, r) => `${r.passed} passed, ${r.failed} failed, ${r.errors} errors in ${r.duration_s}s${r.timed_out ? " (timed out)" : ""}${r.truncated ? " (output truncated)" : ""}`;

const FAULT_MODES = ["network_down", "disk_full", "slow_io", "clock_skew", "low_memory", "env_missing", "exception_in_dependency"];
const counts = (r) => `${r.passed} passed, ${r.failed} failed, ${r.errors} errors`;

export async function sandbox({ h, api, $view, state, loadRun }) {
  document.title = "Sandbox - CrashLab";
  if (!(await loadRun())) { location.hash = "#/"; return; }
  const status = h("p", { class: "muted", role: "status" }, "Sandbox status: not checked. These checks need Docker running on the machine hosting CrashLab; it is only probed when you run one below.");
  const fail = (box, e) => { box.replaceChildren(h("p", { class: "err", role: "alert" }, e.message.startsWith("Unavailable") ? e.message : "Failed: " + e.message)); };
  const call = async (box, btn, path, body, render) => {
    const btns = [...$view.querySelectorAll("form button")]; // one sandbox run at a time server-wide
    btns.forEach((b) => { b.disabled = true; }); box.replaceChildren(loading(h, "result (tests may take a while)"));
    try {
      const r = await post(api, path, body);
      status.textContent = "Sandbox status: enabled (the last call reached the container runner)."; box.replaceChildren(render(r));
    } catch (e) {
      const is409 = /^sandbox (disabled|unavailable)|source copy not stored/.test(e.message);
      if (is409) status.textContent = "Sandbox status: unavailable or no source copy for this run.";
      fail(box, new Error(is409 ? explain(e) : e.message));
    }
    btns.forEach((b) => { b.disabled = false; });
  };
  const mlabel = () => h("p", { class: "measured", role: "note" }, h("b", {}, MEASURED));

  // verify what-if
  const kind = h("select", { id: "v-kind" }, [["delete_file", "Delete a file"], ["remove_dependency", "Remove a dependency"]].map(([v, t]) => h("option", { value: v }, t)));
  const target = h("input", { id: "v-target", required: true, autocomplete: "off", placeholder: "src/utils.py or requests" });
  const vout = h("div", { "aria-live": "polite" });
  const vbtn = h("button", { class: "primary", type: "submit" }, "Run measured check");
  const vform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    const t = target.value.trim();
    call(vout, vbtn, `/runs/${state.runId}/verify-whatif`, { change: kind.value === "delete_file" ? { kind: kind.value, path: t } : { kind: kind.value, name: t } }, (r) => [
      mlabel(), h("p", {}, h("b", {}, "Verdict: "), r.verdict),
      table(h, ["Run", "Result"], [h("tr", {}, h("td", {}, "Baseline"), h("td", {}, sres(h, r.baseline))),
        h("tr", {}, h("td", {}, "After change"), h("td", {}, r.after ? sres(h, r.after) : "not run (baseline was not green)"))]),
      r.after ? h("p", {}, `Delta: ${r.after.passed - r.baseline.passed} passed, ${r.newly_failing} newly failing (a lower bound; stops at first failure).`) : "",
      h("p", {}, h("b", {}, "Prediction matched measurement: "), r.prediction_matched == null ? "not determined" : r.prediction_matched ? "yes" : "no",
        h("span", { class: "muted" }, " (the static prediction is labelled predicted; this run is measured)")),
      r.notes.length ? h("ul", {}, r.notes.map((n) => h("li", {}, n))) : ""]);
  } }, h("div", { class: "row" }, h("label", { for: "v-kind" }, "Change ", kind), h("label", { for: "v-target" }, "File path or dependency name ", target), vbtn));

  // fix arena
  const ta = h("textarea", { id: "a-json", rows: "8", required: true, spellcheck: "false", placeholder: '[{"id":"fix-1","description":"...","edits":[{"path":"a.py","new_content":"..."}]}]' });
  const aout = h("div", { "aria-live": "polite" });
  const abtn = h("button", { class: "primary", type: "submit" }, "Rank candidates");
  const aform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    let c;
    try { c = JSON.parse(ta.value); } catch (x) { return aout.replaceChildren(h("p", { class: "err", role: "alert" }, "Not valid JSON: " + x.message)); }
    if (!Array.isArray(c) || !c.length || c.length > 8) return aout.replaceChildren(h("p", { class: "err", role: "alert" }, "Provide a JSON array of 1 to 8 candidates."));
    call(aout, abtn, `/runs/${state.runId}/arena`, { candidates: c }, (r) => [mlabel(),
      h("p", {}, "Baseline: " + sres(h, r.baseline)),
      table(h, ["Rank", "Candidate", "Result", "New failures", "Regressed", "Diff lines", "Reasons"], r.candidates.map((x) => h("tr", {},
        h("td", {}, x.rank), h("td", {}, x.id, x.description ? h("div", { class: "muted" }, x.description) : ""), h("td", {}, sres(h, x.result)),
        h("td", {}, x.new_failures), h("td", {}, x.regressed ? "yes (fewer tests pass)" : "no"), h("td", {}, x.diff_lines), h("td", {}, x.reasons.join("; "))))),
      r.notes.length ? h("ul", {}, r.notes.map((n) => h("li", {}, n))) : ""]);
  } }, h("label", { for: "a-json" }, "Candidates as JSON (1 to 8; each has id, optional description, edits of path and new_content)", ta), h("div", { class: "row" }, abtn));

  // fault injection (modes mirror sandbox/faults.py MODES; the server re-validates)
  const checks = FAULT_MODES.map((m) => h("input", { type: "checkbox", value: m, id: "f-" + m }));
  const fout = h("div", { "aria-live": "polite" });
  const fform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    const modes = checks.filter((c) => c.checked).map((c) => c.value);
    if (!modes.length || modes.length > 6) return fout.replaceChildren(h("p", { class: "err", role: "alert" }, "Pick 1 to 6 fault modes."));
    call(fout, null, `/runs/${state.runId}/faults`, { modes }, (r) => [mlabel(), h("p", {}, "Baseline: " + counts(r.baseline)),
      table(h, ["Fault", "Verdict", "Result", "Extra failures vs baseline", "New failures"], r.modes.map((x) => h("tr", {},
        h("td", {}, x.mode), h("td", {}, x.verdict), h("td", {}, counts(x)), h("td", {}, x.delta_failed), h("td", {}, x.new_failures.join(", ") || "none")))),
      h("p", { class: "muted" }, r.note)]);
  } }, h("fieldset", {}, h("legend", {}, "Fault modes (1 to 6)"), h("div", { class: "row" }, FAULT_MODES.map((m, i) => h("label", { for: "f-" + m }, checks[i], " " + m)))),
    h("div", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Inject faults")));

  // break point
  const bout = h("div", { "aria-live": "polite" });
  const axis = (name, a) => [h("h3", {}, name), table(h, ["Limit tried", "Result"], a.tried.map((t) => h("tr", {}, h("td", {}, t.value), h("td", {}, t.ok ? "passed" : "failed" + (t.exit_code == null ? "" : ` (exit ${t.exit_code})`))))),
    h("p", {}, `Lowest passing: ${a.lowest_passing ?? "none"}. First failing: ${a.first_failing ?? "none"}.`), a.cause ? h("p", { class: "note" }, a.cause) : ""];
  const bform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    call(bout, null, `/runs/${state.runId}/breakpoint`, {}, (r) => [mlabel(), ...axis("Memory ladder", r.memory), ...axis("Process-count (pids) ladder", r.pids),
      h("p", { class: "muted" }, "A failure at a low limit may be an out-of-memory kill or a genuine test failure; the container cannot always tell them apart. " + r.note)]);
  } }, h("div", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Find break point")));

  // crash replay
  const tid = h("input", { id: "r-id", required: true, maxlength: "300", autocomplete: "off", placeholder: "tests/test_a.py::test_x" });
  const nruns = h("input", { id: "r-runs", type: "number", min: "1", max: "5", value: "3", required: true });
  const rout = h("div", { "aria-live": "polite" });
  const rform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    call(rout, null, `/runs/${state.runId}/replay`, { test_id: tid.value.trim(), runs: Number(nruns.value) }, (r) => [mlabel(),
      h("p", {}, h("b", {}, "Verdict: "), r.verdict, `. ${r.runs} runs: ${r.passes} passed, ${r.fails} failed, ${r.other} other (timeout, not found, collection error).`),
      r.output_tail ? h("pre", { class: "code", tabindex: "0", "aria-label": "Output tail" }, r.output_tail) : "", h("p", { class: "muted" }, r.note)]);
  } }, h("div", { class: "row" }, h("label", { for: "r-id" }, "Failing test id (file.py::test_name)", tid), h("label", { for: "r-runs" }, "Runs (1 to 5)", nruns),
    h("button", { class: "primary", type: "submit" }, "Replay failure")));

  // profile
  const pout = h("div", { "aria-live": "polite" });
  const pform = h("form", { onsubmit: (e) => {
    e.preventDefault();
    call(pout, null, `/runs/${state.runId}/profile`, {}, (r) => [mlabel(), r.ok ? table(h, ["Wall time", "CPU time", "Max RSS"],
      [h("tr", {}, h("td", {}, r.wall_s + " s"), h("td", {}, r.cpu_s + " s"), h("td", {}, r.max_rss_kb + " kB"))]) : h("p", { class: "err", role: "alert" }, "No profile was reported by the container."),
      h("p", { class: "muted" }, r.note)]);
  } }, h("div", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Profile test run")));

  // regression tests (GET, no container)
  const tout = h("div", { "aria-live": "polite" });
  const tbtn = h("button", { type: "button", onclick: async () => {
    tbtn.disabled = true; tout.replaceChildren(loading(h, "templates"));
    try {
      const ts = await api(`/runs/${state.runId}/regression-tests`);
      tout.replaceChildren(ts.length ? ts.map((t, i) => {
        const msg = h("span", { class: "muted", role: "status" });
        const cb = h("button", { type: "button", onclick: async () => {
          try { await navigator.clipboard.writeText(t.code); msg.textContent = " Copied."; } catch { msg.textContent = " Copy failed; select the text and copy it."; }
        } }, "Copy test " + (i + 1));
        return h("div", {}, h("h3", {}, `${t.file}`), h("p", { class: "note" }, t.label, ". Forbids pattern: ", h("code", {}, t.pattern)),
          h("pre", { class: "code", tabindex: "0", "aria-label": "Test code for " + t.file }, t.code), cb, msg);
      }) : h("p", { class: "muted" }, "No templates: no finding in this run has a regression-test template."));
    } catch (e) { fail(tout, e); }
    tbtn.disabled = false;
  } }, "Load regression-test templates");

  $view.replaceChildren(h("h1", {}, "Sandbox"),
    h("p", { class: "muted" }, "Runs the repository's own tests in a locked-down Docker container. Needs Docker; without it only the static analysis works. Static analysis elsewhere stays labelled predicted; results here are measured."),
    status,
    h("h2", {}, "Verify a What-If"), vform, vout,
    h("h2", {}, "Fix Arena"), aform, aout,
    h("h2", {}, "Fault injection"), fform, fout,
    h("h2", {}, "Break Point"), bform, bout,
    h("h2", {}, "Crash Replay"), rform, rout,
    h("h2", {}, "Profile"), pform, pout,
    h("h2", {}, "Regression-test templates"), h("div", { class: "row" }, tbtn), tout);
}
