// Demo mode for the static GitHub Pages site: answers the API from web/demo/*.json (one real scan of a public sample repo).
// Anything that needs a backend (scanning, Sandbox, arbitrary what-if) throws a message that says what to install.
export const DEMO = location.hostname.endsWith("github.io") || new URLSearchParams(location.search).has("demo");
export const INSTALL = "https://github.com/Karmanya-Singh30/crashlab#try-it";
const LOCAL = "This is the demo site. Install CrashLab on Windows to do this: " + INSTALL;
const cache = {};
const get = (name) => (cache[name] ??= fetch(new URL("demo/" + name, import.meta.url)).then((r) => { if (!r.ok) throw new Error("demo data missing: " + name); return r.json(); }));
export const demoRunId = () => fetch(new URL("demo/run_id.txt", import.meta.url)).then((r) => r.text()).then((t) => t.trim());
export const demoReport = new URL("demo/report.md", import.meta.url).href;

export async function demoApi(path, opts) {
  const [p, q = ""] = path.split("?");
  const m = p.match(/^\/runs\/[^/]+(\/.*)?$/);
  const sub = m ? m[1] || "" : null;
  const post = opts?.method === "POST";
  if (p === "/setup") return { tools: {}, fetch: { state: "idle" }, sandbox: false };
  if (sub === null) throw new Error(LOCAL);
  if (!post) {
    if (sub === "") return get("run.json");
    if (sub === "/findings") return get("findings.json");
    if (sub === "/graph") return get("graph.json");
    if (sub === "/analyses") return get("analyses.json");
    if (sub === "/roadmap") return get("roadmap.json");
    if (sub === "/regression-tests") return get("regression-tests.json");
    const t = sub.match(/^\/tutor\/(\d+)$/);
    if (t) { const r = (await get("tutor.json"))[t[1] + ":" + (new URLSearchParams(q).get("level") || "beginner")]; if (r) return r; }
    throw new Error("Not in the demo data.");
  }
  if (sub === "/what-if") {
    const b = JSON.parse(opts.body);
    const r = (await get("whatif.json"))[b.kind + ":" + (b.path || b.name)];
    if (r && !r.error) return r;
    throw new Error("The demo only has answers for the sample's own files and packages. " + LOCAL);
  }
  throw new Error(LOCAL);
}
