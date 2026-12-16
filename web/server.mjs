// Dev/static server: serves this folder and proxies /api/* to the CrashLab API (no CORS needed, no deps).
import http from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
const api = new URL(process.env.CRASHLAB_API || "http://127.0.0.1:8000");
const port = Number(process.env.PORT || 5173);
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
const FILES = new Set(["/index.html", "/app.js", "/insights.js", "/reports.js", "/flow.js", "/demo.js", "/style.css"]); // allow-list: server.mjs itself is never served
const headers = {
  "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
  "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
};

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const host = (req.headers.host || "").replace(/:\d+$/, "");
  if (!["127.0.0.1", "localhost", "[::1]"].includes(host)) { res.writeHead(403); return res.end("bad host"); } // blocks DNS rebinding
  if (url.pathname.startsWith("/api/")) {
    const up = http.request({ host: api.hostname, port: api.port, method: req.method,
      path: url.pathname.slice(4) + url.search, headers: { ...req.headers, host: api.host } }, (r) => {
      res.writeHead(r.statusCode, r.headers); r.pipe(res);
    });
    up.on("error", () => { res.writeHead(502, { "content-type": "application/json" }); res.end('{"detail":"API unreachable"}'); });
    return req.pipe(up);
  }
  const p = url.pathname === "/" ? "/index.html" : posix.normalize(url.pathname);
  if (!FILES.has(p)) { res.writeHead(404, headers); return res.end("not found"); }
  res.writeHead(200, { ...headers, "content-type": types[extname(p)] + "; charset=utf-8" });
  res.end(await readFile(join(root, p)));
}).listen(port, "127.0.0.1", () => console.log(`web on http://127.0.0.1:${port} -> ${api.origin}`));
