"""Architecture engine: cycles, central modules, single points of failure, change propagation, orphans, finding overlay."""
from __future__ import annotations

from collections import Counter, defaultdict, deque

from crashlab.engines import Ctx, Item, Result

TITLE = "Architecture"
WEIGHT = {"critical": 5, "high": 3, "medium": 2, "low": 1}
MAX_ITEMS = 200


def _sev(f) -> str:
    return str(getattr(f.severity, "value", f.severity)).lower()


def _sccs(nodes: list[str], out: dict[str, set[str]]) -> list[list[str]]:
    """Iterative Tarjan; returns components of size > 1."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on: set[str] = set()
    stack: list[str] = []
    res: list[list[str]] = []
    n = 0
    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(sorted(out[root])))]
        index[root] = low[root] = n
        n += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            for w in it:
                if w not in index:
                    index[w] = low[w] = n
                    n += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(sorted(out[w]))))
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            else:
                work.pop()
                if work:
                    p = work[-1][0]
                    low[p] = min(low[p], low[v])
                if low[v] == index[v]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) > 1:
                        res.append(sorted(comp))
    return res


def analyse(ctx: Ctx) -> Result:
    g = ctx.graph
    paths = sorted({n.path for n in g.nodes})
    known = set(paths)
    out: dict[str, set[str]] = {p: set() for p in paths}
    inn: dict[str, set[str]] = {p: set() for p in paths}
    external = {e.target for e in g.edges if e.external}
    for e in g.edges:
        if not e.external and e.source != e.target and e.source in known and e.target in known:
            out[e.source].add(e.target)
            inn[e.target].add(e.source)
    entries = {ep.path for ep in g.entry_points}
    items: list[Item] = []

    cycles = _sccs(paths, out)
    for c in sorted(cycles, key=lambda c: (-len(c), c)):
        items.append(Item(title=f"Dependency cycle of {len(c)} modules", severity="medium", path=c[0],
                          detail="These modules import each other in a loop: " + ", ".join(c)))

    top_in = sorted(paths, key=lambda p: (-len(inn[p]), p))[:10]
    top_out = sorted(paths, key=lambda p: (-len(out[p]), p))[:10]
    for p in top_in:
        if inn[p]:
            items.append(Item(title=f"Central module (fan-in {len(inn[p])})", severity="info", path=p,
                              detail=f"{len(inn[p])} modules import this one."))
    for p in top_out:
        if out[p]:
            items.append(Item(title=f"Central module (fan-out {len(out[p])})", severity="info", path=p,
                              detail=f"This module imports {len(out[p])} internal modules."))

    by_path = Counter()
    by_sev: dict[str, Counter] = defaultdict(Counter)
    for f in ctx.findings:
        if f.file in known:
            by_sev[f.file][_sev(f)] += 1
            by_path[f.file] += WEIGHT.get(_sev(f), 0)

    threshold = max(3, -(-len(paths) // 4))  # 25% of modules, rounded up
    for p in sorted(paths, key=lambda p: (-len(inn[p]), p)):
        if len(inn[p]) >= threshold and (by_path[p] or p in entries):
            why = "has findings" if by_path[p] else "is an entry point"
            items.append(Item(title=f"Possible single point of failure (fan-in {len(inn[p])})", severity="medium",
                              path=p, detail=f"Many modules depend on this one and it {why}; a defect here could spread widely."))

    def dependents(p: str) -> int:
        seen, q = {p}, deque([p])
        while q:
            for w in inn[q.popleft()]:
                if w not in seen:
                    seen.add(w)
                    q.append(w)
        return len(seen) - 1

    max_dep, max_dep_path = 0, ""
    for p in top_in:
        d = dependents(p)
        if d:
            items.append(Item(title=f"Change propagation: {d} transitive dependents", severity="info", path=p,
                              detail=f"A change here could reach up to {d} modules through imports."))
        if d > max_dep:
            max_dep, max_dep_path = d, p

    for p in paths:
        if not inn[p] and not out[p] and p not in entries:
            items.append(Item(title="Orphan module", severity="info", path=p,
                              detail="No internal imports in or out, and not a known entry point; it could be dead code."))

    for p in sorted((p for p in by_path if by_path[p]), key=lambda p: (-by_path[p], p))[:10]:  # info-only files score 0: no hotspot
        c = by_sev[p]
        worst = next(s for s in WEIGHT if c[s])
        items.append(Item(title=f"Findings hotspot (score {by_path[p]})", severity=worst, path=p,
                          detail=", ".join(f"{c[s]} {s}" for s in WEIGHT if c[s])))

    pkg_edges: Counter = Counter()
    for s, ts in out.items():
        for t in ts:
            a, b = s.split("/")[0] if "/" in s else ".", t.split("/")[0] if "/" in t else "."
            if a != b:
                pkg_edges[f"{a}->{b}"] += 1

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items.sort(key=lambda i: order.get(i.severity, 5))  # stable: keeps section order within a severity
    truncated = len(items) > MAX_ITEMS
    items = items[:MAX_ITEMS]
    metrics: dict[str, int | float | str] = {
        "modules": len(paths), "internal_edges": sum(len(v) for v in out.values()),
        "external_deps": len(external), "cycles": len(cycles),
        "max_fan_in": max((len(v) for v in inn.values()), default=0),
        "max_fan_out": max((len(v) for v in out.values()), default=0),
        "max_dependents": max_dep, "pkg_edges": ", ".join(f"{k}: {v}" for k, v in sorted(pkg_edges.items())),
    }
    summary = (f"{len(paths)} modules, {metrics['internal_edges']} internal imports, {len(cycles)} dependency cycles."
               + (f" Longest propagation: {max_dep} dependents from {max_dep_path}." if max_dep else "")
               + (f" Showing the first {MAX_ITEMS} items." if truncated else ""))
    return Result(title=TITLE, summary=summary, metrics=metrics, items=items)
