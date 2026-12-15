"""Static What-If: predicts what a change could break, from the stored import graph and findings.

Nothing is executed and nothing is re-scanned. Every result carries LABEL (ADR-006): a prediction is never shown
as a measured outcome. Verified experiments are a separate mode and are not implemented here.
"""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator

from crashlab.findings import Finding
from crashlab.graph.core import Graph
from crashlab.inventory.core import EntryPoint

LABEL = "predicted, no code run"


def _ident(v: str) -> str:
    if not v.isidentifier():
        raise ValueError("must be a plain Python identifier")
    return v


def _relative(v: str) -> str:
    v = v.replace("\\", "/")
    if not v or v.startswith("/") or (len(v) > 1 and v[1] == ":") or ".." in v.split("/"):
        raise ValueError("path must be repo-relative")
    return v


class DeleteFile(BaseModel):
    kind: Literal["delete_file"]
    path: str  # repo-relative posix path; must be a node of the run's graph

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _relative(v)


class RemoveDependency(BaseModel):
    kind: Literal["remove_dependency"]
    name: str  # top-level import name, e.g. "yaml" (not the distribution name "PyYAML")

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _ident(v)


class ChangeSignature(BaseModel):
    kind: Literal["change_signature"]
    path: str
    function: str  # top-level def or class name in path

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _relative(v)

    @field_validator("function")
    @classmethod
    def _function(cls, v: str) -> str:
        return _ident(v)


class RemoveFunction(BaseModel):
    kind: Literal["remove_function"]
    path: str
    name: str  # top-level def or class name in path

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _relative(v)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _ident(v)


class UpgradeDependency(BaseModel):
    kind: Literal["upgrade_dependency"]
    name: str  # top-level import name
    to_version: str | None = Field(default=None, max_length=64)  # informational only; never looked up

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _ident(v)


class LoseExternalApi(BaseModel):
    kind: Literal["lose_external_api"]
    name: str  # top-level import name of the external service client / SDK

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _ident(v)


class AlterSchema(BaseModel):
    kind: Literal["alter_schema"]
    path: str
    name: str  # class in path

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _relative(v)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _ident(v)


class ApplyRecommendation(BaseModel):
    kind: Literal["apply_recommendation"]
    finding_index: int = Field(ge=0)  # same index as /runs/{id}/evidence/{index}


Change = Annotated[DeleteFile | RemoveDependency | ChangeSignature | RemoveFunction | UpgradeDependency
                   | LoseExternalApi | AlterSchema | ApplyRecommendation, Field(discriminator="kind")]


class FindingRef(BaseModel):
    index: int  # same index as /runs/{id}/evidence/{index}
    id: str
    file: str
    line: int
    severity: str
    status: Literal["affected", "removed", "touched"]


class WhatIfResult(BaseModel):
    label: Literal["predicted, no code run"] = LABEL
    kind: str
    target: str  # the path or import name as given
    changed: list[str] = []  # files the change itself touches
    direct: list[str] = []  # breaks on import (delete, remove dependency) or imports the name (signature)
    possible: list[str] = []  # signature only: whole-module importers that may call the function
    transitive: list[str] = []  # reach a direct importer through imports
    findings: list[FindingRef] = []
    entry_points: list[EntryPoint] = []
    referenced_by: list[str] = []  # non-Python files that name a changed file (Dockerfile, CI, Makefile, scripts)
    limits: list[str] = []


def _closure(seeds: set[str], rev: dict[str, list[tuple[str, list[str]]]]) -> set[str]:
    seen, stack = set(seeds), list(seeds)
    while stack:
        for src, _ in rev.get(stack.pop(), []):
            if src not in seen:
                seen.add(src)
                stack.append(src)
    return seen


def _graph_limits(g: Graph) -> list[str]:
    out = ["predicted from static imports only; dynamic imports (importlib, __import__) are not seen",
           "imports inside functions and under TYPE_CHECKING count as real edges"]
    if g.skipped:
        out.append(f"{len(g.skipped)} file(s) were not parsed, so their imports are missing")
    if g.unresolved:
        out.append(f"{len(g.unresolved)} file(s) have relative imports that could not be resolved")
    if g.ambiguous:
        out.append(f"{len(g.ambiguous)} module name(s) are claimed by several files; edges go to every candidate")
    return out


def _signature_users(graph: Graph, rev: dict[str, list[tuple[str, list[str]]]], path: str, func: str
                     ) -> tuple[set[str], set[str]]:
    pkgs = {n.path for n in graph.nodes if n.package}
    bases = {n.path: n.bases for n in graph.nodes}
    direct: set[str] = set()
    possible: set[str] = set()
    seen: set[tuple[str, str]] = set()
    todo = [(path, func)]
    while todo:
        p, name = todo.pop()
        if (p, name) in seen:
            continue
        seen.add((p, name))
        named = set()
        for src, names in rev.get(p, []):
            if name in names:
                named.add(src)
            elif "*" in names:
                possible.add(src)
        direct |= named
        todo += [(src, name) for src in named if src in pkgs]  # a package __init__ that imports it re-exports it
        for q in {p} | named:  # a subclass in a file that defines or imports the class
            for cls, bs in bases.get(q, {}).items():
                if name in bs:
                    possible.add(q)
                    todo.append((q, cls))
    return direct, possible


_MODEL_BASES = {"Base", "Model", "BaseModel", "SQLModel"}


def _external_users(graph: Graph, rev: dict[str, list[tuple[str, list[str]]]], name: str) -> tuple[set[str], set[str]]:
    if name in graph.stdlib:
        raise ValueError("standard library modules are not dependencies")
    if name not in graph.external:
        raise LookupError("not a third-party import in this run; use the import name (e.g. yaml for PyYAML), "
                          f"not the distribution name. Third-party imports seen: {', '.join(sorted(graph.external)[:20]) or 'none'}")
    direct = {e.source for e in graph.edges if e.external and e.target == name}
    return direct, _closure(direct, rev) - direct


def _extra(graph: Graph, findings: list[Finding], change: Change,
           rev: dict[str, list[tuple[str, list[str]]]], limits: list[str]) -> WhatIfResult:
    changed: set[str] = set()
    possible: set[str] = set()
    direct: set[str] = set()
    transitive: set[str] = set()
    status: dict[int, str] = {}
    target = ""
    if isinstance(change, (UpgradeDependency, LoseExternalApi)):
        direct, transitive = _external_users(graph, rev, change.name)
        target = change.name
        limits.append("input is the import name, not the distribution name; no mapping is applied")
        if isinstance(change, UpgradeDependency):
            target += f" -> {change.to_version}" if change.to_version else ""
            limits.append("importers may behave differently after the upgrade; API compatibility is unknown "
                          "(no changelog or code is read), so severities are not changed")
        else:
            limits.append("calls to the service are not tracked: every importer is listed, not only real callers")
    elif isinstance(change, ApplyRecommendation):
        if change.finding_index >= len(findings):
            raise LookupError("no finding with that index in this run")
        f = findings[change.finding_index]
        same = {i for i, o in enumerate(findings) if o.file == f.file and o.category == f.category}
        status = dict.fromkeys(same, "removed")
        changed = {f.file}
        direct = {src for src, _ in rev.get(f.file, [])} - changed
        transitive = _closure(direct, rev) - direct - changed
        target = f"finding[{change.finding_index}] {f.file}:{f.line}"
        limits.append(f"remediation: {f.remediation or 'none recorded for this finding'}")
        limits.append("assumes the remediation fully fixes every finding with the same category in that file; "
                      "files that import it are listed as touched for review, not as broken")
    else:
        node = next((n for n in graph.nodes if n.path == change.path), None)
        if node is None:
            raise LookupError("path is not in this run's graph")
        changed = {change.path}
        if node.defines is None:
            limits.append("name existence not checked: the file was not parsed")
        elif change.name not in node.defines:
            raise ValueError("no top-level def or class with that name in this file")
        target = f"{change.path}:{change.name}"
        if isinstance(change, RemoveFunction):
            direct = {src for src, names in rev.get(change.path, []) if change.name in names or "*" in names}
            transitive = _closure(direct, rev) - direct - changed
            limits.append("calls are not tracked: an importer may not use the name; whole-module (*) importers count")
        else:
            direct, possible = _signature_users(graph, rev, change.path, change.name)
            possible -= direct | changed
            transitive = _closure(direct, rev) - direct - possible - changed
            if _MODEL_BASES & set(node.bases.get(change.name, [])):
                limits.append(f"{change.name} extends a model base ({', '.join(sorted(_MODEL_BASES & set(node.bases[change.name])))}): "
                              "stored or serialized data and migrations may be affected; none are checked")
            limits.append("fields are not tracked: every importer of the class is listed; subclasses are possible")
    affected = changed | direct | possible | transitive
    if isinstance(change, ApplyRecommendation):
        review = direct | transitive
        refs = [FindingRef(index=i, id=o.id, file=o.file, line=o.line, severity=o.severity.value,
                           status="removed" if status.get(i) else "touched" if o.file in review else "affected")
                for i, o in enumerate(findings) if o.file in affected]
    else:
        refs = [FindingRef(index=i, id=o.id, file=o.file, line=o.line, severity=o.severity.value, status="affected")
                for i, o in enumerate(findings) if o.file in affected]
    return WhatIfResult(
        kind=change.kind, target=target, changed=sorted(changed), direct=sorted(direct),
        possible=sorted(possible), transitive=sorted(transitive), findings=refs,
        entry_points=[ep for ep in graph.entry_points if ep.path in affected],
        referenced_by=sorted({t for c in (changed | direct if isinstance(change, LoseExternalApi) else changed)
                              for t in graph.refs.get(c, [])}),
        limits=limits)


def what_if(graph: Graph, findings: list[Finding], change: Change) -> WhatIfResult:
    """Raises LookupError when the target is not in the graph (404) and ValueError when it cannot be changed (422)."""
    rev: dict[str, list[tuple[str, list[str]]]] = {}
    for e in graph.edges:
        if not e.external:
            rev.setdefault(e.target, []).append((e.source, e.names))
    limits = _graph_limits(graph)
    possible: set[str] = set()

    if not isinstance(change, (DeleteFile, RemoveDependency, ChangeSignature)):
        return _extra(graph, findings, change, rev, limits)
    if isinstance(change, RemoveDependency):
        if change.name in graph.stdlib:
            raise ValueError("standard library modules are not dependencies to remove")
        if change.name not in graph.external:
            raise LookupError("not a third-party import in this run; use the import name (e.g. yaml for PyYAML), "
                              f"not the distribution name. Third-party imports seen: {', '.join(sorted(graph.external)[:20]) or 'none'}")
        changed: set[str] = set()
        direct = {e.source for e in graph.edges if e.external and e.target == change.name}
        transitive = _closure(direct, rev) - direct
        target = change.name
        limits.append("input is the import name, not the distribution name; no mapping is applied")
        limits.append("only the top-level name is tracked: google.cloud.x and google.auth count together")
    else:
        node = next((n for n in graph.nodes if n.path == change.path), None)
        if node is None:
            raise LookupError("path is not in this run's graph")
        changed = {change.path}
        target = change.path
        importers = rev.get(change.path, [])
        if isinstance(change, DeleteFile):
            direct = {src for src, _ in importers}
            transitive = _closure(direct, rev) - direct - changed
            limits.append("assumes importers run their import")
        else:
            if node.defines is None:
                limits.append("function existence not checked: the file was not parsed")
            elif change.function not in node.defines:
                raise ValueError("no top-level def or class with that name in this file")
            direct, possible = _signature_users(graph, rev, change.path, change.function)
            possible -= direct | changed
            transitive = set()  # a caller's own signature does not change when its callee's does
            target = f"{change.path}:{change.function}"
            limits.append("name-level only: call sites and arguments are not checked")
            limits.append("re-exports are followed through package __init__ files only; renames (as) are not tracked")
            limits.append("subclasses are matched by base-class name in files that define or import the class; "
                          "they and their importers are listed as possible, since an override may hide the change")

    affected = changed | direct | possible | transitive
    removed = changed if isinstance(change, DeleteFile) else set()
    refs = [FindingRef(index=i, id=f.id, file=f.file, line=f.line, severity=f.severity.value,
                       status="removed" if f.file in removed else "affected")
            for i, f in enumerate(findings) if f.file in affected]
    return WhatIfResult(
        kind=change.kind,
        target=target,
        changed=sorted(changed),
        direct=sorted(direct),
        possible=sorted(possible),
        transitive=sorted(transitive),
        findings=refs,
        entry_points=[ep for ep in graph.entry_points if ep.path in affected],
        referenced_by=sorted({t for c in changed for t in graph.refs.get(c, [])}),
        limits=limits,
    )
