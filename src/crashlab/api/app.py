"""HTTP API. Runs are synchronous (shortcut: no job queue; move scans to a worker when one blocks too long)."""
from __future__ import annotations

import os
import re
import tempfile
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from starlette.responses import PlainTextResponse

from crashlab.advice.engine import enrich, prioritise
from crashlab.core.excerpt import attach_excerpts
from crashlab.core.normalise import normalise
from crashlab.core.store import connect, load_analyses, load_graph, load_run, save_run
from crashlab.engines import Ctx, Result, run_all
from crashlab.findings import Evidence, Excerpt, Finding
from crashlab.graph import Graph, build_graph
from crashlab.graph.whatif import Change, WhatIfResult, what_if
from crashlab.ingest.core import IngestError, Limits, _rmtree, import_github, import_zip
from crashlab.reports.compare import CompareResult, compare
from crashlab.reports.export import portfolio_markdown
from crashlab.reports.roadmap import RoadmapStep, roadmap
from crashlab.reports.tutor import LEVELS, Lesson, explain
from crashlab.sandbox import (
    Candidate,
    GeneratedTest,
    docker_available,
    fix_arena,
    regression_test_for,
    verified_what_if,
)
from crashlab.sandbox.breakpoint import BreakPoint, find_break_point
from crashlab.sandbox.faults import FaultReport, inject_faults
from crashlab.sandbox.profile import Profile, profile_run
from crashlab.sandbox.replay import ReplayResult, replay_failure
from crashlab.sandbox.verify import ArenaResult, VerifiedResult
from crashlab.scanners.runner import run_scanners

ID_RE = re.compile(r"[0-9a-f]{32}")
CHUNK = 64 * 1024
MULTIPART_SLACK = 64 * 1024  # form framing around the file part
MAX_PENDING_IMPORTS = 20  # abandoned uploads beyond this are evicted, oldest first
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_ORIGINS = "http://127.0.0.1:5173,http://localhost:5173"  # the web proxy; set CRASHLAB_ORIGINS if you change PORT


class RunRequest(BaseModel):
    import_id: str


class GitImport(BaseModel):
    url: str


class EvidenceView(BaseModel):
    evidence: list[Evidence]
    excerpt: Excerpt | None


class VerifyRequest(BaseModel):
    change: Change


class ArenaRequest(BaseModel):
    candidates: list[Candidate] = Field(max_length=8)


class FaultsRequest(BaseModel):
    modes: list[str] = Field(min_length=1, max_length=6)


class ReplayRequest(BaseModel):
    test_id: str = Field(max_length=300)
    runs: int = Field(3, ge=1, le=5)


_SANDBOX_LOCK = threading.Lock()  # one sandbox run at a time, server-wide


@contextmanager
def _exclusive():
    if not _SANDBOX_LOCK.acquire(blocking=False):
        raise HTTPException(409, "sandbox busy")
    try:
        yield
    finally:
        _SANDBOX_LOCK.release()


class RunStatus(BaseModel):
    run_id: str
    status: str
    scanner_errors: dict[str, str]
    finding_count: int


def _valid(id_: str) -> str:
    if not ID_RE.fullmatch(id_):  # also blocks traversal in ids
        raise HTTPException(404, "not found")
    return id_


class _Guard:
    """Pure ASGI guard. Counts request bytes as they stream in (M1: the multipart parser never spools past
    the cap) and refuses foreign Origin or Host headers (M2: drive-by pages and DNS rebinding)."""

    def __init__(self, app, max_body: int, origins: frozenset[str]):
        self.app, self.max_body, self.origins = app, max_body, origins

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        h = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        origin = h.get("origin")
        host = urlsplit("//" + h.get("host", "")).hostname
        if (origin is not None and origin not in self.origins) or host not in LOCAL_HOSTS:
            await PlainTextResponse("request refused: origin or host not allowed", 403)(scope, receive, send)
            return
        seen = 0

        async def limited():
            nonlocal seen
            msg = await receive()
            seen += len(msg.get("body", b""))
            if seen > self.max_body:
                raise HTTPException(413, "upload too large")  # the endpoint's handler turns this into the response
            return msg

        await self.app(scope, limited, send)


CLONE_ERRORS = frozenset({"git_unavailable", "git_failed", "clone_timeout"})


def _imported(import_id: str, snap) -> dict:
    return {"import_id": import_id, "file_count": snap.file_count, "bytes": snap.bytes,
            "skipped": [s.model_dump() for s in snap.skipped], "commit_sha": snap.commit_sha}


def _evict_oldest(imports: Path, keep: int) -> None:
    """Remove the oldest import dirs so at most `keep` remain: abandoned uploads are not kept forever."""
    if _SANDBOX_LOCK.locked():
        return  # a sandbox run may be copying a source dir right now
    dirs = sorted((p for p in imports.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
    for p in dirs[: max(0, len(dirs) - keep)]:
        _rmtree(p)


def create_app(data_dir: Path | None = None, limits: Limits | None = None, scan=run_scanners,
               max_pending: int = MAX_PENDING_IMPORTS) -> FastAPI:
    data = Path(data_dir or os.environ.get("CRASHLAB_DATA") or Path.home() / ".crashlab").resolve()
    limits = limits or Limits()
    max_upload = limits.max_total_bytes  # compressed zip should never exceed the extracted cap
    (data / "imports").mkdir(parents=True, exist_ok=True)
    db_path = str(data / "runs.sqlite")
    app = FastAPI(title="crashlab")
    origins = frozenset(o.strip() for o in os.environ.get("CRASHLAB_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip())
    app.add_middleware(_Guard, max_body=max_upload + MULTIPART_SLACK, origins=origins)

    @app.post("/imports", status_code=201)
    def post_import(request: Request, file: UploadFile) -> dict:
        # The guard caps streamed bytes before Starlette spools them; the header check and counted copy below
        # bound what we keep on disk.
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > max_upload + MULTIPART_SLACK:
            raise HTTPException(413, "upload too large")
        _evict_oldest(data / "imports", keep=max_pending - 1)
        import_id = uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix="crashlab-up-") as t:
            zpath, n = Path(t) / "u.zip", 0
            with open(zpath, "wb") as out:
                while chunk := file.file.read(CHUNK):
                    n += len(chunk)
                    if n > max_upload:
                        raise HTTPException(413, "upload too large")
                    out.write(chunk)
            dest = data / "imports" / import_id
            try:
                snap = import_zip(zpath, dest, limits)
            except IngestError as e:
                code = 400 if e.code == "bad_archive" else 422
                raise HTTPException(code, f"rejected: {e}") from e
        return _imported(import_id, snap)

    @app.post("/imports/github", status_code=201)
    def post_github_import(req: GitImport) -> dict:
        import_id = uuid.uuid4().hex
        try:
            snap = import_github(req.url, data / "imports" / import_id, limits)
        except IngestError as e:
            code = 400 if e.code == "bad_url" else 502 if e.code in CLONE_ERRORS else 422
            raise HTTPException(code, f"rejected: {e}") from e
        _evict_oldest(data / "imports", keep=max_pending)  # after success: a bad URL must not evict an old import
        return _imported(import_id, snap)

    @app.post("/runs", status_code=201)
    def post_run(req: RunRequest) -> RunStatus:
        repo = data / "imports" / _valid(req.import_id)
        if not repo.is_dir():
            raise HTTPException(404, "import not found")
        try:
            res = scan(repo)
            findings = prioritise(enrich(attach_excerpts(repo, normalise(res.findings))))
            graph = build_graph(repo)
            analyses = run_all(Ctx(repo, graph, findings))
        finally:
            # findings, excerpts and the graph are in SQLite; the source copy is kept only when the sandbox is opted in
            # (verify/arena need it; _evict_oldest still bounds how many imports stay on disk)
            if os.environ.get("CRASHLAB_SANDBOX") != "1":
                _rmtree(repo)
        db = connect(db_path)
        try:
            run_id = save_run(db, req.import_id, findings, res.errors, graph, analyses)
        finally:
            db.close()
        return RunStatus(run_id=run_id, status="done", scanner_errors=res.errors, finding_count=len(findings))

    def _load(run_id: str) -> tuple[list[Finding], dict[str, str]]:
        db = connect(db_path)
        try:
            return load_run(db, _valid(run_id))
        except KeyError:
            raise HTTPException(404, "run not found") from None
        finally:
            db.close()

    @app.get("/runs/{run_id}")
    def get_run(run_id: str) -> RunStatus:
        findings, errors = _load(run_id)
        return RunStatus(run_id=run_id, status="done", scanner_errors=errors, finding_count=len(findings))

    @app.get("/runs/{run_id}/findings")
    def get_findings(run_id: str) -> list[Finding]:
        return _load(run_id)[0]

    def _load_graph(run_id: str) -> Graph:
        db = connect(db_path)
        try:
            return load_graph(db, _valid(run_id))
        except KeyError:
            raise HTTPException(404, "graph not found: unknown run, or saved before graphs were stored") from None
        finally:
            db.close()

    def _analyses(run_id: str) -> dict[str, dict]:
        _load(run_id)  # 404 for an unknown run
        db = connect(db_path)
        try:
            return load_analyses(db, run_id)
        finally:
            db.close()

    @app.get("/runs/{run_id}/analyses")
    def get_analyses(run_id: str) -> list[Result]:
        return [Result.model_validate(v) for v in _analyses(run_id).values()]

    @app.get("/runs/{run_id}/analyses/{engine}")
    def get_analysis(run_id: str, engine: str) -> Result:
        a = _analyses(run_id).get(engine)
        if a is None:
            raise HTTPException(404, "analysis not found")
        return Result.model_validate(a)

    @app.get("/runs/{run_id}/graph")
    def get_graph(run_id: str) -> Graph:
        return _load_graph(run_id)

    @app.post("/runs/{run_id}/what-if")
    def post_what_if(run_id: str, change: Change) -> WhatIfResult:
        findings = _load(run_id)[0]
        try:
            return what_if(_load_graph(run_id), findings, change)
        except LookupError as e:
            raise HTTPException(404, str(e)) from None
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.get("/runs/{run_id}/evidence/{finding_index}")
    def get_evidence(run_id: str, finding_index: int) -> EvidenceView:
        findings = _load(run_id)[0]
        if not 0 <= finding_index < len(findings):
            raise HTTPException(404, "finding not found")
        f = findings[finding_index]
        return EvidenceView(evidence=f.evidence, excerpt=f.excerpt)

    @app.get("/runs/{run_id}/roadmap")
    def get_roadmap(run_id: str) -> list[RoadmapStep]:
        return roadmap(_load(run_id)[0], _analyses(run_id))

    @app.get("/runs/{run_id}/tutor/{finding_index}")
    def get_tutor(run_id: str, finding_index: int, level: str = "beginner") -> Lesson:
        if level not in LEVELS:
            raise HTTPException(422, f"level must be one of {', '.join(LEVELS)}")
        findings = _load(run_id)[0]
        if not 0 <= finding_index < len(findings):
            raise HTTPException(404, "finding not found")
        return explain(findings[finding_index], level)

    def _sandbox_repo(run_id: str) -> Path:
        """409 unless opted in and Docker works; 409 when the source copy is gone (kept only when CRASHLAB_SANDBOX=1, then evicted with old imports)."""
        _load(run_id)  # 404 for an unknown run
        if os.environ.get("CRASHLAB_SANDBOX") != "1" or not docker_available():
            raise HTTPException(409, "sandbox disabled: set CRASHLAB_SANDBOX=1 and make Docker available")
        db = connect(db_path)
        try:
            row = db.execute("SELECT repo FROM runs WHERE id=?", (run_id,)).fetchone()
        finally:
            db.close()
        repo = data / "imports" / _valid(row[0])
        if not repo.is_dir():
            raise HTTPException(409, "source copy not stored (kept only when CRASHLAB_SANDBOX=1 was set at scan time, or already evicted); re-import and re-scan")
        return repo

    @app.post("/runs/{run_id}/verify-whatif")
    def post_verify_whatif(run_id: str, req: VerifyRequest) -> VerifiedResult:
        findings, repo = _load(run_id)[0], _sandbox_repo(run_id)
        try:
            with _exclusive():
                return verified_what_if(repo, req.change, findings=findings)
        except LookupError as e:
            raise HTTPException(404, str(e)) from None
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.post("/runs/{run_id}/arena")
    def post_arena(run_id: str, req: ArenaRequest) -> ArenaResult:
        repo = _sandbox_repo(run_id)
        try:
            with _exclusive():
                return fix_arena(repo, req.candidates)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.post("/runs/{run_id}/faults")
    def post_faults(run_id: str, req: FaultsRequest) -> FaultReport:
        repo = _sandbox_repo(run_id)
        try:
            with _exclusive():
                return inject_faults(repo, req.modes)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.post("/runs/{run_id}/breakpoint")
    def post_breakpoint(run_id: str) -> BreakPoint:
        repo = _sandbox_repo(run_id)
        with _exclusive():
            return find_break_point(repo)

    @app.post("/runs/{run_id}/replay")
    def post_replay(run_id: str, req: ReplayRequest) -> ReplayResult:
        repo = _sandbox_repo(run_id)
        try:
            with _exclusive():
                return replay_failure(repo, req.test_id, req.runs)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.post("/runs/{run_id}/profile")
    def post_profile(run_id: str) -> Profile:
        repo = _sandbox_repo(run_id)
        with _exclusive():
            return profile_run(repo)

    @app.get("/runs/{run_id}/regression-tests")
    def get_regression_tests(run_id: str) -> list[GeneratedTest]:
        return [t for f in _load(run_id)[0] if (t := regression_test_for(f)) is not None]

    @app.get("/compare")
    def get_compare(before: str, after: str) -> CompareResult:
        (fb, eb), (fa, ea) = _load(before), _load(after)
        return compare(fb, fa, _analyses(before), _analyses(after), eb, ea)

    @app.get("/runs/{run_id}/report.md")
    def get_report(run_id: str) -> PlainTextResponse:
        (findings, errors), analyses = _load(run_id), _analyses(run_id)
        md = portfolio_markdown(run_id, run_id, findings, analyses, roadmap(findings, analyses), errors)
        return PlainTextResponse(md, media_type="text/markdown")

    return app



app = create_app  # uvicorn crashlab.api.app:app --factory
