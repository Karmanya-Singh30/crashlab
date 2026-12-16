"""HTTP API. Runs are synchronous (shortcut: no job queue; move scans to a worker when one blocks too long)."""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field, ValidationError
from starlette.responses import JSONResponse, PlainTextResponse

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
from crashlab.scanners.runner import BIN, DEFAULT_SEMGREP_RULES, run_scanners
from crashlab.scanners.setup import STATUS as SETUP_STATUS
from crashlab.scanners.setup import ensure_in_background

log = logging.getLogger("crashlab")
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


class JobStatus(BaseModel):
    job_id: str
    status: str  # running | done | error
    result: dict | None = None  # the endpoint's normal response body, once done
    error: str | None = None
    status_code: int | None = None  # the HTTP status the synchronous call would have returned, when it failed


_JOBS: dict[str, JobStatus] = {}  # in memory: lost on restart; shortcut: keep the newest 50, move to SQLite if jobs must survive
_JOBS_MAX = 50
_JOBS_LOCK = threading.Lock()  # _JOBS is touched from the request threadpool and the worker threads
_BG_SLOTS = threading.BoundedSemaphore(int(os.environ.get("CRASHLAB_MAX_JOBS", "4")))  # concurrent background jobs
JOB_TIMEOUT = float(os.environ.get("CRASHLAB_JOB_TIMEOUT", "1800"))  # seconds; a stuck job is marked failed and frees the sandbox
_INFLIGHT: set[str] = set()  # import ids being scanned: not evicted, not scanned twice at once


def _run(work, background: bool, exclusive: bool = True):
    """Run work() inline, or with background=True in a thread and return 202 + a job id to poll at /jobs/{id}."""
    if not background:
        if not exclusive:
            return work()
        with _exclusive():
            return work()
    if not _BG_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "too many background jobs running; try again shortly")
    if exclusive and not _SANDBOX_LOCK.acquire(blocking=False):  # taken here so "busy" is still an immediate 409
        _BG_SLOTS.release()
        raise HTTPException(409, "sandbox busy")
    job = JobStatus(job_id=uuid.uuid4().hex, status="running")
    with _JOBS_LOCK:
        for k in [k for k, j in _JOBS.items() if j.status != "running"][: max(0, len(_JOBS) - _JOBS_MAX + 1)]:
            del _JOBS[k]
        _JOBS[job.job_id] = job
    freed, free_lock = threading.Event(), threading.Lock()

    def release() -> None:  # exactly once, from the worker or the watchdog, whichever comes first
        with free_lock:
            if freed.is_set():
                return
            freed.set()
        if exclusive:
            _SANDBOX_LOCK.release()
        _BG_SLOTS.release()

    def expire() -> None:
        if not freed.is_set():
            job.error, job.status_code, job.status = f"timed out after {JOB_TIMEOUT:.0f}s", 504, "error"
            release()

    def go() -> None:
        try:
            out = work()
            result = out.model_dump(mode="json") if isinstance(out, BaseModel) else out
            if job.status == "running":  # not already expired by the watchdog
                job.result, job.status = result, "done"
        except HTTPException as e:
            if job.status == "running":
                job.error, job.status_code, job.status = str(e.detail), e.status_code, "error"
        except Exception as e:
            log.exception("background job failed")
            if job.status == "running":
                job.error, job.status_code, job.status = f"{type(e).__name__}: {e}", 500, "error"
        finally:
            release()

    timer = threading.Timer(JOB_TIMEOUT, expire)
    timer.daemon = True
    timer.start()
    threading.Thread(target=go, daemon=True).start()
    return JSONResponse(job.model_dump(mode="json"), status_code=202)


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
    dirs = sorted((p for p in imports.iterdir() if p.is_dir() and p.name not in _INFLIGHT), key=lambda p: p.stat().st_mtime)
    for p in dirs[: max(0, len(dirs) - keep)]:
        _rmtree(p)


def sandbox_enabled() -> bool:
    """On by default when Docker works; CRASHLAB_SANDBOX=0 turns it off, =1 is still accepted."""
    return os.environ.get("CRASHLAB_SANDBOX") != "0" and docker_available()


_DOCKER: dict = {"at": 0.0, "ok": False}


def _docker_cached() -> bool:
    # docker info can take seconds; the UI polls /setup, so probe at most every 30 s
    if time.monotonic() - _DOCKER["at"] > 30:
        _DOCKER.update(at=time.monotonic(), ok=docker_available())
    return _DOCKER["ok"]


def create_app(data_dir: Path | None = None, limits: Limits | None = None, scan=run_scanners,
               max_pending: int = MAX_PENDING_IMPORTS) -> FastAPI:
    data = Path(data_dir or os.environ.get("CRASHLAB_DATA") or Path.home() / ".crashlab").resolve()
    limits = limits or Limits()
    max_upload = limits.max_total_bytes  # compressed zip should never exceed the extracted cap
    (data / "imports").mkdir(parents=True, exist_ok=True)
    db_path = str(data / "runs.sqlite")
    app = FastAPI(title="crashlab")
    if os.environ.get("CRASHLAB_AUTOFETCH", "1") != "0":
        ensure_in_background()
    origins = frozenset(o.strip() for o in os.environ.get("CRASHLAB_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip())
    app.add_middleware(_Guard, max_body=max_upload + MULTIPART_SLACK, origins=origins)

    @app.exception_handler(sqlite3.DatabaseError)
    @app.exception_handler(ValidationError)
    async def _store_unreadable(request: Request, exc: Exception) -> JSONResponse:
        log.error("stored data unreadable: %s", type(exc).__name__)
        return JSONResponse({"detail": "stored run data is unreadable (old format or damaged database); scan again"}, 500)

    @app.get("/setup")
    def get_setup() -> dict:
        tools = {"gitleaks": (BIN / "gitleaks.exe").exists(), "osv-scanner": (BIN / "osv-scanner.exe").exists(),
                 "semgrep-rules": DEFAULT_SEMGREP_RULES.exists()}
        docker = _docker_cached()
        return {"fetch": dict(SETUP_STATUS), "tools": tools, "docker": docker,
                "sandbox": docker and os.environ.get("CRASHLAB_SANDBOX") != "0"}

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
    def post_run(req: RunRequest, background: bool = False) -> RunStatus:
        repo = data / "imports" / _valid(req.import_id)
        if not repo.is_dir():
            raise HTTPException(404, "import not found")
        with _JOBS_LOCK:
            if req.import_id in _INFLIGHT:
                raise HTTPException(409, "this import is already being scanned")
            _INFLIGHT.add(req.import_id)  # released in _scan_and_save's finally
        try:
            return _run(lambda: _scan_and_save(req, repo), background, exclusive=False)
        except BaseException:  # refused before the work started (429, 409), or a failed synchronous scan
            with _JOBS_LOCK:
                _INFLIGHT.discard(req.import_id)
            raise

    def _scan_and_save(req: RunRequest, repo: Path) -> RunStatus:
        try:
            res = scan(repo)
            findings = prioritise(enrich(attach_excerpts(repo, normalise(res.findings))))
            graph = build_graph(repo)
            analyses = run_all(Ctx(repo, graph, findings))
        finally:
            with _JOBS_LOCK:
                _INFLIGHT.discard(req.import_id)
        # Only after success: a failed scan keeps its source so a retry works (_evict_oldest still bounds the
        # imports on disk). Findings, excerpts and the graph are in SQLite; the source copy is kept only when
        # Docker is available (verify/arena need it).
        if not sandbox_enabled():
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
        """409 unless Docker works; 409 when the source copy is gone (kept only when CRASHLAB_SANDBOX=1, then evicted with old imports)."""
        _load(run_id)  # 404 for an unknown run
        if not sandbox_enabled():
            raise HTTPException(409, "sandbox unavailable: measured tests need Docker; install and start Docker Desktop (static analysis works without it)")
        db = connect(db_path)
        try:
            row = db.execute("SELECT repo FROM runs WHERE id=?", (run_id,)).fetchone()
        finally:
            db.close()
        repo = data / "imports" / _valid(row[0])
        if not repo.is_dir():
            raise HTTPException(409, "source copy not stored (kept only when Docker is available was set at scan time, or already evicted); re-import and re-scan")
        return repo

    @app.post("/runs/{run_id}/verify-whatif")
    def post_verify_whatif(run_id: str, req: VerifyRequest, background: bool = False) -> VerifiedResult:
        findings, repo = _load(run_id)[0], _sandbox_repo(run_id)

        def work():
            try:
                return verified_what_if(repo, req.change, findings=findings)
            except LookupError as e:
                raise HTTPException(404, str(e)) from None
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
        return _run(work, background)

    @app.post("/runs/{run_id}/arena")
    def post_arena(run_id: str, req: ArenaRequest, background: bool = False) -> ArenaResult:
        repo = _sandbox_repo(run_id)

        def work():
            try:
                return fix_arena(repo, req.candidates)
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
        return _run(work, background)

    @app.post("/runs/{run_id}/faults")
    def post_faults(run_id: str, req: FaultsRequest, background: bool = False) -> FaultReport:
        repo = _sandbox_repo(run_id)

        def work():
            try:
                return inject_faults(repo, req.modes)
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
        return _run(work, background)

    @app.post("/runs/{run_id}/breakpoint")
    def post_breakpoint(run_id: str, background: bool = False) -> BreakPoint:
        repo = _sandbox_repo(run_id)
        return _run(lambda: find_break_point(repo), background)

    @app.post("/runs/{run_id}/replay")
    def post_replay(run_id: str, req: ReplayRequest, background: bool = False) -> ReplayResult:
        repo = _sandbox_repo(run_id)

        def work():
            try:
                return replay_failure(repo, req.test_id, req.runs)
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
        return _run(work, background)

    @app.post("/runs/{run_id}/profile")
    def post_profile(run_id: str, background: bool = False) -> Profile:
        repo = _sandbox_repo(run_id)
        return _run(lambda: profile_run(repo), background)

    @app.get("/jobs/{job_id}")
    def get_job(job_id: str) -> JobStatus:
        if job_id not in _JOBS:
            raise HTTPException(404, "job not found")
        return _JOBS[job_id]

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
