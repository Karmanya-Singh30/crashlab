"""Config security engine: line-based checks of Dockerfiles, CI workflows, compose, env and k8s yaml. Nothing is run; values are never printed."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Config Security"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
SEV = ("critical", "high", "medium", "low", "info")
SECRET_NAME = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL", re.IGNORECASE)
DB_PORTS = {"3306", "5432", "6379", "27017", "9200", "5984", "1433", "11211"}
PLACEHOLDER = re.compile(r"^\s*(\$\{.*\}|\$\w+|<.*>|changeme|xxx+|)\s*$", re.IGNORECASE)


def _unq(v: str) -> str:
    return v.strip().strip("\"'")


def _literal(v: str) -> bool:
    return not PLACEHOLDER.match(_unq(v))


def _dockerfile(lines: list[str], add) -> None:
    user = None
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        ins, _, rest = s.partition(" ")
        ins = ins.upper()
        if ins == "FROM":
            img = next((t for t in rest.split() if not t.startswith("--")), "")
            if img.lower() != "scratch" and not img.startswith("$"):
                name = img.split("@")[0]
                tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else ""
                if "@" not in img and tag in ("", "latest"):
                    add("Base image uses :latest or no tag", "medium", n, "Pin a version tag or digest so builds are reproducible.")
        elif ins == "USER":
            user = (n, rest.split(":")[0].strip())
        elif ins == "ADD" and re.search(r"https?://", rest):
            add("ADD fetches a remote URL", "medium", n, "Prefer COPY plus a checksummed download.")
        elif ins == "EXPOSE" and re.search(r"(^|\s)22(/|\s|$)", rest):
            add("EXPOSE 22 (SSH)", "medium", n, "Running sshd in a container is rarely needed.")
        if ins == "RUN":
            if re.search(r"(curl|wget)[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b", rest):
                add("Pipes a download into a shell", "high", n, "Remote script runs unverified.")
            if re.search(r"chmod\s+(-R\s+)?0?777\b", rest):
                add("chmod 777", "medium", n, "World-writable permissions.")
            if re.search(r"apt(-get)?\s+install", rest) and "--no-install-recommends" not in rest:
                add("apt install without --no-install-recommends", "info", n, "Larger image than needed.")
        if ins in ("ENV", "ARG"):
            m = re.match(r"([A-Za-z_]\w*)(?:=|\s+)(.*)", rest.strip())
            if m and SECRET_NAME.search(m.group(1)) and _literal(m.group(2)):
                add(f"{ins} {m.group(1)} looks like a hardcoded secret", "high", n, "Value not shown. Inject at runtime instead.")
    if user is None:
        add("No USER instruction", "medium", 1, "Container could run as root.")
    elif user[1] in ("root", "0"):
        add("Final USER is root", "medium", user[0], "Container could run as root.")


def _workflow(lines: list[str], add) -> None:
    text = "\n".join(lines)
    if not re.search(r"^permissions\s*:", text, re.MULTILINE) and not re.search(r"^\s+permissions\s*:", text, re.MULTILINE):
        add("Workflow has no permissions block", "low", 1, "Default token scope may be broader than needed.")
    prt = re.search(r"^\s*pull_request_target\b", text, re.MULTILINE) or "pull_request_target" in text
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if s.startswith("#"):
            continue
        if re.match(r"permissions\s*:\s*write-all", s):
            add("permissions: write-all", "high", n, "Grants the token every write scope.")
        m = re.match(r"-?\s*uses\s*:\s*([^\s#]+)", s)
        if m:
            ref = m.group(1)
            if not ref.startswith(("./", "docker://")) and "@" in ref:
                repo, _, ver = ref.partition("@")
                if not re.fullmatch(r"[0-9a-f]{40}", ver) and not repo.startswith(("actions/", "github/")):
                    add(f"Action {repo} not pinned to a SHA", "medium", n, "Tags can be moved; pin a 40-char commit SHA.")
            if prt and ref.startswith("actions/checkout"):
                window = "\n".join(lines[n:n + 6])
                if re.search(r"github\.event\.pull_request\.head|github\.head_ref", window):
                    add("pull_request_target checks out PR head", "critical", n, "Untrusted code could run with secrets.")
        if re.search(r"\$\{\{\s*github\.event\.", s) and (s.startswith(("run:", "- run:")) or _in_run(lines, n - 1)):
            add("github.event.* interpolated in run:", "high", n, "Attacker-controlled text could inject shell commands; pass via env.")
        if re.search(r"\becho\b.*\$\{\{\s*secrets\.", s):
            add("Secret echoed in a step", "high", n, "Could leak into logs.")


def _in_run(lines: list[str], i: int) -> bool:
    """True if line i sits inside a multi-line `run: |` block."""
    ind = len(lines[i]) - len(lines[i].lstrip())
    for j in range(i - 1, -1, -1):
        s = lines[j]
        if not s.strip():
            continue
        jind = len(s) - len(s.lstrip())
        if jind < ind:
            return bool(re.match(r"\s*(-\s*)?run\s*:\s*[|>]", s))
    return False


def _compose(lines: list[str], add) -> None:
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if s.startswith("#"):
            continue
        if re.match(r"privileged\s*:\s*true", s):
            add("privileged: true", "high", n, "Container gets near-host access.")
        elif re.match(r"network_mode\s*:\s*[\"']?host", s):
            add("network_mode: host", "medium", n, "Shares the host network namespace.")
        elif "docker.sock" in s:
            add("docker.sock mounted", "high", n, "Gives the container control of the Docker daemon.")
        m = re.match(r"-\s*[\"']?(?:(\d+\.\d+\.\d+\.\d+):)?(\d+):(\d+)", s)
        if m and "ports" not in s:
            host_ip, hport, cport = m.groups()
            if (host_ip in (None, "0.0.0.0")) and (cport in DB_PORTS or hport in DB_PORTS):
                add(f"Database port {cport} bound to all interfaces", "medium", n, "Bind to 127.0.0.1 unless remote access is intended.")
        m = re.match(r"-?\s*([A-Za-z_]\w*)\s*[:=]\s*(.*)", s)
        if m and SECRET_NAME.search(m.group(1)) and _literal(m.group(2)) and not m.group(1).lower().endswith("_file"):
            add(f"Environment {m.group(1)} looks like a hardcoded secret", "high", n, "Value not shown. Use env_file or secrets.")


def _k8s(lines: list[str], add) -> None:
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if re.match(r"privileged\s*:\s*true", s):
            add("privileged container", "high", n, "Container gets near-host access.")
        elif s.startswith("hostPath"):
            add("hostPath volume", "medium", n, "Mounts host filesystem into the pod.")
        elif re.match(r"runAsUser\s*:\s*0\b", s):
            add("runAsUser 0", "medium", n, "Runs as root.")


def _env(lines: list[str], add) -> None:
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.removeprefix("export ").partition("=")
        k = k.strip()
        if SECRET_NAME.search(k) and _literal(v):
            add(f"Env key {k} looks secret and has a value", "high", n, "Value not shown. Rotate if this file was ever committed.")


def _classify(name: str, rel: str) -> str:
    low = name.lower()
    if low.endswith((".example", ".sample", ".template")):
        return ""
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "docker"
    if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
        return "env"
    if low.endswith((".yml", ".yaml")):
        if rel.startswith(".github/workflows/"):
            return "workflow"
        if low.startswith(("docker-compose", "compose")):
            return "compose"
        return "yaml"
    return ""


def _trivy(repo: Path, add) -> str:
    exe = shutil.which("trivy")
    if not exe:
        return "not installed"
    try:
        out = subprocess.run([exe, "config", "--format", "json", "--skip-check-update", "--skip-version-check", "--disable-telemetry", str(repo)], capture_output=True, text=True, timeout=60, check=False)
        data = json.loads(out.stdout or "{}")
    except (subprocess.SubprocessError, OSError, ValueError):
        return "failed"
    for r in data.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            sev = str(m.get("Severity", "info")).lower()
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            add(f"trivy: {m.get('Title') or m.get('ID')}", sev if sev in SEV else "info", line, str(m.get("Message", ""))[:200], r.get("Target", ""))
    return "used"


def analyse(ctx: Ctx) -> Result:
    items: list[Item] = []
    counts = {"docker": 0, "workflow": 0, "compose": 0, "env": 0, "yaml": 0}
    skipped = 0
    checked = 0
    root = ctx.repo
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(dp) / f
            rel = p.relative_to(root).as_posix()
            kind = _classify(f, rel)
            if not kind:
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    skipped += 1
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                skipped += 1
                continue
            lines = text.splitlines()
            if kind == "yaml" and not (re.search(r"^apiVersion\s*:", text, re.MULTILINE) and re.search(r"^kind\s*:", text, re.MULTILINE)):
                continue
            counts[kind] += 1
            checked += 1

            def add(title, sev, line, detail, path=rel):
                items.append(Item(title=title, severity=sev, path=path, line=line, detail=detail))

            if kind == "docker":
                _dockerfile(lines, add)
            elif kind == "workflow":
                _workflow(lines, add)
            elif kind == "compose":
                _compose(lines, add)
                _k8s(lines, add)
            elif kind == "env":
                add(".env file present in the repo", "medium", None, "Env files are often committed by accident; keys only are reported.")
                _env(lines, add)
            else:
                _k8s(lines, add)

    def add_t(title, sev, line, detail, path=""):
        items.append(Item(title=title, severity=sev, path=path, line=line, detail=detail))

    trivy = _trivy(root, add_t)
    items.sort(key=lambda i: SEV.index(i.severity))
    total = len(items)
    summary = f"{total} config issue(s) could exist across {checked} file(s); trivy {trivy}."
    if total > MAX_ITEMS:
        summary += f" Showing the {MAX_ITEMS} most severe."
    if skipped:
        summary += f" {skipped} file(s) skipped (unreadable or over 1 MB)."
    return Result(title=TITLE, label=STATIC, summary=summary, items=items[:MAX_ITEMS],
                  metrics={"files_checked": checked, "issues": total, "dockerfiles": counts["docker"],
                           "workflows": counts["workflow"], "compose_files": counts["compose"],
                           "env_files": counts["env"], "trivy": trivy})
