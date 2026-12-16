# Threat model: Trust L1 (Docker sandbox)

L1 runs the scanned repo's own test suite inside a locked-down container and reports a MEASURED result.
Code: `src/crashlab/sandbox/runner.py`.

## Opt-in
On by default when Docker responds; `CRASHLAB_SANDBOX=0` turns it off. No Docker, no container: scans stay static-only.

## What L1 protects
- Host files: the repo is copied with the ingest copier (`_copy_tree`: no `.git`, symlinks or Windows junctions,
  size/file budget; `node_modules`/`.venv` pruned after) to a temp dir and
  mounted read-only (`--mount ... readonly`) at `/work`. No home dirs, no Docker socket. Scratch space is a 64 MB `noexec` tmpfs.
- Network: `--network none`. Tests cannot call out or exfiltrate.
- Processes and privileges: non-root `65534:65534`, `--cap-drop ALL`, `no-new-privileges`, read-only root fs,
  no `--privileged`, `--pids-limit` against fork bombs.
- Resources: `--memory` (swap equal, so no swap), `--cpus`, wall-clock timeout. On timeout the container is
  removed with `docker rm -f <name>`; the temp copy is always deleted.
- Environment: no host env passthrough. Only `PYTHONDONTWRITEBYTECODE` and `PYTHONUNBUFFERED` are set.
- Output: read in chunks, only the last 4 KB per stream is kept; past 1 MB total the container is removed
  (`truncated=true`). `--log-driver none` stops daemon-side log files (not verified against a live daemon yet).
  Redaction is a simple regex and is cosmetic: hostile code can encode its output.
- Cleanup: `docker rm -f <name>` runs in `finally`, before the temp dir is deleted, even on Ctrl-C.
- Inputs: image, digest, pids (16-4096), memory (`\d+[mg]`), cpus (0-16] are validated.

## Why the repo is read-only
A hostile test must not alter the copy we analyse, and a bug in our copy step must not reach the user's source.
The mount is a copy and is `:ro` as well (two layers).

## What L1 does NOT protect
- Kernel or runtime escape (container shares the host kernel; a 0-day defeats it). Use gVisor/Firecracker for more.
- A malicious `conftest.py` or test file still runs, as the container user, inside the box. It can burn its
  CPU/memory quota, read the copied repo, and print to the output we return.
- Timing and resource side channels between container and host.
- Docker Desktop on Windows/macOS runs containers in a VM; that VM and its integration are trusted.
- Redaction is a regex: unusual secret formats, or a secret split at the 4 KB cut, can leak into the tail.

- Results are self-reported: a hostile test can print a fake summary and exit 0. MEASURED means "the target said so".
- Hardlinks are copied by content (become plain files); not detected separately.
- Native Linux hosts: the 0700 temp dir may be unreadable by uid 65534 (not handled; untested).

## Assumptions
- The docker daemon is trusted, and the user running CrashLab may talk to it. Access to the daemon is
  root-equivalent on the host; L1 does nothing to change that.
- The image (default `python:3.12-slim`) is pulled by the operator: `--pull never` makes a missing image an error.
  Tags are mutable; pass `digest=sha256:...` to pin. Default is unpinned.

## Honest limit: no dependencies
Dependencies are not installed (that would need network). A repo whose tests import third-party packages
reports collection errors (`errors > 0`, `ok=false`). That means "could not run here", not "tests are broken".

## Verify / Arena (X2)
- `verified_what_if` and `fix_arena` run the same locked-down `run_tests` on fresh temp COPIES; the original repo is never written.
- Only `delete_file` and `remove_dependency` are measured. Other kinds raise an unsupported error.
- Request paths are validated twice: repo-relative with no `..` (model), and resolved inside the copy (apply).
- Arena limits: 8 candidates, 200 KB per edit. Candidates come from the caller; no model generates code here.
- API returns 409 unless the sandbox is enabled (Docker responds and `CRASHLAB_SANDBOX` is not `0`). Image, limits and digest are never taken from a request.
- With the sandbox enabled the source copy is kept after a scan (needed for verify/arena) until old imports are evicted; without it the copy is deleted and these endpoints return 409. A candidate's conftest can forge measured counts (known, local-only API).
- Regression tests are regex templates over file text; the pattern never contains a secret value.

## Faults, Break Point, Replay, Profile (X3)
- All use the same locked-down `run_tests` (extended with `cmd`, `extra_ro_mounts`, `env`). Extra mounts are only allowed at `/crashlab...` and are read-only; env keys must be `CRASHLAB_*`/`PYTHON*` with plain values. Neither comes from a request.
- CrashLab-owned stdlib scripts (`sandbox/assets/crashlab_faults.py`, `crashlab_profile.py`) are mounted read-only at `/crashlab`; nothing is taken from the target repo. No psutil: nothing is installed in the container.
- Caps: 6 fault modes, 10 container runs for Break Point (9 used), 5 replay runs. Replay `test_id` is regex-validated (no leading `-`, no spaces, no `..`) and passed as one argv element after the fixed pytest args.
- One sandbox run at a time server-wide (non-blocking lock, 409 `sandbox busy`) across verify-whatif, arena, faults, breakpoint, replay, profile.
- Profile is self-reported: the wrapper prints `<nonce> <json>` last and we take the last line with the per-run nonce, but the nonce is in the container env, so hostile test code could still forge it. Max RSS is the largest child process (RUSAGE_CHILDREN), not a total. `docker stats` sampling was not built.
- A repo file named `crashlab_faults.py` can shadow the plugin (cwd precedes PYTHONPATH); that only makes the target's own fault results meaningless. `exception_in_dependency` is a stand-in (json/urllib raise). Only the last 4 KB of output is kept, so long failure lists can be cut.
