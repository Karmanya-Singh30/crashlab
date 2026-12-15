"""Trust L1: run a repo's own tests in a locked-down Docker container. See docs/threat-model-L1.md."""
from crashlab.sandbox.runner import (
    Limits,
    SandboxResult,
    build_command,
    docker_available,
    run_tests,
)
from crashlab.sandbox.verify import (
    Candidate,
    GeneratedTest,
    fix_arena,
    regression_test_for,
    verified_what_if,
)

__all__ = ["Candidate", "GeneratedTest", "Limits", "SandboxResult", "build_command", "docker_available", "fix_arena", "regression_test_for", "run_tests", "verified_what_if"]
