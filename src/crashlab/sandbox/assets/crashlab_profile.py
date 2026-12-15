"""CrashLab profiling wrapper, mounted read-only at /crashlab. Usage: crashlab_profile.py <pytest args...>

Runs pytest as a child and prints one line `<nonce> <json>` last. The nonce comes from env CRASHLAB_NONCE
(removed from the child's env). Stdlib only. Everything here is self-reported by code inside the container.
"""
import json
import os
import resource
import subprocess
import sys
import time

nonce = os.environ.pop("CRASHLAB_NONCE", "")
t0 = time.monotonic()
rc = subprocess.run([sys.executable, "-m", "pytest", *sys.argv[1:]], check=False).returncode
wall = time.monotonic() - t0
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(f"\n{nonce} " + json.dumps({"wall_s": round(wall, 3), "cpu_s": round(ru.ru_utime + ru.ru_stime, 3),
                                  "max_rss_kb": ru.ru_maxrss}), flush=True)
sys.exit(rc)
