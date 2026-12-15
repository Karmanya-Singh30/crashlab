"""Rule-based lessons for findings. No LLM; unknown categories fall back to the finding's own fields."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

from crashlab.findings import Finding

Level = Literal["beginner", "intermediate", "advanced"]


class Lesson(BaseModel):
    title: str
    level: str
    what_it_is: str
    why_it_matters: str
    how_to_fix: str
    how_to_prevent: str
    further_reading: list[str] = []


# category -> (title, what, why, fix, prevent, cwe)
T = {
    "shell-injection": ("Shell injection", "Untrusted text is placed into a shell command, so the shell can run extra commands.",
                        "An attacker who controls the text can run arbitrary commands with your program's privileges.",
                        "Pass arguments as a list without shell=True, or quote with shlex.quote.", "Never build command strings from input; allow-list values.", "CWE-78"),
    "sql-injection": ("SQL injection", "Input is concatenated into a SQL query, so it can change the query itself.",
                      "Attackers can read, change or delete data.", "Use parameterised queries / bound parameters.",
                      "Use an ORM or query builder; ban string-built SQL in review.", "CWE-89"),
    "hardcoded-secret": ("Hardcoded secret", "A password, key or token is written in the source code.",
                         "Anyone with the code, including its history, has the secret.", "Rotate the secret, then load it from an environment variable or secret store.",
                         "Use secret scanning in CI and keep .env files out of git.", "CWE-798"),
    "path-traversal": ("Path traversal", "A file path built from input can escape its intended folder with '..'.",
                       "Attackers can read or overwrite files outside the intended directory.", "Resolve the path and check it stays inside the base directory.",
                       "Use generated file names; never join raw input to a path.", "CWE-22"),
    "insecure-deserialization": ("Insecure deserialization", "Loading untrusted data with a format that can build arbitrary objects (e.g. pickle).",
                                 "Loading crafted data can execute code.", "Use a data-only format such as JSON, or verify data origin with a signature.",
                                 "Never unpickle data from outside your trust boundary.", "CWE-502"),
    "weak-crypto": ("Weak cryptography", "An outdated or weak algorithm (e.g. MD5, SHA-1, DES, ECB) protects data.",
                    "Hashes can be forged or cracked and ciphertext can leak patterns.", "Use SHA-256+ for hashing, bcrypt/argon2 for passwords, AES-GCM for encryption.",
                    "Use vetted high-level libraries; do not pick primitives yourself.", "CWE-327"),
    "ssrf": ("Server-side request forgery", "The server fetches a URL chosen by the user.",
             "Attackers can reach internal services or cloud metadata endpoints through your server.", "Allow-list hosts and block private address ranges after DNS resolution.",
             "Avoid fetching user-supplied URLs; isolate outbound network access.", "CWE-918"),
    "xss": ("Cross-site scripting", "User input is rendered into a web page without escaping.",
            "Attackers can run script in other users' browsers and act as them.", "Escape output for its context or use a framework's auto-escaping.",
            "Set a Content-Security-Policy; avoid innerHTML.", "CWE-79"),
    "code-injection": ("Code injection", "Input reaches eval, exec or similar, so it is run as code.", "Attackers run arbitrary code.",
                       "Remove eval/exec; parse data with ast.literal_eval or JSON.", "Treat dynamic code execution as a last resort.", "CWE-94"),
    "unsafe-yaml": ("Unsafe YAML loading", "yaml.load without a safe loader can construct arbitrary objects.", "Crafted YAML can execute code.",
                    "Use yaml.safe_load.", "Lint for yaml.load.", "CWE-502"),
    "debug-enabled": ("Debug mode enabled", "A debug flag or console is left on.", "Debug pages can leak source, config and allow code execution.",
                      "Turn debug off outside local development.", "Drive the flag from environment config, default off.", "CWE-489"),
    "tls-verification-disabled": ("TLS verification disabled", "Certificate checks are turned off for a request.",
                                  "Traffic can be intercepted or altered without detection.", "Remove verify=False; trust the right CA bundle instead.",
                                  "Never ship verification switches.", "CWE-295"),
}
LEVELS = {"beginner": 0, "intermediate": 1, "advanced": 2}


def explain(finding: Finding, level: str) -> Lesson:
    if level not in LEVELS:
        raise ValueError(f"level must be one of {', '.join(LEVELS)}")
    row = T.get(finding.category)
    ev = finding.evidence[0]
    if row:
        title, what, why, fix, prevent, cwe = row
    else:
        title = (finding.category or ev.rule_id).replace("-", " ").capitalize()
        what = ev.message or f"Rule {ev.rule_id} from {ev.source} flagged this code."
        why = finding.impact or f"Reported at {finding.severity.value} severity ({finding.confidence.value} confidence)."
        fix = finding.remediation or "Review the flagged line and apply the scanner's guidance."
        prevent = "Add a check for this rule to CI so it does not return."
        cwe = ""
    if row and finding.remediation:
        fix = finding.remediation
    if row and finding.impact:
        why = finding.impact
    n = LEVELS[level]
    if n >= 1 and finding.alternatives:
        fix += " Options: " + "; ".join(f"{a.option} ({a.tradeoff})" for a in finding.alternatives)
    if n >= 2:
        why += f" Detected by {', '.join(finding.detection_sources)} (rule {ev.rule_id}, {finding.confidence.value} confidence, {finding.verification.value})."
    if n == 0:
        why = why.split(". ")[0]
    reading = list(dict.fromkeys(finding.cwe + ([cwe] if cwe else [])))
    if row or finding.cwe:
        reading += ["OWASP Top 10"]
    return Lesson(title=title, level=level, what_it_is=what, why_it_matters=why, how_to_fix=fix,
                  how_to_prevent=prevent, further_reading=reading)
