"""Rule-based remediation KB, alternatives with trade-offs, prioritisation. Plain text only."""
from __future__ import annotations

from crashlab.findings import Alternative, Confidence, Finding, Severity, Verification

# category -> (impact, remediation). Keys must cover every category the scanners emit (tested).
KB: dict[str, tuple[str, str]] = {
    "command-injection": (
        "Attacker-controlled input can run arbitrary OS commands with the app's privileges.",
        "Avoid the shell: pass an argument list to subprocess with shell=False and validate inputs against an allowlist."),
    "code-injection": (
        "Attacker-controlled input can execute arbitrary code inside the application process.",
        "Remove eval/exec on dynamic input. Parse data with a real parser (json, ast.literal_eval) or dispatch via a fixed table."),
    "sql-injection": (
        "Attacker can read, modify or delete database contents by altering the query.",
        "Use parameterised queries or an ORM's bound parameters. Never build SQL with string formatting."),
    "hardcoded-secret": (
        "Anyone with repo access can use the credential; it persists in git history.",
        "Rotate the credential now, remove it from the code and history, and load it from an environment variable or secret manager."),
    "vulnerable-dependency": (
        "A known vulnerability in a third-party package may be reachable from the app.",
        "Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability."),
    "weak-hash": (
        "MD5/SHA-1 are collision-prone; hashed passwords or signatures can be forged or cracked.",
        "Use SHA-256 or better for integrity, and a password hash (argon2, bcrypt, scrypt) for passwords."),
    "deserialization": (
        "Deserialising untrusted data can lead to remote code execution.",
        "Use a data-only format such as JSON, or yaml.safe_load. Never unpickle data from untrusted sources."),
    "xss": (
        "Attacker script runs in a victim's browser, enabling session theft and page tampering.",
        "Enable template autoescaping, avoid mark_safe/Markup on user data, and add a Content-Security-Policy."),
    "debug-mode": (
        "Debug mode exposes stack traces and may expose an interactive console to attackers.",
        "Disable debug in production and drive it from configuration, not code."),
    "no-timeout": (
        "A network call without a timeout can hang the worker and enable denial of service.",
        "Pass an explicit timeout to every outbound request."),
    "url-scheme": (
        "urlopen accepts file: and custom schemes, allowing local file reads or SSRF.",
        "Validate that the URL scheme is http or https before opening it."),
    "tls-verify": (
        "Disabled certificate verification allows man-in-the-middle interception.",
        "Remove verify=False. If a private CA is needed, point verify at the CA bundle."),
    "bind-all": (
        "Binding to 0.0.0.0 exposes the service on every network interface.",
        "Bind to 127.0.0.1 unless external access is intended, and put a reverse proxy or firewall in front."),
    "assert": (
        "Asserts are stripped under python -O, so any security check done with assert silently disappears.",
        "Replace assert with explicit checks that raise exceptions for runtime validation."),
    "cleartext-http": (
        "Traffic over plain HTTP can be read or altered in transit.",
        "Use https URLs and redirect or reject plain HTTP."),
    "csrf": (
        "A malicious site can make a logged-in user's browser perform unwanted actions.",
        "Enable the framework's CSRF protection and use SameSite cookies for state-changing requests."),
}

# Top categories only: (option, one-line trade-off).
ALTERNATIVES: dict[str, list[tuple[str, str]]] = {
    "command-injection": [
        ("subprocess with an argument list, shell=False", "Safest and simple, but no pipes or shell globbing."),
        ("Native Python library instead of a command", "Removes the process entirely, but needs a rewrite."),
        ("Allowlist and shlex.quote the input", "Smallest diff, but quoting mistakes are easy to make."),
    ],
    "sql-injection": [
        ("Parameterised queries", "Minimal change and robust, but cannot parameterise table or column names."),
        ("ORM query builder", "Safe by default, but a larger refactor and some performance overhead."),
    ],
    "hardcoded-secret": [
        ("Environment variable", "Easy, but visible to the process environment and needs deploy wiring."),
        ("Secret manager (Vault, cloud KMS)", "Rotation and audit, but adds infrastructure and a runtime dependency."),
    ],
    "vulnerable-dependency": [
        ("Upgrade to the fixed version", "Proper fix, but may bring breaking changes."),
        ("Pin and add a mitigation", "No code churn, but the vulnerability remains and needs tracking."),
        ("Replace the package", "Removes the risk long term, but is the costliest change."),
    ],
}

_SEV = {s: i for i, s in enumerate([Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info])}
_CONF = {c: i for i, c in enumerate([Confidence.high, Confidence.medium, Confidence.low])}
_VER = {v: i for i, v in enumerate([Verification.confirmed, Verification.potential, Verification.unverified])}


def prioritise(findings: list[Finding]) -> list[Finding]:
    """Severity, then confidence, then verification (best first); file and line break ties."""
    return sorted(findings, key=lambda f: (_SEV[f.severity], _CONF[f.confidence], _VER[f.verification], f.file, f.line))


def enrich(findings: list[Finding]) -> list[Finding]:
    """Return copies with KB text filled in; text a scanner already set is kept."""
    out = []
    for f in findings:
        impact, fix = KB.get(f.category, ("", ""))
        alts = [Alternative(option=o, tradeoff=t) for o, t in ALTERNATIVES.get(f.category, [])]
        out.append(f.model_copy(update={"impact": f.impact or impact, "remediation": f.remediation or fix,
                                        "alternatives": f.alternatives or alts}))
    return out
