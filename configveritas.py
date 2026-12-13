#!/usr/bin/env python3
"""ConfigVeritas (Free, MIT): static audit of MCP configuration files.

Reads local JSON only. Never executes servers, never makes network calls,
never prints secret values (key names and patterns only).
A clean score means no known risky pattern was found; it is not a
guarantee that a server is safe.
"""
import json
import re
import sys
from collections import namedtuple
from pathlib import Path

Finding = namedtuple("Finding", ["server", "severity", "code", "label", "points", "fix"])

SECRET_KEY = re.compile(r"(key|token|secret|password|passwd|auth|credential)", re.I)
PLACEHOLDER = re.compile(r"^(\$\{.*\}|<.*>|your[-_ ]|xxx+|changeme|redacted)", re.I)
DANGEROUS = [
    (r"curl[^|]*\|\s*(sh|bash)", "AMA001", "Remote script piped to shell (curl|sh)", 40),
    (r"wget[^|]*\|\s*(sh|bash)", "AMA002", "Remote script piped to shell (wget|sh)", 40),
    (r"\brm\s+-rf\b", "AMA003", "Destructive delete command", 40),
    (r"\bsudo\b", "AMA004", "Privilege escalation via sudo", 30),
    (r"--privileged", "AMA005", "Docker privileged mode", 35),
    (r"--allow-all|--dangerously", "AMA006", "Full-permission flag", 30),
    (r"chmod\s+777", "AMA007", "World-writable permissions (chmod 777)", 20),
]
BROAD_PATHS = {"/", "~", "$HOME", "/home", "C:\\", "/Users"}
FIXES = {
    "AMA001": "Download, inspect, and pin the script; never pipe a remote script to a shell.",
    "AMA002": "Download, inspect, and pin the script; never pipe a remote script to a shell.",
    "AMA003": "Remove destructive commands from server startup.",
    "AMA004": "Run the server as an unprivileged user.",
    "AMA005": "Drop --privileged; grant only the specific capabilities needed.",
    "AMA006": "Replace full-permission flags with an explicit allowlist.",
    "AMA007": "Use least-privilege file permissions (e.g. 750/640).",
    "AMA010": "Remove auto-confirm install flags; review packages before first run.",
    "AMA011": "Pin an exact package version to avoid rug-pull updates.",
    "AMA012": "Scope filesystem access to the project directory only.",
    "AMA013": "Pass secrets via environment references, not plaintext arguments.",
    "AMA014": "Never expose credential directories to an MCP server.",
    "AMA015": "Reference secrets via ${VAR}; keep values out of config files.",
    "AMA016": "Reference header secrets via ${VAR}; keep values out of config files.",
    "AMA017": "Remove embedded credentials from the URL; use an auth header reference.",
    "AMA018": "Use https for remote MCP endpoints.",
    "AMA019": "Configure an authorization header for the remote endpoint.",
    "AMA020": "Fix the configuration structure so it can be fully audited.",
}


def _f(server, severity, code, label, points):
    return Finding(server, severity, code, label, points, FIXES.get(code, ""))


def scan_detailed(cfg):
    """Return (servers_dict, [Finding], score_0_100)."""
    if not isinstance(cfg, dict):
        return {}, [_f("-", "high", "AMA020", "Top-level config is not an object", 20)], 20
    servers = cfg.get("mcpServers") or cfg.get("servers") or {}
    if not isinstance(servers, dict):
        return {}, [_f("-", "high", "AMA020", "Server map is not an object", 20)], 20
    findings = []
    for name, s in servers.items():
        if not isinstance(s, dict):
            findings.append(_f(name, "high", "AMA020", "Server entry is not an object", 20))
            continue
        cmd = str(s.get("command", ""))
        raw_args = s.get("args", [])
        if not isinstance(raw_args, list):
            findings.append(_f(name, "medium", "AMA020", "args is not a list; cannot fully audit", 10))
            raw_args = [raw_args]
        args = [str(a) for a in raw_args]
        joined = " ".join([cmd] + args)
        for pat, code, label, pts in DANGEROUS:
            if re.search(pat, joined):
                findings.append(_f(name, "high", code, label, pts))
        if cmd in ("npx", "uvx", "pnpm", "bunx"):
            if "-y" in args or "--yes" in args:
                findings.append(_f(name, "medium", "AMA010",
                                   "Auto-confirm package install (-y) runs third-party code unreviewed", 15))
            pkgs = [a for a in args if not a.startswith("-")]
            if pkgs and "@" not in pkgs[0].lstrip("@") and "==" not in pkgs[0]:
                findings.append(_f(name, "medium", "AMA011",
                                   f"Unpinned package version: {pkgs[0]} (rug-pull risk)", 15))
        for a in args:
            mount = a.split(":")[0] if (":" in a and a.startswith(("/", "~", "$"))) else a
            if mount in BROAD_PATHS or mount.rstrip("/") in ("/", "~") or \
                    re.fullmatch(r"/(home|Users)/[^/]+/?", mount):
                findings.append(_f(name, "high", "AMA012", f"Over-broad filesystem path: {a}", 25))
            m = re.search(r"(?i)(api[-_]?key|token|secret|password)\s*[=:]\s*(\S+)", a)
            if m and not PLACEHOLDER.search(m.group(2)):
                findings.append(_f(name, "medium", "AMA013",
                                   "Secret appears in plaintext in args (value masked)", 15))
            if any(d in a for d in (".ssh", ".aws", ".gnupg")):
                findings.append(_f(name, "high", "AMA014", f"Sensitive directory exposed: {a}", 35))
        env = s.get("env") or {}
        if not isinstance(env, dict):
            findings.append(_f(name, "medium", "AMA020", "env is not an object; cannot fully audit", 10))
            env = {}
        for k, v in env.items():
            if SECRET_KEY.search(str(k)) and isinstance(v, str) and v and not PLACEHOLDER.match(v) and "${" not in v:
                findings.append(_f(name, "medium", "AMA015",
                                   f"Secret appears in plaintext in env: {k} (value masked)", 15))
        headers = s.get("headers") or {}
        if isinstance(headers, dict):
            for k, v in headers.items():
                if isinstance(v, str) and v and not PLACEHOLDER.match(v) and "${" not in v and \
                        re.search(r"(?i)(authorization|api[-_]?key|token|secret)", str(k)):
                    findings.append(_f(name, "medium", "AMA016",
                                       f"Auth header appears to hold a plaintext secret: {k} (value masked)", 15))
        url = str(s.get("url", ""))
        if re.match(r"https?://[^/@]+:[^/@]+@", url):
            findings.append(_f(name, "high", "AMA017", "Credentials embedded in URL", 25))
        if url.startswith("http://"):
            findings.append(_f(name, "high", "AMA018", "Remote MCP over unencrypted http", 30))
        if url and not (s.get("headers") or s.get("auth")):
            findings.append(_f(name, "medium", "AMA019", "Remote MCP without an auth header configured", 10))
    score = min(100, sum(f.points for f in findings))
    return servers, findings, score


def scan(cfg):
    """Backward-compatible tuple API: (servers, [(server, severity, label, points)], score)."""
    servers, findings, score = scan_detailed(cfg)
    return servers, [(f.server, f.severity, f.label, f.points) for f in findings], score


def grade(score):
    return ("high risk" if score >= 60 else "medium risk" if score >= 25
            else "low risk" if score > 0 else "no known patterns found")


def report(cfg):
    servers, findings, score = scan_detailed(cfg)
    lines = ["# ConfigVeritas Report", "",
             f"Servers scanned: {len(servers)} | Risk score: {score}/100 | Grade: {grade(score)}", "",
             "> Static pattern audit. Servers are not executed. "
             "No findings does not mean no risk.", ""]
    if findings:
        lines += ["| Server | Severity | Code | Finding | Points |", "|---|---|---|---|---:|"]
        for f in sorted(findings, key=lambda x: -x.points):
            lines.append(f"| {f.server} | {f.severity} | {f.code} | {f.label} | {f.points} |")
        lines += ["", "## Recommended fix order"]
        seen = []
        for f in sorted(findings, key=lambda x: -x.points):
            if f.fix and f.fix not in seen:
                seen.append(f.fix)
        lines += [f"{i}. {fix}" for i, fix in enumerate(seen, 1)]
    else:
        lines.append("No known high-risk patterns found. Still pin versions, "
                     "apply least privilege, and re-scan after changes.")
    lines += ["", "---",
              "Free edition: 9 core rule classes. ConfigVeritas (US$49) adds advanced "
              "rules, detailed remediation reports and re-scan diffs; Team (US$199) adds "
              "multi-environment audits and policy gates. Contact: apexventures@muse.ai"]
    return "\n".join(lines) + "\n", score


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: configveritas.py <config.json> [report.md] [--fail-on SCORE]", file=sys.stderr)
        return 2
    fail_on = None
    if "--fail-on" in argv:
        i = argv.index("--fail-on")
        fail_on = int(argv[i + 1])
        del argv[i:i + 2]
    cfg = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    out, score = report(cfg)
    if len(argv) > 1:
        Path(argv[1]).write_text(out, encoding="utf-8")
        print(f"written {argv[1]} score={score}")
    else:
        print(out)
    return 1 if (fail_on is not None and score >= fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
