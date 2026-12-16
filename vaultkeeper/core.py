"""Core secret-detection engine for VaultKeeper.

Zero third-party dependencies. Detection combines:
  1. Signature regexes for well-known credential formats.
  2. Shannon-entropy heuristics for high-randomness string assignments.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Pattern, Tuple

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"


@dataclass(frozen=True)
class Rule:
    code: str
    severity: str
    pattern: Pattern
    message: str


def _rule(code: str, severity: str, regex: str, message: str) -> Rule:
    return Rule(code, severity, re.compile(regex), message)


# Ordered signatures. Each targets a distinct, recognizable credential format.
BUILTIN_RULES: Tuple[Rule, ...] = (
    _rule(
        "AWS_ACCESS_KEY_ID",
        SEVERITY_CRITICAL,
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        "AWS access key ID",
    ),
    _rule(
        "GITHUB_TOKEN",
        SEVERITY_CRITICAL,
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
        "GitHub personal access token",
    ),
    _rule(
        "PRIVATE_KEY_BLOCK",
        SEVERITY_CRITICAL,
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "Private key block",
    ),
    _rule(
        "SLACK_TOKEN",
        SEVERITY_HIGH,
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        "Slack API token",
    ),
    _rule(
        "GENERIC_API_KEY",
        SEVERITY_HIGH,
        r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}[\"']?",
        "Hardcoded credential assignment",
    ),
)

# Values that look random but are clearly placeholders, not real secrets.
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:changeme|change_me|placeholder|your[_-].*|example|sample|dummy|"
    r"test|xxxx+|tbd|none|null|true|false|\$\{.*\}|\{\{.*\}\}|<.*>)$"
)

_ASSIGNMENT_RE = re.compile(
    r"(?i)\b([A-Za-z_][\w.\-]*)\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{20,})[\"']?"
)


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy (bits/char) of *value*."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(value: str) -> bool:
    """True if *value* is an obvious non-secret placeholder."""
    return bool(_PLACEHOLDER_RE.match(value.strip()))


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    path: str
    line: int
    column: int
    message: str
    excerpt: str

    def masked_excerpt(self) -> str:
        """Redact the middle of the matched text for safe display."""
        text = self.excerpt
        if len(text) <= 8:
            return "*" * len(text)
        return f"{text[:4]}{'*' * (len(text) - 8)}{text[-4:]}"


_SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache",
    "node_modules", ".venv", "venv", "dist", "build", ".mypy_cache",
}
_BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".class", ".pyc", ".woff", ".woff2",
    ".ttf", ".eot", ".ico", ".mp4", ".mp3", ".apk", ".jar",
}


def scan_text(text: str, path: str, min_entropy: float = 3.5) -> List[Finding]:
    """Scan a single text blob and return all findings."""
    findings: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule in BUILTIN_RULES:
            for m in rule.pattern.finditer(line):
                findings.append(
                    Finding(
                        code=rule.code,
                        severity=rule.severity,
                        path=path,
                        line=line_no,
                        column=m.start() + 1,
                        message=rule.message,
                        excerpt=m.group(0),
                    )
                )
        # Entropy heuristic: high-randomness values assigned to a key.
        for m in _ASSIGNMENT_RE.finditer(line):
            value = m.group(2)
            if is_placeholder(value):
                continue
            if shannon_entropy(value) >= min_entropy:
                findings.append(
                    Finding(
                        code="HIGH_ENTROPY_VALUE",
                        severity=SEVERITY_MEDIUM,
                        path=path,
                        line=line_no,
                        column=m.start(2) + 1,
                        message="High-entropy value assigned to a key (possible secret)",
                        excerpt=value,
                    )
                )
    # De-duplicate findings from the same location emitted by different rules.
    seen: set[Tuple[str, int, int, str]] = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.path, f.line, f.column, f.code)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def iter_text_files(root: Path) -> Iterable[Path]:
    """Yield text files under *root*, skipping common noise directories."""
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS or part.startswith(".") for part in path.parts):
            continue
        if path.suffix.lower() in _BINARY_SUFFIXES:
            continue
        yield path


def scan_path(
    root: Path,
    min_entropy: float = 3.5,
    max_bytes: int = 2_000_000,
) -> List[Finding]:
    """Scan a file or directory tree, returning every finding."""
    findings: List[Finding] = []
    for path in iter_text_files(root):
        try:
            if path.stat().st_size > max_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "\x00" in text:  # binary disguised with a text suffix
            continue
        findings.extend(scan_text(text, str(path), min_entropy=min_entropy))
    return findings


# ---- Allowlist (suppress known / accepted findings) ----------------------

import hashlib


def finding_fingerprint(finding: "Finding") -> str:
    """Stable short fingerprint for a finding, independent of file-system paths.

    The fingerprint is derived from the finding's code, message, line and the
    *masked* excerpt, so it stays stable across machines and does not encode
    the secret itself. This lets teams commit an allowlist of accepted findings
    (e.g. test fixtures) without leaking the credential.
    """
    raw = f"{finding.code}|{finding.message}|{finding.line}|{finding.masked_excerpt()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_allowlist(path: Path) -> set[str]:
    """Read a newline-separated list of fingerprints (# comments allowed)."""
    if not path.exists():
        return set()
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def filter_allowlist(
    findings: List[Finding], allowlist: set[str]
) -> tuple[List[Finding], int]:
    """Return (remaining findings, number suppressed)."""
    if not allowlist:
        return findings, 0
    kept = [f for f in findings if finding_fingerprint(f) not in allowlist]
    return kept, len(findings) - len(kept)


# ---- Reporting -----------------------------------------------------------

_SEVERITY_ORDER = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, SEVERITY_MEDIUM: 2}


def render_text(findings: List[Finding]) -> str:
    """Human-readable, redacted report."""
    if not findings:
        return "VaultKeeper: no secrets detected."
    lines = ["VaultKeeper Secret Scan Report", "=" * 48]
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = " | ".join(f"{k}={counts[k]}" for k in sorted(counts, key=lambda s: _SEVERITY_ORDER.get(s, 9)))
    lines.append(f"{len(findings)} finding(s): {summary}")
    lines.append("")
    for f in sorted(findings, key=lambda x: (_SEVERITY_ORDER.get(x.severity, 9), x.path, x.line)):
        lines.append(f"[{f.severity.upper():8}] {f.code}  {f.path}:{f.line}:{f.column}")
        lines.append(f"           {f.message}")
        lines.append(f"           match: {f.masked_excerpt()}")
    return "\n".join(lines)


def render_json(findings: List[Finding]) -> str:
    """Machine-readable JSON report (values redacted)."""
    import json

    payload = [
        {
            "code": f.code,
            "severity": f.severity,
            "path": f.path,
            "line": f.line,
            "column": f.column,
            "message": f.message,
            "masked_excerpt": f.masked_excerpt(),
        }
        for f in findings
    ]
    return json.dumps(payload, indent=2, ensure_ascii=False)
