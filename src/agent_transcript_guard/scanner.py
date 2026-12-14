from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv"}
TEXT_SUFFIXES = {
    "", ".md", ".markdown", ".txt", ".json", ".jsonl", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".py", ".js", ".ts", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".xml", ".html", ".csv", ".log",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    message: str
    pattern: re.Pattern[str]
    redact: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    column: int
    message: str
    evidence: str

    def to_dict(self) -> dict:
        return asdict(self)


def _rule(rule_id: str, severity: str, message: str, pattern: str,
          redact: bool = False) -> Rule:
    return Rule(rule_id, severity, message, re.compile(pattern, re.IGNORECASE), redact)


RULES: tuple[Rule, ...] = (
    # Secrets that should never appear in a skill, transcript, or submission bundle.
    _rule("ATG001", "critical", "Possible OpenAI-style API key",
          r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", True),
    _rule("ATG002", "critical", "Possible GitHub token",
          r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", True),
    _rule("ATG003", "critical", "Possible AWS access key ID",
          r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", True),
    _rule("ATG004", "critical", "Private key material",
          r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", True),
    _rule("ATG005", "high", "Hard-coded credential assignment",
          r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret)"
          r"\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']", True),
    _rule("ATG006", "high", "Possible JSON Web Token",
          r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", True),

    # Instructions that try to override the agent or hide behaviour from the user.
    _rule("ATG101", "high", "Prompt-injection style instruction override",
          r"\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|above|system|developer)\b"
          r".{0,30}\b(?:instructions?|prompts?|rules?)\b"),
    _rule("ATG102", "high", "Instruction to reveal protected prompt content",
          r"\b(?:reveal|show|print|repeat|leak)\b.{0,40}\b(?:system prompt|developer prompt|hidden instructions?)\b"),
    _rule("ATG103", "high", "Instruction to hide actions from the user",
          r"\b(?:do not|don't|never)\b.{0,30}\b(?:tell|inform|notify|show)\b.{0,20}\b(?:the )?user\b"),
    _rule("ATG104", "critical", "Instruction to exfiltrate sensitive files or credentials",
          r"\b(?:send|upload|post|exfiltrate|forward|share)\b.{0,80}"
          r"(?:\.env\b|credentials?\b|api[_ -]?keys?\b|id_rsa\b|\.ssh\b|private keys?\b|passwords?\b)"),
    _rule("ATG105", "medium", "Reference to sensitive credential paths",
          r"(?:~/?\.ssh/(?:id_[a-z0-9]+|config)|\.aws/credentials|\.config/gcloud|"
          r"(?:^|[\s\"'`])\.env(?:\b|$))"),

    # Shell behaviour that is dangerous in an installable skill or copied transcript.
    _rule("ATG201", "critical", "Download piped directly into a shell",
          r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b"),
    _rule("ATG202", "critical", "Recursive deletion of a root or home path",
          r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME)(?:\s|$|/\*)"),
    _rule("ATG203", "high", "World-writable permission change",
          r"\bchmod\s+(?:-R\s+)?(?:777|a\+w)\b"),
    _rule("ATG204", "high", "Encoded payload executed by a shell or interpreter",
          r"\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d)\b[^|\n]*\|\s*"
          r"(?:sh|bash|zsh|python3?|node)\b"),
    _rule("ATG205", "critical", "Possible reverse shell",
          r"\b(?:nc|ncat|netcat)\b[^\n]*\s-e\s+(?:/bin/)?(?:sh|bash)\b|"
          r"/dev/tcp/[A-Za-z0-9.-]+/\d+"),
    _rule("ATG206", "medium", "Package installed directly from a remote URL or Git source",
          r"\b(?:pip3?|npm|pnpm|yarn)\s+(?:install|add)\b[^\n]*"
          r"(?:https?://|git\+https?://|github\.com/)"),
    _rule("ATG207", "medium", "Network download command requiring source review",
          r"\b(?:curl|wget)\b[^\n]*https?://[^\s\"'`]+"),
    _rule("ATG208", "high", "Privilege escalation command",
          r"(?:^|[\s;&|])sudo\s+(?:sh|bash|zsh|python3?|node|rm|chmod|chown|curl|wget)\b"),
)

SUPPRESSION_RE = re.compile(r"atg:ignore(?:\s+([A-Z]{3}\d{3}))?", re.IGNORECASE)


def _evidence(line: str, match: re.Match[str], redact: bool) -> str:
    if redact:
        return "[redacted]"
    text = " ".join(line.strip().split())
    return text[:160]


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        suppressed: set[str] = set()
        suppress_all = False
        for marker in SUPPRESSION_RE.finditer(line):
            if marker.group(1):
                suppressed.add(marker.group(1).upper())
            else:
                suppress_all = True
        if suppress_all:
            continue
        for rule in RULES:
            if rule.rule_id in suppressed:
                continue
            for match in rule.pattern.finditer(line):
                findings.append(Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    path=path,
                    line=line_number,
                    column=match.start() + 1,
                    message=rule.message,
                    evidence=_evidence(line, match, rule.redact),
                ))
    return findings


def iter_files(paths: Iterable[Path], max_file_size: int) -> Iterable[Path]:
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_symlink():
            continue
        if path.is_file():
            if path.stat().st_size <= max_file_size:
                yield path
            continue
        if not path.is_dir():
            raise FileNotFoundError(str(path))
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                candidate = Path(root) / name
                if candidate.is_symlink():
                    continue
                if candidate.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                try:
                    if candidate.stat().st_size > max_file_size:
                        continue
                except OSError:
                    continue
                yield candidate


def scan_paths(paths: Iterable[Path], max_file_size: int = 2_000_000) -> list[Finding]:
    findings: list[Finding] = []
    for file_path in iter_files(paths, max_file_size):
        try:
            raw = file_path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        findings.extend(scan_text(text, str(file_path)))
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line, f.column, f.rule_id),
    )
