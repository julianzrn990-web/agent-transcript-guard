from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import RULES, SEVERITY_ORDER, scan_paths

SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-transcript-guard",
        description=(
            "Offline scanner for agent skills and session transcripts. "
            "It never uploads files or makes network requests."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan files or directories")
    scan.add_argument("paths", nargs="+", type=Path, help="Files or directories to scan")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument(
        "--fail-on", choices=tuple(SEVERITY_ORDER), default="high",
        help="Lowest severity that makes the command exit with status 1 (default: high)",
    )
    scan.add_argument(
        "--max-file-size", type=int, default=2_000_000,
        help="Skip files larger than this many bytes (default: 2000000)",
    )
    return parser


def render_text(findings) -> str:
    if not findings:
        return "No findings."
    lines = []
    for finding in findings:
        lines.append(
            f"{finding.path}:{finding.line}:{finding.column}: "
            f"{finding.severity.upper()} {finding.rule_id} {finding.message} "
            f"[{finding.evidence}]"
        )
    lines.append(f"\n{len(findings)} finding(s).")
    return "\n".join(lines)


def render_sarif(findings) -> str:
    rules = [
        {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.message},
            "fullDescription": {"text": rule.message},
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            "properties": {"severity": rule.severity},
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": finding.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {
                        "startLine": finding.line,
                        "startColumn": finding.column,
                    },
                }
            }],
        }
        for finding in findings
    ]
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "agent-transcript-guard",
                "version": __version__,
                "informationUri": "https://github.com/julianzrn990-web/agent-transcript-guard",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "scan":
        return 2
    if args.max_file_size <= 0:
        print("error: --max-file-size must be positive", file=sys.stderr)
        return 2
    try:
        findings = scan_paths(args.paths, max_file_size=args.max_file_size)
    except FileNotFoundError as exc:
        print(f"error: path not found: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps([finding.to_dict() for finding in findings], indent=2))
    elif args.format == "sarif":
        print(render_sarif(findings))
    else:
        print(render_text(findings))

    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
