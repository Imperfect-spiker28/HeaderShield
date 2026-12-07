"""Command-line interface for HeaderShield."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .auditor import AuditResult, audit_headers, fetch_headers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headershield",
        description="Audit HTTP response headers for security posture, CORS, and cookie hygiene.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a live URL or saved JSON header file")
    p_scan.add_argument("url", nargs="?", default=None, help="Target HTTP/HTTPS URL")
    p_scan.add_argument("--from-json", dest="from_json", default=None, help="Path to JSON header object")
    p_scan.add_argument("--fail-on", choices=["high", "medium", "low"], default=None, help="Exit 1 on severity")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument("--markdown", action="store_true", help="Emit Markdown table")
    return parser


def _load_json_headers(path: str | Path) -> List[Tuple[str, str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON header snapshot must be an object mapping header names to values.")
    pairs: List[Tuple[str, str]] = []
    for k, v in data.items():
        if isinstance(v, list):
            for item in v:
                pairs.append((str(k), str(item)))
        else:
            pairs.append((str(k), str(v)))
    return pairs


def _render_markdown(result: AuditResult) -> str:
    lines = [
        f"### HeaderShield Report — `{result.target}`",
        "",
        f"- **Score:** {result.score}/100 (**Grade {result.grade}**)",
        f"- **Findings:** {len(result.findings)}",
        "",
    ]
    if not result.findings:
        lines.append("All security header checks passed.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Header | Message |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for f in result.findings:
        lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.header}` | {f.message} |")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.url and not args.from_json:
            print("Error: Provide either a URL or --from-json.", file=sys.stderr)
            return 2

        try:
            if args.from_json:
                pairs = _load_json_headers(args.from_json)
                target = args.from_json
            else:
                pairs = fetch_headers(args.url)
                target = args.url
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        result = audit_headers(target, pairs)
        if args.json:
            print(
                json.dumps(
                    {
                        "target": result.target,
                        "score": result.score,
                        "grade": result.grade,
                        "findings": [
                            {
                                "rule_id": f.rule_id,
                                "severity": f.severity,
                                "header": f.header,
                                "message": f.message,
                                "remediation": f.remediation,
                            }
                            for f in result.findings
                        ],
                    },
                    indent=2,
                )
            )
        elif args.markdown:
            print(_render_markdown(result))
        else:
            print(f"Target: {result.target} | Score: {result.score}/100 (Grade {result.grade})")
            for f in result.findings:
                print(f"[{f.severity}] {f.rule_id} {f.header}: {f.message}")

        if args.fail_on and result.should_fail(args.fail_on):
            return 1
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
