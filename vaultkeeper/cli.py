"""Command-line interface for VaultKeeper."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from .core import (
    Finding,
    render_json,
    render_text,
    scan_path,
)

__version__ = "0.1.0"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultkeeper",
        description="Scan files and directories for accidentally committed secrets.",
    )
    parser.add_argument("--version", action="version", version=f"vaultkeeper {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a file or directory tree")
    scan.add_argument("path", type=Path, help="file or directory to scan")
    scan.add_argument(
        "-f", "--format", choices=["text", "json"], default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--min-entropy", type=float, default=3.5,
        help="entropy threshold for the heuristic detector (default: 3.5)",
    )
    scan.add_argument(
        "--fail-on-found", action="store_true",
        help="exit 1 if any finding is present (for CI gating)",
    )
    return parser


def _render(findings: List[Finding], fmt: str) -> str:
    if fmt == "json":
        return render_json(findings)
    return render_text(findings)


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        if not args.path.exists():
            print(f"error: path not found: {args.path}", file=sys.stderr)
            return 2
        findings = scan_path(args.path, min_entropy=args.min_entropy)
        print(_render(findings, args.format))
        if args.fail_on_found and findings:
            return 1
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
