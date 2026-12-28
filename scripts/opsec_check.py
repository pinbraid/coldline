#!/usr/bin/env python3
"""Generic CI & pre-publish secret/PII leak gate.

Checks tracked repository files for common credential markers, private network
addresses, non-example email addresses, and non-placeholder /home/<user> paths.
For operator-specific hostnames, domains, or identifiers, pass an external file
kept strictly outside Git via ``--denylist PATH`` or ``OPSEC_DENYLIST=PATH``.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", "__pycache__"}

PATTERNS: dict[str, re.Pattern[str]] = {
    "private_ipv4_rfc1918": re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3})\b"
    ),
    "private_ipv4_cgnat": re.compile(
        r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
    ),
    "private_home_path": re.compile(r"/home/(?!(?:u|user|runner)(?:/|\b))[A-Za-z0-9._-]{2,}"),
    "email_address": re.compile(
        r"\b[A-Za-z0-9._%+-]+@(?!(?:users\.noreply\.github\.com|example\.(?:com|org|net))\b)"
        r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),
    "pem_private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bcrypt_hash": re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"),
}


def _load_denylist(path: pathlib.Path) -> list[tuple[str, re.Pattern[str]]]:
    rules: list[tuple[str, re.Pattern[str]]] = []
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rules.append((f"denylist:{i}", re.compile(line, re.IGNORECASE)))
    return rules


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generic repository secret/PII leak gate.")
    ap.add_argument(
        "--denylist",
        default=os.environ.get("OPSEC_DENYLIST", ""),
        help="Optional external regex denylist file (kept outside Git).",
    )
    args = ap.parse_args(argv)

    rules = list(PATTERNS.items())
    if args.denylist:
        dl = pathlib.Path(args.denylist).expanduser()
        if not dl.is_file():
            print(f"OPSEC CHECK ERROR: denylist not found: {dl}", file=sys.stderr)
            return 2
        rules.extend(_load_denylist(dl))

    hits: list[str] = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or any(part in SKIP_PARTS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = p.relative_to(ROOT)
        for name, rx in rules:
            for m in rx.finditer(text):
                hits.append(f"{rel}: [{name}] matched len={len(m.group(0))}")

    if hits:
        print(f"OPSEC CHECK FAILED: {len(hits)} match(es):")
        for h in hits[:30]:
            print("  " + h)
        return 1
    print(f"OPSEC CHECK PASSED: 0 matches across {len(rules)} rules (all files scanned, no self-skip).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
