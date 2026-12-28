#!/usr/bin/env python3
"""Enforce <500-token Layer-1 bootstrap budget and >75% savings vs full load."""
from __future__ import annotations

import math
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
BOOT_DIR = REPO_ROOT / "examples" / "bootstrap"


def est_tokens_bytes_div4(text: str) -> int:
    return math.ceil(len(text.encode("utf-8")) / 4)


class BootstrapBudgetTests(unittest.TestCase):
    def test_layer1_index_under_500_tokens_and_saves_75pct(self) -> None:
        idx = (BOOT_DIR / "BOOTSTRAP-INDEX.md").read_text(encoding="utf-8")
        ctx = (BOOT_DIR / "CONTEXT.md").read_text(encoding="utf-8")
        agents = (BOOT_DIR / "AGENTS.md").read_text(encoding="utf-8")

        idx_tok = est_tokens_bytes_div4(idx)
        full_tok = est_tokens_bytes_div4(ctx) + est_tokens_bytes_div4(agents)

        self.assertLessEqual(len(idx.encode("utf-8")), 2048)
        self.assertLess(idx_tok, 500, f"BOOTSTRAP-INDEX too large: {idx_tok} est tokens")
        self.assertLess(idx_tok * 4, full_tok, f"expected >75% savings: {idx_tok} vs {full_tok}")


if __name__ == "__main__":
    unittest.main()
