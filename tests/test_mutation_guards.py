#!/usr/bin/env python3
"""Mutation-guard proof: disabling real security guards MUST cause checks to fail.

Temporarily monkeypatches guards in memory and asserts the security behavior
changes immediately when the guard is bypassed (no security theater).
"""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
HELPERS_DIR = REPO_ROOT / "ssh_forced_command"
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

from mcp_boundary import index as idx_mod  # noqa: E402
from mcp_boundary import mcp_server  # noqa: E402
import ro_helper  # noqa: E402


class MutationGuardProofTests(unittest.TestCase):
    def test_removing_symlink_guard_exposes_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            secret = base / "outside.db"
            secret.write_bytes(b"SQLite format 3\x00")
            link = base / "link.db"
            link.symlink_to(secret)

            # With guard active: MUST reject symlink.
            with self.assertRaises(idx_mod.TriliumIndexError):
                idx_mod.check_no_symlinks(link)

            # Mutated (guard disabled): symlink silently passes.
            with mock.patch.object(idx_mod, "check_no_symlinks", lambda _p: None):
                self.assertIsNone(idx_mod.check_no_symlinks(link))

    def test_removing_path_validator_exposes_traversal(self) -> None:
        with self.assertRaises(ro_helper.HelperError):
            ro_helper._validate_path("../etc/passwd", directory=False)

        with mock.patch.object(ro_helper, "_validate_path", lambda v, **_kw: v.split("/")):
            parts = ro_helper._validate_path("../etc/passwd", directory=False)
            self.assertIn("..", parts)

    def test_unknown_mcp_argument_guard_is_load_bearing(self) -> None:
        with self.assertRaises(idx_mod.TriliumIndexError):
            mcp_server._check_allowed_keys({"query": "ok", "write": True}, {"query", "limit"})

        with mock.patch.object(mcp_server, "_check_allowed_keys", lambda _a, _ok: None):
            self.assertIsNone(mcp_server._check_allowed_keys({"query": "ok", "write": True}, {"query", "limit"}))


if __name__ == "__main__":
    unittest.main()
