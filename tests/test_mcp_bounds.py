#!/usr/bin/env python3
"""Stdio protocol & audit regression tests for mcp_boundary.mcp_server."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_boundary import index as idx
from mcp_boundary import mcp_server as mcp


def _seed_db(db_path: Path) -> None:
    conn = idx.open_db(db_path)
    rows = [
        ("n1", "Cluster Node", "Infra / Cluster Node", "text", "text/html", "#infra", "2026-12-10T00:00:00Z", "h1", "Cluster node runs isolated containers.\ncafé notes here.", 0, "2026-12-18T00:00:00Z"),
        ("n2", "Percent 100%", "Ops / 100% Disk", "text", "text/html", "", "2026-12-10T00:00:00Z", "h2", "literal percent", 0, "2026-12-18T00:00:00Z"),
        ("n3", "Plain 100X", "Ops / 100X Disk", "text", "text/html", "", "2026-12-10T00:00:00Z", "h3", "should not match 100%", 0, "2026-12-18T00:00:00Z"),
        ("nlong", "Overlong Line", "Docs / Overlong Line", "text", "text/html", "", "2026-12-10T00:00:00Z", "h4", ("x" * 40000) + "\nsecond line", 0, "2026-12-18T00:00:00Z"),
    ]
    for r in rows:
        conn.execute(
            "INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            r,
        )
        conn.execute(
            "INSERT INTO notes_fts (note_id, title, breadcrumb, labels, body) VALUES (?, ?, ?, ?, ?)",
            (r[0], r[1], r[2], r[5], r[8]),
        )
    conn.execute("INSERT OR REPLACE INTO sync_meta VALUES ('last_success_utc', '2026-12-01T00:00:00Z')")
    conn.commit()
    conn.close()


class TriliumMCPRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / "trilium_index.db"
        _seed_db(self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_stdio_subprocess_negotiation_ping_and_all_four_tools(self) -> None:
        requests = [
            b"\n",
            b"\xff\xfe\n",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mcp_boundary_status"}}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_trilium_notes"}}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_trilium", "arguments": {"query": "café"}}}).encode() + b"\n",
            json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_trilium_note", "arguments": {"note_id": "n1", "start_line": 1, "max_lines": 10}}}).encode() + b"\n",
        ]
        env = dict(os.environ)
        env["MCP_BOUNDARY_DB_PATH"] = str(self.db)
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "mcp_boundary.mcp_server", "--max-age-hours", "24"],
            input=b"".join(requests),
            capture_output=True,
            cwd=str(REPO_ROOT),
            env=env,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
        replies = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[1]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(replies[2]["id"], 2)
        self.assertEqual(replies[2]["result"], {})
        tool_names = [t["name"] for t in replies[3]["result"]["tools"]]
        self.assertEqual(tool_names, ["mcp_boundary_status", "list_trilium_notes", "search_trilium", "read_trilium_note"])

        status_data = json.loads(replies[4]["result"]["content"][0]["text"])
        self.assertTrue(status_data["stale"])
        self.assertNotIn("db_path", status_data)
        self.assertNotIn(str(self.tmp), replies[4]["result"]["content"][0]["text"])

        self.assertFalse(replies[5]["result"]["isError"])
        self.assertIn("n1", replies[5]["result"]["content"][0]["text"])
        self.assertIn("[n1]", replies[6]["result"]["content"][0]["text"])
        self.assertIn("2: café notes here.", replies[7]["result"]["content"][0]["text"])

    def test_corrupt_db_does_not_crash_or_leak_path(self) -> None:
        bad = self.tmp / "corrupt.db"
        bad.write_bytes(b"this is definitely not sqlite3 data")
        resp = mcp.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_trilium", "arguments": {"query": "x"}}},
            db_path=bad,
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        text = resp["result"]["content"][0]["text"]
        self.assertNotIn(str(self.tmp), text)
        self.assertIn("DB_CORRUPT", text)

    def test_additional_properties_bool_rejection_like_escaping_and_overlong_line(self) -> None:
        # Unknown argument rejected
        r_extra = mcp.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_trilium_notes", "arguments": {"bogus": 1}}},
            db_path=self.db,
        )
        assert r_extra is not None
        self.assertTrue(r_extra["result"]["isError"])

        # Boolean rejected for integer
        r_bool = mcp.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_trilium_note", "arguments": {"note_id": "n1", "max_lines": True}}},
            db_path=self.db,
        )
        assert r_bool is not None
        self.assertTrue(r_bool["result"]["isError"])

        # Literal % wildcard does not match '100X'
        r_like = mcp.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_trilium_notes", "arguments": {"prefix": "100%"}}},
            db_path=self.db,
        )
        assert r_like is not None
        txt = r_like["result"]["content"][0]["text"]
        self.assertIn("n2", txt)
        self.assertNotIn("n3", txt)

        # Single line > 32 KiB returns bounded partial line, never inverted range, strictly <= 32 KiB
        r_long = mcp.handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_trilium_note", "arguments": {"note_id": "nlong", "start_line": 1}}},
            db_path=self.db,
        )
        assert r_long is not None
        long_txt = r_long["result"]["content"][0]["text"]
        self.assertLessEqual(len(long_txt.encode("utf-8")), mcp.MAX_READ_BYTES)
        self.assertIn("partial line 1", long_txt)
        self.assertIn("showing lines 1-1 of 2; continue with start_line=2", long_txt)
        self.assertNotIn("lines 1-0", long_txt)


if __name__ == "__main__":
    unittest.main()
