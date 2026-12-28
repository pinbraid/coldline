#!/usr/bin/env python3
"""Tests for credential-free strict-SSH MCP bridge (mcp_boundary.ssh_bridge)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_boundary import index as idx
from mcp_boundary import ssh_bridge as bridge


class SSHBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / "trilium_index.db"
        conn = idx.open_db(self.db)
        conn.execute(
            "INSERT INTO notes VALUES ('n1', 'Bridge Note', 'Root / Bridge Note', 'text', 'text/html', '', '2026-12-10T00:00:00Z', 'h1', 'credential free retrieval', 0, '2026-12-18T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO notes_fts (note_id, title, breadcrumb, labels, body) VALUES ('n1', 'Bridge Note', 'Root / Bridge Note', '', 'credential free retrieval')"
        )
        conn.execute("INSERT OR REPLACE INTO sync_meta VALUES ('last_success_utc', '2026-12-18T00:00:00Z')")
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_ssh_command_flags_and_env_stripping(self) -> None:
        cmd = bridge.build_ssh_command(
            host="notes-ro@192.0.2.50",
            key_path=Path("/home/u/.config/mcp-boundary/key"),
            known_hosts_path=Path("/home/u/.config/mcp-boundary/known_hosts"),
            connect_timeout=7,
        )
        self.assertEqual(cmd[0], "/usr/bin/ssh")
        self.assertIn("-F", cmd)
        self.assertIn("/dev/null", cmd)
        self.assertIn("-T", cmd)
        for opt in (
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ConnectTimeout=7",
        ):
            self.assertIn(opt, cmd)
        self.assertEqual(cmd[-2:], ["--", "notes-ro@192.0.2.50"])

        with self.assertRaises(bridge.BridgeError):
            bridge.build_ssh_command(host="-oProxyCommand=bad", key_path=Path("/k"), known_hosts_path=Path("/kh"))

        with mock.patch.dict(os.environ, {"TRILIUM_ETAPI_TOKEN": "s1", "SERVICE_API_KEY": "s2", "CLOUD_API_KEY": "s3", "KEEP_ME": "ok"}):
            env = bridge.sanitized_env()
            for stripped in bridge.STRIPPED_ENV_KEYS:
                self.assertNotIn(stripped, env)
            self.assertEqual(env["KEEP_ME"], "ok")

    def test_bridge_config_permissions_and_unknown_key_rejected(self) -> None:
        cfg = self.tmp / "bridge.conf"
        cfg.write_text("host=u@192.0.2.1\nkey=/k\nknown_hosts=/kh\n", encoding="utf-8")
        os.chmod(cfg, 0o644)
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.load_bridge_config(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_PERMISSIONS")

        os.chmod(cfg, 0o600)
        parsed = bridge.load_bridge_config(cfg)
        self.assertEqual(parsed["host"], "u@192.0.2.1")

        cfg.write_text("host=u@192.0.2.1\netapi_token=NO\n", encoding="utf-8")
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.load_bridge_config(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_INVALID")

    def test_credential_free_check_and_proxy_round_trip(self) -> None:
        # Fake SSH transport invokes real mcp_boundary.mcp_server without any ETAPI token.
        fake_cmd = [sys.executable, "-B", "-m", "mcp_boundary.mcp_server", "--db", str(self.db)]
        with mock.patch.dict(os.environ, {"TRILIUM_ETAPI_TOKEN": "MUST_NOT_LEAK", "PYTHONPATH": str(REPO_ROOT)}):
            check = bridge.run_check(fake_cmd, timeout=10)
            self.assertEqual(check["status"], "ok")
            self.assertEqual(check["server_info"]["name"], "mcp-boundary-readonly")

            # Verify full proxy call via subprocess stdin/stdout
            req = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "search_trilium", "arguments": {"query": "credential"}}}) + "\n"
            proc = subprocess.run(
                [sys.executable, "-B", "-c", f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); from mcp_boundary import ssh_bridge as b; raise SystemExit(b.run_proxy({fake_cmd!r}, timeout=10))"],
                input=req,
                text=True,
                capture_output=True,
                cwd=str(REPO_ROOT),
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            reply = json.loads(proc.stdout.strip())
            self.assertEqual(reply["id"], 9)
            self.assertIn("[n1]", reply["result"]["content"][0]["text"])

    def test_timeout_fails_closed(self) -> None:
        slow_cmd = [sys.executable, "-B", "-c", "import time; time.sleep(5)"]
        with self.assertRaises(bridge.BridgeError) as ctx:
            bridge.run_check(slow_cmd, timeout=1)
        self.assertEqual(ctx.exception.code, "TIMEOUT")


if __name__ == "__main__":
    unittest.main()
