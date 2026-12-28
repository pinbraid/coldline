#!/usr/bin/env python3
"""Unit, protocol, security, and limit tests for restricted-workspace helpers."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = Path(__file__).resolve().parents[1] / "ssh_forced_command"
if str(HERE) not in sys.path:
    HELPERS_DIR = Path(__file__).resolve().parents[1] / "ssh_forced_command"
sys.path.insert(0, str(HELPERS_DIR))

import ro_helper as reader
import rw_helper as writer

READ_SCRIPT = HERE / "ro_helper.py"
WRITE_SCRIPT = HERE / "rw_helper.py"


def _make_tree(base: Path) -> Path:
    root = base / "codec"
    root.mkdir(mode=0o750)
    for d in reader.ALLOWED_DIRS:
        (root / d).mkdir(mode=0o750)
    return root


class CodecHelperProtocolAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = _make_tree(self.base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, script: Path, args: list[str] | None = None, stdin_bytes: bytes = b"") -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-B", str(script), *(args or [])],
            input=stdin_bytes,
            capture_output=True,
            timeout=10,
        )

    def test_status_op_and_cli_check_on_missing_default_config_fail_closed(self) -> None:
        # Subprocess uses DEFAULT_CONFIG_PATH (/etc/codec-workspace/root.conf), absent on workstation.
        for script in (READ_SCRIPT, WRITE_SCRIPT):
            for flag in ("--check", "--status"):
                proc = self._run_cli(script, [flag])
                if Path("/etc/codec-workspace/root.conf").exists():
                    self.assertIn(proc.returncode, (0, 1))
                else:
                    self.assertEqual(proc.returncode, 1)
                    data = json.loads(proc.stdout.decode("utf-8"))
                    self.assertEqual(data["status"], "error")
                    self.assertEqual(data["code"], "CONFIG_UNAVAILABLE")
                    self.assertTrue(proc.stderr.decode("utf-8").strip())

    def test_cli_rejects_unknown_flags_with_exit_2(self) -> None:
        for script in (READ_SCRIPT, WRITE_SCRIPT):
            proc = self._run_cli(script, ["--root", str(self.root)])
            self.assertEqual(proc.returncode, 2)
            data = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(data["status"], "error")
            self.assertEqual(data["code"], "INVALID_CLI_ARGS")
            self.assertIn("INVALID_CLI_ARGS", proc.stderr.decode("utf-8"))

    def _run_main_in_process(
        self,
        mod: object,
        argv: list[str],
        stdin_bytes: bytes = b"",
        **kwargs: object,
    ) -> tuple[int, str, str]:
        fake_stdin = mock.Mock()
        fake_stdin.buffer = io.BytesIO(stdin_bytes)
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(mod.sys, "stdin", fake_stdin), redirect_stdout(out), redirect_stderr(err):
            rc = mod.main(argv, **kwargs)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_rejects_malformed_json_non_utf8_and_non_dict(self) -> None:
        for mod in (reader, writer):
            for raw in (b"{bad json", b"\xff\xfe\x00", b'["not","a","dict"]', b"42"):
                rc, stdout_s, stderr_s = self._run_main_in_process(mod, [], stdin_bytes=raw, root=self.root)
                self.assertEqual(rc, 2, msg=f"mod={mod.COMPONENT} raw={raw!r}")
                data = json.loads(stdout_s)
                self.assertEqual(data["status"], "error")
                self.assertIn(data["code"], {"INVALID_JSON", "INVALID_REQUEST"})
                self.assertTrue(stderr_s.strip())

    def test_cli_rejects_oversized_stdin(self) -> None:
        rc, stdout_s, _ = self._run_main_in_process(
            reader, [], stdin_bytes=b"x" * (reader.MAX_STDIN_BYTES + 1), root=self.root
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout_s)["code"], "STDIN_TOO_LARGE")

        rc, stdout_s, _ = self._run_main_in_process(
            writer, [], stdin_bytes=b"x" * (writer.MAX_STDIN_BYTES + 1), root=self.root
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(stdout_s)["code"], "STDIN_TOO_LARGE")

    def test_root_conf_strict_validation_and_end_to_end_main(self) -> None:
        cfg_dir = self.base / "etc_codec"
        cfg_dir.mkdir(mode=0o755)
        cfg = cfg_dir / "root.conf"

        # Missing file -> CONFIG_UNAVAILABLE
        for mod in (reader, writer):
            with self.assertRaises(mod.HelperError) as ctx:
                mod.load_configured_root(cfg, require_root_owner=False)
            self.assertEqual(ctx.exception.code, "CONFIG_UNAVAILABLE")

        # Valid root.conf works end-to-end via main()
        cfg.write_text("# restricted-workspace root config\nroot=/srv/drop/steelgate\n", encoding="utf-8")
        os.chmod(cfg, 0o644)
        for mod in (reader, writer):
            self.assertEqual(mod.load_configured_root(cfg, require_root_owner=False), Path("/srv/drop/steelgate"))
            # require_root_owner=True rejects non-root file
            if os.getuid() != 0:
                with self.assertRaises(mod.HelperError) as ctx:
                    mod.load_configured_root(cfg, require_root_owner=True)
                self.assertEqual(ctx.exception.code, "CONFIG_INVALID")

        # End-to-end main() with config_path sets config_path field in status response
        for mod in (reader, writer):
            # Missing /srv/drop/steelgate on workstation causes ROOT_UNAVAILABLE after valid config load
            rc, stdout_s, stderr_s = self._run_main_in_process(
                mod, ["--check"], config_path=cfg, require_root_owner=False
            )
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(stdout_s)["code"], "ROOT_UNAVAILABLE")
            self.assertTrue(stderr_s.strip())

        # Symlinked config file, hardlinked config file, symlinked parent dir
        sym_cfg = cfg_dir / "sym.conf"
        sym_cfg.symlink_to(cfg)
        sym_dir = self.base / "sym_dir"
        sym_dir.symlink_to(cfg_dir)
        hl_cfg = cfg_dir / "hl.conf"
        os.link(cfg, hl_cfg)
        for mod in (reader, writer):
            for bad_path in (sym_cfg, sym_dir / "root.conf", hl_cfg, Path("relative/root.conf")):
                with self.assertRaises(mod.HelperError, msg=f"accepted {bad_path}") as ctx:
                    mod.load_configured_root(bad_path, require_root_owner=False)
                self.assertEqual(ctx.exception.code, "CONFIG_INVALID")
        os.unlink(hl_cfg)

        # Group-writable / world-writable file and parent dir
        for bad_mode in (0o664, 0o646):
            os.chmod(cfg, bad_mode)
            for mod in (reader, writer):
                with self.assertRaises(mod.HelperError) as ctx:
                    mod.load_configured_root(cfg, require_root_owner=False)
                self.assertEqual(ctx.exception.code, "CONFIG_INVALID")
        os.chmod(cfg, 0o644)
        os.chmod(cfg_dir, 0o775)
        for mod in (reader, writer):
            with self.assertRaises(mod.HelperError) as ctx:
                mod.load_configured_root(cfg, require_root_owner=False)
            self.assertEqual(ctx.exception.code, "CONFIG_INVALID")
        os.chmod(cfg_dir, 0o755)

        # Invalid directives, disallowed paths, empty, oversized
        bad_contents = [
            "",
            "# only comment\n",
            "root=/etc\n",
            "root=/srv/drop\n",
            "root=/srv/drop/../etc\n",
            "root=/srv/drop/a/b\n",
            "root=/srv/drop/BadCase\n",
            "root=/srv/drop/workspace/\n",
            "root=/srv/drop/one\nroot=/srv/drop/two\n",
            "root=/srv/drop/one\nextra=yes\n",
            "root=/srv/drop/one\x00\n",
            "root=/srv/drop/" + ("a" * (reader.MAX_CONFIG_BYTES + 10)) + "\n",
        ]
        for idx, body in enumerate(bad_contents):
            cfg.write_text(body, encoding="utf-8")
            for mod in (reader, writer):
                with self.assertRaises(mod.HelperError, msg=f"bad_contents[{idx}] accepted by {mod.COMPONENT}") as ctx:
                    mod.load_configured_root(cfg, require_root_owner=False)
                self.assertEqual(ctx.exception.code, "CONFIG_INVALID")

        # Verify status includes config_path when provided
        r_status = reader.handle_request({"op": "status"}, root=self.root, config_path=cfg)
        self.assertEqual(r_status["version"], "1.1.0")
        self.assertEqual(r_status["config_path"], str(cfg))
        w_status = writer.handle_request({"op": "status"}, root=self.root, config_path=cfg)
        self.assertEqual(w_status["version"], "1.1.0")
        self.assertEqual(w_status["config_path"], str(cfg))

    def test_status_in_process_valid_missing_and_symlink_root(self) -> None:
        r_status = reader.handle_request({"op": "status"}, root=self.root)
        self.assertEqual(r_status["status"], "ok")
        self.assertEqual(r_status["protocol_version"], "ssh-forced-v1")
        self.assertTrue(r_status["root_accessible"])
        self.assertEqual(set(r_status["directories"].keys()), set(reader.ALLOWED_DIRS))
        self.assertTrue(all(v == "ok" for v in r_status["directories"].values()))

        w_status = writer.handle_request({"op": "status"}, root=self.root)
        self.assertEqual(w_status["status"], "ok")
        self.assertEqual(w_status["protocol_version"], "ssh-forced-v1")
        self.assertEqual(w_status["directories"]["plans"], "ok:writable")
        self.assertEqual(w_status["directories"]["migrations"], "ok:writable")
        self.assertEqual(w_status["directories"]["drafts"], "ok:writable")
        self.assertEqual(w_status["directories"]["logs"], "ok:writable")
        self.assertEqual(w_status["directories"]["context"], "ok:operator_only")
        self.assertEqual(w_status["directories"]["manifests"], "ok:operator_only")
        self.assertEqual(w_status["directories"]["archive"], "ok:operator_only")

        missing = self.base / "does-not-exist"
        for mod in (reader, writer):
            with self.assertRaises(mod.HelperError) as ctx:
                mod.handle_request({"op": "status"}, root=missing)
            self.assertEqual(ctx.exception.code, "ROOT_UNAVAILABLE")

        sym = self.base / "sym-root"
        sym.symlink_to(self.root)
        for mod in (reader, writer):
            with self.assertRaises(mod.HelperError) as ctx:
                mod.handle_request({"op": "status"}, root=sym)
            self.assertEqual(ctx.exception.code, "ROOT_INVALID")

    def test_strict_schema_keys_ops_and_bool_int_rejection(self) -> None:
        # Unknown op
        for mod in (reader, writer):
            for bad_op in ("delete", "overwrite", "chmod", "exec"):
                with self.assertRaises(mod.HelperError) as ctx:
                    mod.handle_request({"op": bad_op}, root=self.root)
                self.assertEqual(ctx.exception.code, "UNSUPPORTED_OP")

        # Extra keys on status/list/read/create
        with self.assertRaises(reader.HelperError):
            reader.handle_request({"op": "status", "extra": 1}, root=self.root)
        with self.assertRaises(reader.HelperError):
            reader.handle_request({"op": "list", "extra": 1}, root=self.root)
        with self.assertRaises(reader.HelperError):
            reader.handle_request({"op": "read", "path": "drafts/a.md", "extra": 1}, root=self.root)
        with self.assertRaises(writer.HelperError):
            writer.handle_request({"op": "create", "path": "drafts/a.md", "content": "x", "extra": 1}, root=self.root)
        with self.assertRaises(writer.HelperError):
            writer.handle_request({"op": "create", "path": "drafts/a.md"}, root=self.root)

        # Bool / out-of-range ints rejected (not silently clamped)
        (self.root / "drafts" / "a.md").write_text("line1\n", encoding="utf-8")
        for bad_start in (True, False, 0, -1, "1", reader.MAX_START_LINE + 1):
            with self.assertRaises(reader.HelperError) as ctx:
                reader.handle_request({"op": "read", "path": "drafts/a.md", "start_line": bad_start}, root=self.root)
            self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT")
        for bad_max in (True, False, 0, -1, "5", reader.MAX_READ_LINES + 1):
            with self.assertRaises(reader.HelperError) as ctx:
                reader.handle_request({"op": "read", "path": "drafts/a.md", "max_lines": bad_max}, root=self.root)
            self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT")


class CodecHelperCapabilitiesAndBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = _make_tree(self.base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_read_all_seven_dirs_and_missing_optional_dir_handling(self) -> None:
        for d in reader.ALLOWED_DIRS:
            (self.root / d / f"{d}.md").write_text(f"hello {d}\n", encoding="utf-8")

        listing = reader.handle_request({"op": "list"}, root=self.root)
        self.assertEqual(listing["count"], 7)
        self.assertFalse(listing["truncated"])
        self.assertEqual(listing["missing_dirs"], [])
        for d in reader.ALLOWED_DIRS:
            res = reader.handle_request({"op": "read", "path": f"{d}/{d}.md"}, root=self.root)
            self.assertEqual(res["lines"], [f"hello {d}"])
            self.assertEqual(res["slice_sha256"], hashlib.sha256(f"hello {d}".encode()).hexdigest())

        # Remove archive/ and confirm subdir="" lists remaining dirs with missing_dirs=["archive"].
        (self.root / "archive" / "archive.md").unlink()
        (self.root / "archive").rmdir()
        listing2 = reader.handle_request({"op": "list"}, root=self.root)
        self.assertEqual(listing2["missing_dirs"], ["archive"])
        self.assertEqual(listing2["count"], 6)

        # Explicit missing subdir fails closed.
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "list", "subdir": "archive"}, root=self.root)
        self.assertEqual(ctx.exception.code, "NOT_FOUND")

    def test_write_allowed_and_blocked_operator_dirs(self) -> None:
        for d in ("plans", "migrations", "drafts", "logs"):
            rel = f"{d}/item.md"
            r1 = writer.handle_request({"op": "create", "path": rel, "content": "first\r\n"}, root=self.root)
            self.assertEqual(r1["status"], "ok")
            self.assertEqual(r1["bytes"], 6)
            self.assertEqual(r1["total_bytes"], 6)
            self.assertEqual(r1["written_sha256"], hashlib.sha256(b"first\n").hexdigest())

            # Verify mode 0640 (masking process umask check on fchmod)
            mode = stat.S_IMODE((self.root / rel).stat().st_mode)
            self.assertEqual(mode, 0o640)

            r2 = writer.handle_request({"op": "append", "path": rel, "content": "second\n"}, root=self.root)
            self.assertEqual(r2["bytes"], 7)
            self.assertEqual(r2["total_bytes"], 13)
            self.assertEqual((self.root / rel).read_bytes(), b"first\nsecond\n")

            # No overwrite
            with self.assertRaises(writer.HelperError) as ctx:
                writer.handle_request({"op": "create", "path": rel, "content": "overwrite\n"}, root=self.root)
            self.assertEqual(ctx.exception.code, "FILE_EXISTS")

        # Append to missing file fails
        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "append", "path": "drafts/missing.md", "content": "x\n"}, root=self.root)
        self.assertEqual(ctx.exception.code, "NOT_FOUND")

        # Operator-published directories strictly blocked
        for d in ("context", "manifests", "archive"):
            rel = f"{d}/blocked.md"
            with self.assertRaises(writer.HelperError) as ctx:
                writer.handle_request({"op": "create", "path": rel, "content": "nope\n"}, root=self.root)
            self.assertEqual(ctx.exception.code, "OPERATOR_DIR_BLOCKED")
            self.assertFalse((self.root / rel).exists())

    def test_failed_write_unlinks_empty_create_file_for_clean_retry(self) -> None:
        rel = "drafts/retry.md"
        with mock.patch.object(writer.os, "write", side_effect=OSError(28, "No space left")):
            with self.assertRaises(writer.HelperError) as ctx:
                writer.handle_request({"op": "create", "path": rel, "content": "hello\n"}, root=self.root)
            self.assertEqual(ctx.exception.code, "IO_ERROR")
        self.assertFalse((self.root / rel).exists())

        # Retry succeeds cleanly with zero leftover tombstone.
        res = writer.handle_request({"op": "create", "path": rel, "content": "hello\n"}, root=self.root)
        self.assertEqual(res["status"], "ok")
        self.assertEqual((self.root / rel).read_bytes(), b"hello\n")

    def test_traversal_disallowed_names_control_chars_and_depth(self) -> None:
        bad_paths = [
            "",
            "../outside.md",
            "drafts/../context/escape.md",
            "/etc/passwd",
            "~/secret.md",
            "drafts\\win.md",
            "C:drafts/a.md",
            "drafts/.hidden.md",
            "drafts/script.sh",
            "drafts/index.db",
            "drafts/.env",
            "drafts/id_ed25519",
            "drafts/private.pem",
            "drafts/bad\x00name.md",
            "drafts/bad\nname.md",
            "drafts/bad\x7fname.md",
            "drafts/" + "/".join(f"d{i}" for i in range(9)) + "/deep.md",
            "other/file.md",
            "drafts",
        ]
        for p in bad_paths:
            if p == "":
                continue
            with self.assertRaises(reader.HelperError, msg=f"read accepted {p!r}"):
                reader.handle_request({"op": "read", "path": p}, root=self.root)
            with self.assertRaises(writer.HelperError, msg=f"write accepted {p!r}"):
                writer.handle_request({"op": "create", "path": p, "content": "x\n"}, root=self.root)

        # Placeholder rejected on write
        with self.assertRaises(writer.HelperError):
            writer.handle_request({"op": "create", "path": "drafts/[url-holder].md", "content": "x\n"}, root=self.root)

        # Bare CR and NUL rejected in write content
        for bad_content in ("a\rb", "a\x00b", "a\x1bb", "a\x7fb"):
            with self.assertRaises(writer.HelperError):
                writer.handle_request({"op": "create", "path": "drafts/ctrl.md", "content": bad_content}, root=self.root)

    def test_symlink_hardlink_fifo_binary_and_invalid_utf8_rejected(self) -> None:
        outside = self.base / "outside.md"
        outside.write_text("outside secret\n", encoding="utf-8")

        # File symlink
        file_sym = self.root / "drafts" / "sym.md"
        file_sym.symlink_to(outside)
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/sym.md"}, root=self.root)
        self.assertEqual(ctx.exception.code, "SYMLINK_REJECTED")
        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "append", "path": "drafts/sym.md", "content": "x\n"}, root=self.root)
        self.assertEqual(ctx.exception.code, "SYMLINK_REJECTED")

        # Directory symlink
        outside_dir = self.base / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "x.md").write_text("x\n", encoding="utf-8")
        dir_sym = self.root / "drafts" / "linked_dir"
        dir_sym.symlink_to(outside_dir)
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/linked_dir/x.md"}, root=self.root)
        self.assertEqual(ctx.exception.code, "SYMLINK_REJECTED")
        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "create", "path": "drafts/linked_dir/y.md", "content": "x\n"}, root=self.root)
        self.assertEqual(ctx.exception.code, "SYMLINK_REJECTED")

        # Hardlink (st_nlink == 2)
        orig = self.root / "drafts" / "orig.md"
        orig.write_text("orig\n", encoding="utf-8")
        hl = self.root / "drafts" / "hard.md"
        os.link(orig, hl)
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/hard.md"}, root=self.root)
        self.assertEqual(ctx.exception.code, "HARDLINK_REJECTED")
        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "append", "path": "drafts/hard.md", "content": "x\n"}, root=self.root)
        self.assertEqual(ctx.exception.code, "HARDLINK_REJECTED")

        # Named FIFO (must reject without blocking!)
        fifo = self.root / "drafts" / "pipe.md"
        os.mkfifo(fifo)
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/pipe.md"}, root=self.root)
        self.assertEqual(ctx.exception.code, "NOT_REGULAR_FILE")
        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "append", "path": "drafts/pipe.md", "content": "x\n"}, root=self.root)
        self.assertEqual(ctx.exception.code, "NOT_REGULAR_FILE")

        # Listing omits symlink, hardlink, FIFO, dotfiles, excluded suffixes
        (self.root / "drafts" / ".hidden.md").write_text("h\n", encoding="utf-8")
        (self.root / "drafts" / "notes.db").write_bytes(b"sqlite")
        (self.root / "drafts" / "keep.md").write_text("ok\n", encoding="utf-8")
        listed = reader.handle_request({"op": "list", "subdir": "drafts"}, root=self.root)["files"]
        self.assertEqual(listed, ["drafts/keep.md"])

        # Binary (NUL) & invalid UTF-8 rejected on read
        (self.root / "drafts" / "bin.txt").write_bytes(b"abc\x00def")
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/bin.txt"}, root=self.root)
        self.assertEqual(ctx.exception.code, "BINARY_FILE")

        (self.root / "drafts" / "badutf8.txt").write_bytes(b"abc\xffdef")
        with self.assertRaises(reader.HelperError) as ctx:
            reader.handle_request({"op": "read", "path": "drafts/badutf8.txt"}, root=self.root)
        self.assertEqual(ctx.exception.code, "INVALID_UTF8")


class CodecHelperSecretsAndLimitsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = _make_tree(self.base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_secret_markers_blocked_without_echoing_secret(self) -> None:
        samples = [
            "-----BEGIN " + "PRIVATE KEY-----\nSECRETVAL123",
            "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nSECRETVAL123",
            "-----BEGIN RSA " + "PRIVATE KEY-----\nSECRETVAL123",
            "-----BEGIN EC " + "PRIVATE KEY-----\nSECRETVAL123",
            "TRILIUM_ETAPI_TOKEN=SECRETVAL123",
            "service_api_key=SECRETVAL123",
            "cloud_api_key=SECRETVAL123",
            "sk-bf-SECRETVAL123456",
            "ghp_" + "1234567890abcdefghijSECRET",
            "github_" + "pat_1234567890abcdefghijSECRET",
            "PVEAPIToken=user@realm!tok=DUMMYVAL123",
            "Authorization: Bearer SECRETVAL123",
            "etapi_token: SECRETVAL123",
            "password=SECRETVAL123",
            "api_key: 'SECRETVAL123'",
        ]
        for idx, sample in enumerate(samples):
            with self.assertRaises(writer.HelperError, msg=f"missed secret sample #{idx}") as ctx:
                writer.handle_request({"op": "create", "path": f"drafts/s{idx}.md", "content": sample}, root=self.root)
            self.assertEqual(ctx.exception.code, "SECRET_BLOCKED")
            self.assertNotIn("SECRETVAL", ctx.exception.message)
            self.assertFalse((self.root / "drafts" / f"s{idx}.md").exists())

        # Benign prose containing words like "token" / "ETAPI token" must pass.
        benign = "Policy note: ETAPI token remains on CODEC host. Prompt token budget is 12K.\n"
        res = writer.handle_request({"op": "create", "path": "plans/policy.md", "content": benign}, root=self.root)
        self.assertEqual(res["status"], "ok")

    def test_read_pagination_overlong_line_utf8_split_and_list_caps(self) -> None:
        # 150 lines pagination
        lines = [f"line-{i}" for i in range(1, 151)]
        (self.root / "logs" / "many.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        p1 = reader.handle_request({"op": "read", "path": "logs/many.txt"}, root=self.root)
        self.assertEqual((p1["start_line"], p1["end_line"], p1["total_lines"]), (1, 120, 150))
        self.assertTrue(p1["truncated"])
        self.assertEqual(p1["next_start_line"], 121)

        p2 = reader.handle_request({"op": "read", "path": "logs/many.txt", "start_line": 121}, root=self.root)
        self.assertEqual((p2["start_line"], p2["end_line"], p2["total_lines"]), (121, 150, 150))
        self.assertFalse(p2["truncated"])
        self.assertIsNone(p2["next_start_line"])

        # Past EOF does not emit inverted range
        p3 = reader.handle_request({"op": "read", "path": "logs/many.txt", "start_line": 200}, root=self.root)
        self.assertEqual(p3["lines"], [])
        self.assertIsNone(p3["end_line"])
        self.assertFalse(p3["truncated"])

        # Single overlong line > 32 KiB returns bounded partial line (never inverted range!)
        long_line = "a" * (reader.MAX_READ_BYTES + 500) + "\nsecond\n"
        (self.root / "logs" / "long.txt").write_text(long_line, encoding="utf-8")
        pl = reader.handle_request({"op": "read", "path": "logs/long.txt"}, root=self.root)
        self.assertTrue(pl["partial_line"])
        self.assertTrue(pl["truncated"])
        self.assertEqual(pl["start_line"], 1)
        self.assertEqual(pl["end_line"], 1)
        self.assertEqual(pl["total_lines"], 2)
        self.assertEqual(pl["next_start_line"], 2)
        self.assertLessEqual(pl["bytes"], reader.MAX_READ_BYTES)

        # Multi-byte UTF-8 split at exact 32 KiB boundary trims cleanly
        split_content = ("a" * (reader.MAX_READ_BYTES - 1)) + "é\n"
        (self.root / "logs" / "utf8.txt").write_text(split_content, encoding="utf-8")
        pu = reader.handle_request({"op": "read", "path": "logs/utf8.txt"}, root=self.root)
        self.assertTrue(pu["partial_line"])
        self.assertEqual(pu["lines"], ["a" * (reader.MAX_READ_BYTES - 1)])
        self.assertLessEqual(pu["bytes"], reader.MAX_READ_BYTES)

        # Listing caps at MAX_LIST_FILES (500)
        cap_dir = self.root / "drafts" / "cap"
        cap_dir.mkdir()
        for i in range(505):
            (cap_dir / f"f{i:03d}.txt").write_text("x", encoding="utf-8")
        listed = reader.handle_request({"op": "list", "subdir": "drafts/cap"}, root=self.root)
        self.assertEqual(listed["count"], reader.MAX_LIST_FILES)
        self.assertTrue(listed["truncated"])

    def test_write_64kib_exact_and_overflow_limits(self) -> None:
        exact = "a" * writer.MAX_FILE_BYTES
        res = writer.handle_request({"op": "create", "path": "drafts/exact.txt", "content": exact}, root=self.root)
        self.assertEqual(res["total_bytes"], writer.MAX_FILE_BYTES)

        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request({"op": "append", "path": "drafts/exact.txt", "content": "b"}, root=self.root)
        self.assertEqual(ctx.exception.code, "CONTENT_TOO_LARGE")

        with self.assertRaises(writer.HelperError) as ctx:
            writer.handle_request(
                {"op": "create", "path": "drafts/over.txt", "content": "a" * (writer.MAX_FILE_BYTES + 1)},
                root=self.root,
            )
        self.assertEqual(ctx.exception.code, "CONTENT_TOO_LARGE")
        self.assertFalse((self.root / "drafts" / "over.txt").exists())


if __name__ == "__main__":
    unittest.main()
