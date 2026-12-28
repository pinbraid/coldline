#!/usr/bin/env python3
"""Audit regression tests for mcp_boundary.sync and mcp_boundary.index."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_boundary import index as idx
from mcp_boundary import sync as ts


class FakeClient:
    def __init__(self, notes: dict[str, dict], contents: dict[str, str], fail_on: set[str] | None = None) -> None:
        self.notes = notes
        self.contents = contents
        self.fail_on = fail_on or set()
        self.meta_calls: list[str] = []
        self.content_calls: list[str] = []

    def get_note(self, note_id: str) -> dict:
        self.meta_calls.append(note_id)
        if note_id in self.fail_on:
            raise ts.TriliumError("MALFORMED_RESPONSE", "simulated failure")
        return self.notes[note_id]

    def get_note_content(self, note_id: str, max_bytes: int = ts.MAX_CONTENT_BYTES) -> tuple[str, bool]:
        self.content_calls.append(note_id)
        if note_id in self.fail_on:
            raise ts.TriliumError("NETWORK_ERROR", "simulated failure")
        raw = self.contents.get(note_id, "").encode("utf-8")
        trunc = len(raw) > max_bytes
        return raw[:max_bytes].decode("utf-8", errors="replace"), trunc


def _note(
    nid: str,
    title: str,
    *,
    ntype: str = "text",
    mime: str = "text/html",
    parents: list[str] | None = None,
    children: list[str] | None = None,
    protected: bool = False,
    deleted: bool = False,
    attrs: list[dict] | None = None,
    mod: str = "2026-12-10T00:00:00Z",
) -> dict:
    return {
        "noteId": nid,
        "title": title,
        "type": ntype,
        "mime": mime,
        "parentNoteIds": parents or [],
        "childNoteIds": children or [],
        "isProtected": protected,
        "isDeleted": deleted,
        "attributes": attrs or [],
        "utcDateModified": mod,
    }


class TriliumSyncRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / "data" / "trilium_index.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_prunes_zz_protected_deleted_system_and_private_labels(self) -> None:
        notes = {
            "root": _note("root", "root", ntype="book", children=["pub", "zz", "prot", "del", "_hidden", "priv"]),
            "pub": _note("pub", "Public", parents=["root"], children=[]),
            "zz": _note("zz", "zZ", parents=["root"], children=["zz_child"]),
            "zz_child": _note("zz_child", "Secret Child", parents=["zz"]),
            "prot": _note("prot", "Protected", parents=["root"], protected=True, children=["prot_child"]),
            "prot_child": _note("prot_child", "Prot Child", parents=["prot"]),
            "del": _note("del", "Deleted", parents=["root"], deleted=True),
            "_hidden": _note("_hidden", "System", parents=["root"]),
            "priv": _note("priv", "Tagged Private", parents=["root"], attrs=[{"type": "label", "name": "private", "value": ""}]),
        }
        contents = {"pub": "<p>Safe note about café architecture.</p>", "zz_child": "LEAK", "prot_child": "LEAK", "priv": "LEAK"}
        client = FakeClient(notes, contents)
        stats = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertTrue(stats["published"])
        self.assertEqual(stats["indexed"], 1)
        self.assertNotIn("zz_child", client.content_calls)
        self.assertNotIn("prot_child", client.content_calls)
        self.assertNotIn("priv", client.content_calls)
        self.assertNotIn("zz_child", client.meta_calls)
        self.assertNotIn("prot_child", client.meta_calls)
        hits = idx.search_index(self.db, "café")
        self.assertEqual([h["note_id"] for h in hits], ["pub"])

    def test_non_indexable_intermediate_and_multihop_clones_excluded(self) -> None:
        # Case A: book intermediate cloned under both public and deeper zZ.
        # Case B: multi-hop zZ -> sub -> leaf where leaf is cloned under public (sub never visited by BFS!).
        notes = {
            "root": _note("root", "root", ntype="book", children=["pub_dir", "deep"]),
            "pub_dir": _note("pub_dir", "Public", ntype="book", parents=["root"], children=["safe_note", "shared_book", "mh_leaf"]),
            "safe_note": _note("safe_note", "Safe", parents=["pub_dir"]),
            "shared_book": _note("shared_book", "Shared Book", ntype="book", parents=["pub_dir", "deep_zz"], children=["book_child"]),
            "book_child": _note("book_child", "Inside Shared Book", parents=["shared_book"]),
            "deep": _note("deep", "Deep", ntype="book", parents=["root"], children=["deep_zz", "mh_zz"]),
            "deep_zz": _note("deep_zz", "zZ", ntype="book", parents=["deep"], children=["shared_book"]),
            "mh_zz": _note("mh_zz", "zZ", ntype="book", parents=["deep"], children=["mh_sub"]),
            "mh_sub": _note("mh_sub", "Subfolder", ntype="book", parents=["mh_zz"], children=["mh_leaf"]),
            "mh_leaf": _note("mh_leaf", "MultiHop Secret", parents=["pub_dir", "mh_sub"]),
        }
        contents = {
            "safe_note": "<p>Keep me</p>",
            "book_child": "<p>Must never fetch</p>",
            "mh_leaf": "<p>Must never fetch</p>",
        }
        client = FakeClient(notes, contents)
        stats = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertEqual(stats["indexed"], 1)
        self.assertEqual(client.content_calls, ["safe_note"])
        self.assertNotIn("book_child", client.content_calls)
        self.assertNotIn("mh_leaf", client.content_calls)

    def test_positive_allowed_roots_required_and_enforced(self) -> None:
        notes = {
            "root": _note("root", "root", ntype="book", children=["work", "other"]),
            "work": _note("work", "Work", parents=["root"], children=["w1"]),
            "w1": _note("w1", "Work Note", parents=["work"]),
            "other": _note("other", "Other", parents=["root"]),
        }
        contents = {"work": "<p>work</p>", "w1": "<p>task</p>", "other": "<p>outside</p>"}
        client = FakeClient(notes, contents)

        # Missing root policy fails closed.
        with self.assertRaises(ts.TriliumError) as ctx:
            ts.sync_trilium(client, self.db)
        self.assertEqual(ctx.exception.code, "MISSING_ROOT_POLICY")

        # Positive allowlist indexes only 'work' subtree.
        stats = ts.sync_trilium(client, self.db, allowed_root_ids=("work",))
        self.assertEqual(stats["indexed"], 2)
        self.assertNotIn("other", client.meta_calls)
        self.assertNotIn("other", client.content_calls)

    def test_truncated_traversal_and_sync_failure_preserve_last_valid_db(self) -> None:
        notes = {
            "root": _note("root", "root", ntype="book", children=["n1", "n2", "n3"]),
            "n1": _note("n1", "Note 1", parents=["root"]),
            "n2": _note("n2", "Note 2", parents=["root"]),
            "n3": _note("n3", "Note 3", parents=["root"]),
        }
        contents = {"n1": "<p>alpha</p>", "n2": "<p>beta</p>", "n3": "<p>gamma</p>"}
        client = FakeClient(notes, contents)
        ok_stats = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertEqual(ok_stats["indexed"], 3)
        orig_success = ok_stats["last_success_utc"]

        # Truncated BFS fails closed without modifying existing DB, while recording failed attempt.
        with self.assertRaises(ts.TriliumError) as ctx:
            ts.sync_trilium(client, self.db, allow_all_roots=True, max_notes=2)
        self.assertEqual(ctx.exception.code, "TRUNCATED_TRAVERSAL")
        self.assertEqual(idx.index_stats(self.db)["note_count"], 3)
        health = idx.check_index_health(self.db)
        self.assertEqual(health["last_status"], "failed")
        self.assertEqual(health["last_success_utc"], orig_success)
        self.assertIsNotNone(health["last_attempt_utc"])

        # Mid-sync failure leaves previous 3-note DB completely intact.
        bad_client = FakeClient(notes, contents, fail_on={"n2"})
        with self.assertRaises(ts.TriliumError):
            ts.sync_trilium(bad_client, self.db, allow_all_roots=True)
        self.assertEqual(idx.index_stats(self.db)["note_count"], 3)

    def test_same_metadata_content_change_is_reindexed(self) -> None:
        notes = {
            "root": _note("root", "root", ntype="book", children=["note"]),
            "note": _note("note", "Unchanged metadata", parents=["root"]),
        }
        client = FakeClient(notes, {"note": "<p>old searchable body</p>"})

        first = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertEqual(first["updated"], 1)

        second = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertEqual(second["unchanged"], 1)
        self.assertEqual(second["updated"], 0)

        client.contents["note"] = "<p>new searchable body</p>"
        third = ts.sync_trilium(client, self.db, allow_all_roots=True)
        self.assertEqual(third["unchanged"], 0)
        self.assertEqual(third["updated"], 1)
        self.assertEqual([hit["note_id"] for hit in idx.search_index(self.db, "new searchable")], ["note"])
        self.assertEqual(idx.search_index(self.db, "old searchable"), [])

    def test_http_client_blocks_redirects_handles_malformed_json_and_enforces_env_mode(self) -> None:
        # Loose env file mode fails closed
        env = self.tmp / "notes.env"
        env.write_text("TRILIUM_ETAPI_TOKEN=fake-token\n", encoding="utf-8")
        os.chmod(env, 0o644)
        with self.assertRaises(ts.TriliumError) as ctx:
            ts.parse_env_file(env)
        self.assertEqual(ctx.exception.code, "ENV_PERMISSIONS")

        os.chmod(env, 0o400)
        with self.assertRaises(ts.TriliumError) as ctx:
            ts.parse_env_file(env)
        self.assertEqual(ctx.exception.code, "ENV_PERMISSIONS")

        os.chmod(env, 0o600)
        with patch.object(ts.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(ts.TriliumError) as ctx:
                ts.parse_env_file(env)
        self.assertEqual(ctx.exception.code, "ENV_OWNERSHIP")

        sym_env = self.tmp / "sym.env"
        sym_env.symlink_to(env)
        with self.assertRaises(ts.TriliumError) as ctx:
            ts.parse_env_file(sym_env)
        self.assertEqual(ctx.exception.code, "ENV_SYMLINK")

        with self.assertRaises(ts.TriliumError) as ctx:
            ts.resolve_config("http://127.0.0.1:9999", env, allow_insecure_http=False)
        self.assertEqual(ctx.exception.code, "INSECURE_URL")

        # Real local HTTP server testing 302 redirect blocking + malformed JSON + invalid UTF-8
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/etapi/app-info":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/leak")
                    self.end_headers()
                elif self.path == "/etapi/notes/badjson":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{not-json")
                elif self.path == "/etapi/notes/badutf8":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"\xff\xfe")
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}"
            client = ts.TriliumReadOnlyClient(url, "tok", timeout=5)
            with self.assertRaises(ts.TriliumError) as ctx:
                client.app_info()
            self.assertEqual(ctx.exception.code, "HTTP_ERROR")
            self.assertIn("302", ctx.exception.message)

            with self.assertRaises(ts.TriliumError) as ctx:
                client.get_note("badjson")
            self.assertEqual(ctx.exception.code, "MALFORMED_RESPONSE")

            with self.assertRaises(ts.TriliumError) as ctx:
                client.get_note("badutf8")
            self.assertEqual(ctx.exception.code, "MALFORMED_RESPONSE")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_bundle_header_newlines_and_staleness_check(self) -> None:
        hits = [
            {
                "note_id": "n1",
                "title": "Alpha",
                "breadcrumb": "Root / Alpha",
                "utc_date_modified": "2026-12-10T00:00:00Z",
                "labels": "#ops",
                "body": "Body text",
            }
        ]
        bundle = ts.format_context_bundle(hits, "alpha")
        lines = bundle.splitlines()
        self.assertEqual(lines[0], "# Trilium Context Bundle (query: alpha)")
        self.assertTrue(lines[1].startswith("Note: Verify live system state"))
        self.assertEqual(lines[2], "")
        self.assertEqual(lines[3], "## 1. Alpha")

        # Staleness detection
        notes = {"root": _note("root", "root", ntype="book", children=["n1"]), "n1": _note("n1", "N1", parents=["root"])}
        ts.sync_trilium(FakeClient(notes, {"n1": "<p>ok</p>"}), self.db, allow_all_roots=True)
        future = datetime.now(timezone.utc) + timedelta(hours=200)
        stale_health = idx.check_index_health(self.db, max_age_hours=24, now_utc=future)
        self.assertTrue(stale_health["stale"])
        self.assertFalse(stale_health["healthy"])

    def test_share_virtual_parent_allowed_while_hidden_and_zz_clones_stay_excluded(self) -> None:
        notes = {
            "root": _note("root", "root", ntype="book", children=["shared_pub", "_hidden"]),
            "_hidden": _note("_hidden", "Hidden", parents=["root"], children=["_share", "hidden_clone"]),
            "_share": _note("_share", "Shared Notes", ntype="doc", parents=["_hidden"], children=["shared_pub"]),
            "shared_pub": _note("shared_pub", "home-wiki", parents=["root", "_share"], children=["pub_child", "bad_child"]),
            "pub_child": _note("pub_child", "Public Guide", parents=["shared_pub"]),
            "bad_child": _note("bad_child", "Also Hidden", parents=["shared_pub", "hidden_clone"]),
            "hidden_clone": _note("hidden_clone", "Hidden Clone", parents=["_hidden"], children=["bad_child"]),
        }
        contents = {
            "shared_pub": "<p>Public home wiki</p>",
            "pub_child": "<p>Public child note</p>",
            "bad_child": "<p>LEAK</p>",
        }
        client = FakeClient(notes, contents)
        stats = ts.sync_trilium(client, self.db, allowed_root_ids=("shared_pub",))
        self.assertEqual(stats["indexed"], 2)
        self.assertEqual(stats["pruned_excluded"], 1)
        self.assertIn("shared_pub", client.content_calls)
        self.assertIn("pub_child", client.content_calls)
        self.assertNotIn("bad_child", client.content_calls)

    def test_resolve_allowed_root_ids_from_env_file_and_fail_closed(self) -> None:
        env = self.tmp / "notes.env"
        env.write_text("TRILIUM_ETAPI_TOKEN=fake-token\n", encoding="utf-8")
        os.chmod(env, 0o600)
        old_env = os.environ.pop("TRILIUM_ALLOWED_ROOT_IDS", None)
        try:
            # Unset returns empty tuple -> sync_trilium fails closed with MISSING_ROOT_POLICY.
            self.assertEqual(ts.resolve_allowed_root_ids((), env), ())
            with self.assertRaises(ts.TriliumError) as ctx:
                ts.sync_trilium(FakeClient({}, {}), self.db, allowed_root_ids=ts.resolve_allowed_root_ids((), env))
            self.assertEqual(ctx.exception.code, "MISSING_ROOT_POLICY")

            # Loads comma/whitespace-separated positive roots and deduplicates.
            env.write_text(
                "TRILIUM_ETAPI_TOKEN=fake-token\nTRILIUM_ALLOWED_ROOT_IDS=rootA, rootB  rootA\n",
                encoding="utf-8",
            )
            os.chmod(env, 0o600)
            self.assertEqual(ts.resolve_allowed_root_ids((), env), ("rootA", "rootB"))

            # Rejects system _* IDs.
            env.write_text(
                "TRILIUM_ETAPI_TOKEN=fake-token\nTRILIUM_ALLOWED_ROOT_IDS=rootA,_hidden\n",
                encoding="utf-8",
            )
            os.chmod(env, 0o600)
            with self.assertRaises(ts.TriliumError) as ctx:
                ts.resolve_allowed_root_ids((), env)
            self.assertEqual(ctx.exception.code, "INVALID_ROOT_ID")
        finally:
            if old_env is not None:
                os.environ["TRILIUM_ALLOWED_ROOT_IDS"] = old_env


if __name__ == "__main__":
    unittest.main()
