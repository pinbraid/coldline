#!/usr/bin/env python3
"""Tests for non-destructive v1->v2 schema migration and parity comparison."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_boundary import migrate as mig


def _seed_v1_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE notes (
            note_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            breadcrumb TEXT NOT NULL,
            note_type TEXT NOT NULL,
            mime TEXT NOT NULL,
            labels TEXT NOT NULL,
            utc_date_modified TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            body TEXT NOT NULL,
            truncated INTEGER NOT NULL DEFAULT 0,
            synced_at_utc TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE notes_fts USING fts5(
            note_id UNINDEXED, title, breadcrumb, labels, body, tokenize = 'porter unicode61'
        );
        CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """
    )
    body = "Index migration note."
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO notes VALUES ('n1', 'Migration', 'Root / Migration', 'text', 'text/html', '#ops', '2026-12-10T00:00:00Z', ?, ?, 0, '2026-12-11T00:00:00Z')",
        (digest, body),
    )
    conn.execute(
        "INSERT INTO notes_fts VALUES ('n1', 'Migration', 'Root / Migration', '#ops', ?)",
        (body,),
    )
    conn.execute("INSERT INTO sync_meta VALUES ('last_sync_utc', '2026-12-11T05:02:52Z')")
    conn.commit()
    conn.close()


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.v1 = self.tmp / "v1.db"
        self.v2 = self.tmp / "out" / "v2.db"
        _seed_v1_db(self.v1)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_inspect_migrate_and_compare_parity(self) -> None:
        v1_before = hashlib.sha256(self.v1.read_bytes()).hexdigest()
        ins1 = mig.inspect_db(self.v1)
        self.assertEqual(ins1["schema_version"], 1)
        self.assertTrue(ins1["needs_migration"])
        self.assertTrue(ins1["integrity_ok"])

        res = mig.migrate_v1_to_v2(self.v1, self.v2)
        self.assertEqual(res["source_schema_version"], 1)
        self.assertEqual(res["target_schema_version"], 2)
        self.assertEqual(res["migrated_notes"], 1)
        self.assertEqual(stat.S_IMODE(self.v2.stat().st_mode), 0o600)
        # Source v1 DB completely unmodified
        self.assertEqual(hashlib.sha256(self.v1.read_bytes()).hexdigest(), v1_before)

        ins2 = mig.inspect_db(self.v2)
        self.assertEqual(ins2["schema_version"], 2)
        self.assertFalse(ins2["needs_migration"])
        self.assertTrue(ins2["ready"])

        cmp_ok = mig.compare_indexes(self.v1, self.v2, queries=("index", "migration"))
        self.assertTrue(cmp_ok["equivalent"])

        # Same-path and existing-target without --overwrite fail closed
        with self.assertRaises(mig.TriliumIndexError):
            mig.migrate_v1_to_v2(self.v1, self.v1)
        with self.assertRaises(mig.TriliumIndexError):
            mig.migrate_v1_to_v2(self.v1, self.v2, overwrite=False)

        # Inject divergence and verify compare detects mismatch
        conn = sqlite3.connect(str(self.v2))
        conn.execute("UPDATE notes SET title='Diverged' WHERE note_id='n1'")
        conn.commit()
        conn.close()
        cmp_bad = mig.compare_indexes(self.v1, self.v2)
        self.assertFalse(cmp_bad["equivalent"])
        self.assertEqual(cmp_bad["changed_notes"], ["n1"])


if __name__ == "__main__":
    unittest.main()
