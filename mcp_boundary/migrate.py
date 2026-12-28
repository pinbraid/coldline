#!/usr/bin/env python3
"""Schema inspection, non-destructive v1->v2 migration, and index parity comparison CLI."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from typing import Any

from .index import (
    PROTOCOL_VERSION,
    SCHEMA_VERSION,
    TriliumIndexError,
    atomic_publish_db,
    check_no_symlinks,
    detect_schema_version,
    ensure_private_dir,
    open_db,
    open_db_readonly,
    search_index,
    utc_now_iso,
)

COMPONENT = "mcp-boundary-migrate"


def inspect_db(db_path: Path) -> dict[str, Any]:
    conn = open_db_readonly(db_path)
    try:
        tables = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"))
        integrity_row = conn.execute("PRAGMA integrity_check;").fetchone()
        integrity_ok = bool(integrity_row and integrity_row[0] == "ok")
        schema_ver = detect_schema_version(conn)
        note_count = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0] if "notes" in tables else 0
        return {
            "status": "ok",
            "protocol_version": PROTOCOL_VERSION,
            "schema_version": schema_ver,
            "target_schema_version": SCHEMA_VERSION,
            "tables": tables,
            "note_count": note_count,
            "integrity_ok": integrity_ok,
            "needs_migration": schema_ver < SCHEMA_VERSION,
            "ready": integrity_ok and schema_ver == SCHEMA_VERSION,
        }
    finally:
        conn.close()


def migrate_v1_to_v2(source_db: Path, target_db: Path, *, overwrite: bool = False) -> dict[str, Any]:
    """Non-destructively migrate a v1 SQLite FTS5 index into an atomically published v2 index."""
    if source_db.resolve() == target_db.resolve():
        raise TriliumIndexError("SAME_PATH", "Refusing in-place migration; choose a separate --target path.")
    check_no_symlinks(target_db)
    if target_db.exists() and not overwrite:
        raise TriliumIndexError("TARGET_EXISTS", "Target DB already exists; pass --overwrite explicitly.")

    src = open_db_readonly(source_db)
    staged_path: Path | None = None
    dst: sqlite3.Connection | None = None
    try:
        src_schema = detect_schema_version(src)
        if src_schema not in (1, 2):
            raise TriliumIndexError("UNSUPPORTED_SCHEMA", f"Unsupported source schema version: {src_schema}.")
        integrity = src.execute("PRAGMA integrity_check;").fetchone()
        if not integrity or integrity[0] != "ok":
            raise TriliumIndexError("SOURCE_CORRUPT", "Source database failed integrity check.")

        ensure_private_dir(target_db.parent)
        fd, tmp_name = tempfile.mkstemp(prefix=".migrate-stage-", suffix=".db", dir=str(target_db.parent))
        os.close(fd)
        staged_path = Path(tmp_name)
        staged_path.unlink(missing_ok=True)
        staged_path = Path(tmp_name)

        dst = open_db(staged_path)
        rows = src.execute(
            """
            SELECT note_id, title, breadcrumb, note_type, mime, labels,
                   utc_date_modified, content_sha256, body, truncated, synced_at_utc
            FROM notes ORDER BY note_id
            """
        ).fetchall()
        for r in rows:
            dst.execute(
                """
                INSERT INTO notes (
                    note_id, title, breadcrumb, note_type, mime, labels,
                    utc_date_modified, content_sha256, body, truncated, synced_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(r),
            )
            dst.execute(
                "INSERT INTO notes_fts (note_id, title, breadcrumb, labels, body) VALUES (?, ?, ?, ?, ?)",
                (r["note_id"], r["title"], r["breadcrumb"], r["labels"], r["body"]),
            )
        meta_rows = src.execute("SELECT key, value FROM sync_meta").fetchall()
        for mr in meta_rows:
            if mr["key"] == "schema_version":
                continue
            dst.execute("INSERT OR REPLACE INTO sync_meta (key, value) VALUES (?, ?)", (mr["key"], mr["value"]))
        dst.execute(
            "INSERT OR REPLACE INTO sync_meta (key, value) VALUES (?, ?)",
            ("schema_version", str(SCHEMA_VERSION)),
        )
        now = utc_now_iso()
        if not any(mr["key"] == "last_success_utc" for mr in meta_rows):
            last_sync = next((mr["value"] for mr in meta_rows if mr["key"] == "last_sync_utc"), now)
            dst.execute("INSERT OR REPLACE INTO sync_meta (key, value) VALUES (?, ?)", ("last_success_utc", last_sync))
        dst.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_utc, details) VALUES (?, ?, ?)",
            (SCHEMA_VERSION, now, f"migrated from schema v{src_schema} ({len(rows)} notes)"),
        )
        dst.commit()
        dst.close()
        dst = None

        atomic_publish_db(staged_path, target_db)
        staged_path = None
        return {
            "status": "ok",
            "protocol_version": PROTOCOL_VERSION,
            "source_schema_version": src_schema,
            "target_schema_version": SCHEMA_VERSION,
            "migrated_notes": len(rows),
            "published": True,
        }
    finally:
        src.close()
        if dst is not None:
            dst.close()
        if staged_path is not None and staged_path.exists():
            try:
                staged_path.unlink()
            except OSError:
                pass


def compare_indexes(
    old_db: Path,
    new_db: Path,
    *,
    queries: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Compare accepted note sets, metadata/content hashes, and search IDs between two indexes."""
    c_old = open_db_readonly(old_db)
    c_new = open_db_readonly(new_db)
    try:
        old_rows = {
            r["note_id"]: (r["title"], r["breadcrumb"], r["content_sha256"])
            for r in c_old.execute("SELECT note_id, title, breadcrumb, content_sha256 FROM notes")
        }
        new_rows = {
            r["note_id"]: (r["title"], r["breadcrumb"], r["content_sha256"])
            for r in c_new.execute("SELECT note_id, title, breadcrumb, content_sha256 FROM notes")
        }
    finally:
        c_old.close()
        c_new.close()

    only_old = sorted(set(old_rows) - set(new_rows))
    only_new = sorted(set(new_rows) - set(old_rows))
    changed = sorted(nid for nid in (set(old_rows) & set(new_rows)) if old_rows[nid] != new_rows[nid])

    query_diffs: list[dict[str, Any]] = []
    for q in queries:
        old_ids = [h["note_id"] for h in search_index(old_db, q, limit=20)]
        new_ids = [h["note_id"] for h in search_index(new_db, q, limit=20)]
        if old_ids != new_ids:
            query_diffs.append({"query": q, "old_ids": old_ids, "new_ids": new_ids})

    equivalent = (not only_old) and (not only_new) and (not changed) and (not query_diffs)
    return {
        "status": "ok" if equivalent else "mismatch",
        "protocol_version": PROTOCOL_VERSION,
        "equivalent": equivalent,
        "old_count": len(old_rows),
        "new_count": len(new_rows),
        "only_in_old": only_old,
        "only_in_new": only_new,
        "changed_notes": changed,
        "query_diffs": query_diffs,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Read-only schema & integrity inspection.")
    p_ins.add_argument("--db", type=Path, required=True)

    p_mig = sub.add_parser("migrate", help="Non-destructively migrate v1 index to v2.")
    p_mig.add_argument("--source", type=Path, required=True)
    p_mig.add_argument("--target", type=Path, required=True)
    p_mig.add_argument("--overwrite", action="store_true")

    p_cmp = sub.add_parser("compare", help="Verify note & query parity between two indexes.")
    p_cmp.add_argument("--old", type=Path, required=True)
    p_cmp.add_argument("--new", type=Path, required=True)
    p_cmp.add_argument("--query", action="append", dest="queries", default=[])
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inspect":
            result = inspect_db(args.db)
            print(json.dumps(result, indent=2))
            return 0 if result["integrity_ok"] else 1
        if args.command == "migrate":
            result = migrate_v1_to_v2(args.source, args.target, overwrite=args.overwrite)
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "compare":
            result = compare_indexes(args.old, args.new, queries=tuple(args.queries))
            print(json.dumps(result, indent=2))
            return 0 if result["equivalent"] else 1
    except (TriliumIndexError, OSError, sqlite3.Error) as exc:
        code = exc.code if isinstance(exc, TriliumIndexError) else "INTERNAL_ERROR"
        msg = exc.message if isinstance(exc, TriliumIndexError) else type(exc).__name__
        print(f"{COMPONENT}: {code}: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
