"""SQLite FTS5 index management, schema v2, atomic publish, and health checks."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import urllib.parse
from typing import Any

SCHEMA_VERSION = 2
PROTOCOL_VERSION = "mcp-boundary-v1"
DEFAULT_DB_PATH = Path.home() / ".local" / "share" / "mcp-boundary" / "notes_index.db"
DEFAULT_MAX_AGE_HOURS = 168.0
MAX_QUERY_CHARS = 500
MAX_FTS_TOKENS = 16

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS notes (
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

CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
    note_id UNINDEXED,
    title,
    breadcrumb,
    labels,
    body,
    tokenize = 'porter unicode61'
);

CREATE TABLE IF NOT EXISTS sync_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_utc TEXT NOT NULL,
    details TEXT NOT NULL
);
"""


class TriliumIndexError(Exception):
    """Explicit, secret-free index error with machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def default_status_path(db_path: Path) -> Path:
    return db_path.with_name(db_path.name + ".status.json")


def check_no_symlinks(path: Path) -> None:
    """Reject symlinks at path or any existing ancestor component."""
    raw = Path(os.path.abspath(os.fspath(path)))
    current = Path("/")
    for part in raw.parts[1:]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise TriliumIndexError("PATH_ERROR", f"Unable to inspect path component ({exc.errno}).") from None
        if stat.S_ISLNK(st.st_mode):
            raise TriliumIndexError("SYMLINK_REJECTED", "Symlinked path components are not permitted.")


def ensure_private_dir(dir_path: Path) -> None:
    check_no_symlinks(dir_path)
    dir_path.mkdir(parents=True, mode=0o700, exist_ok=True)
    check_no_symlinks(dir_path)
    os.chmod(dir_path, 0o700)


def open_db(db_path: Path) -> sqlite3.Connection:
    """Open or create a v2 WAL-mode SQLite FTS5 index with 0700/0600 permissions."""
    check_no_symlinks(db_path)
    ensure_private_dir(db_path.parent)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(db_path, flags, 0o600)
    except OSError as exc:
        raise TriliumIndexError("DB_OPEN_FAILED", f"Unable to open index database ({exc.errno}).") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TriliumIndexError("DB_INVALID", "Index database target is not a regular file.")
        if info.st_nlink != 1:
            raise TriliumIndexError("HARDLINK_REJECTED", "Hard-linked index database is not permitted.")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    conn.execute(
        "INSERT OR REPLACE INTO sync_meta (key, value) VALUES (?, ?)",
        ("schema_version", str(SCHEMA_VERSION)),
    )
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_utc, details) VALUES (?, ?, ?)",
        (SCHEMA_VERSION, utc_now_iso(), "mcp-boundary-v2 schema initialized"),
    )
    conn.commit()
    return conn


def open_db_readonly(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite index strictly read-only, rejecting symlinks and hard links."""
    check_no_symlinks(db_path)
    try:
        info = os.lstat(db_path)
    except FileNotFoundError:
        raise TriliumIndexError("DB_MISSING", "Index database is not present; run sync first.") from None
    except OSError as exc:
        raise TriliumIndexError("DB_OPEN_FAILED", f"Unable to inspect index database ({exc.errno}).") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise TriliumIndexError("DB_INVALID", "Index database must be a regular non-symlink file.")
    if info.st_nlink != 1:
        raise TriliumIndexError("HARDLINK_REJECTED", "Hard-linked index database is not permitted.")
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()), safe='/')}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Unable to open index database read-only.") from None


def detect_schema_version(conn: sqlite3.Connection) -> int:
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "sync_meta" in tables:
        row = conn.execute("SELECT value FROM sync_meta WHERE key = 'schema_version'").fetchone()
        if row is not None:
            try:
                return int(row[0])
            except (TypeError, ValueError):
                return 0
    if {"notes", "notes_fts", "sync_meta"}.issubset(tables):
        return 1
    return 0


def atomic_publish_db(staged_path: Path, target_path: Path) -> None:
    """Verify integrity, checkpoint WAL, fsync, and atomically replace target_path."""
    check_no_symlinks(staged_path)
    check_no_symlinks(target_path)
    ensure_private_dir(target_path.parent)

    conn = sqlite3.connect(str(staged_path))
    try:
        row = conn.execute("PRAGMA integrity_check;").fetchone()
        if not row or row[0] != "ok":
            raise TriliumIndexError("INTEGRITY_FAILED", "Staged index failed SQLite integrity check.")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.commit()
    finally:
        conn.close()

    # Remove staged WAL/SHM sidecars if empty/present after checkpoint.
    for suffix in ("-wal", "-shm"):
        side = staged_path.with_name(staged_path.name + suffix)
        if side.exists() and not side.is_symlink():
            try:
                side.unlink()
            except OSError:
                pass

    fd = os.open(staged_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)

    os.replace(staged_path, target_path)
    for suffix in ("-wal", "-shm"):
        side = target_path.with_name(target_path.name + suffix)
        if side.exists() and not side.is_symlink():
            try:
                side.unlink()
            except OSError:
                pass

    dir_fd = os.open(target_path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def record_attempt_status(
    status_path: Path,
    *,
    attempt_utc: str,
    status: str,
    success_utc: str | None = None,
    error_message: str | None = None,
) -> None:
    """Atomically write lightweight sync attempt metadata without touching the index DB."""
    check_no_symlinks(status_path)
    ensure_private_dir(status_path.parent)
    prev: dict[str, Any] = {}
    if status_path.is_file() and not status_path.is_symlink():
        try:
            loaded = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev = loaded
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            prev = {}

    payload = {
        "protocol_version": PROTOCOL_VERSION,
        "last_attempt_utc": attempt_utc,
        "last_success_utc": success_utc if success_utc is not None else prev.get("last_success_utc"),
        "last_status": status,
        "last_error": error_message,
    }
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".status-", dir=str(status_path.parent))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_name, status_path)


def read_attempt_status(status_path: Path) -> dict[str, Any]:
    if not status_path.is_file() or status_path.is_symlink():
        return {}
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}


def build_fts_query(raw_query: str) -> str:
    """Unicode-safe FTS5 AND-query builder bounded to MAX_QUERY_CHARS and MAX_FTS_TOKENS."""
    if not isinstance(raw_query, str):
        raise TriliumIndexError("INVALID_QUERY", "Search query must be a string.")
    if len(raw_query) > MAX_QUERY_CHARS:
        raise TriliumIndexError("INVALID_QUERY", f"Search query exceeds {MAX_QUERY_CHARS} characters.")
    tokens = re.findall(r"[^\W]+(?:[._-][^\W]+)*", raw_query, flags=re.UNICODE)
    if not tokens:
        raise TriliumIndexError("INVALID_QUERY", "Search query must contain at least one word or identifier.")
    return " AND ".join(f'"{t}"' for t in tokens[:MAX_FTS_TOKENS])


def search_index(db_path: Path, query: str, *, limit: int = 8) -> list[dict[str, Any]]:
    fts_query = build_fts_query(query)
    clamped = max(1, min(limit, 50))
    conn = open_db_readonly(db_path)
    try:
        rows = conn.execute(
            """
            SELECT
                n.note_id,
                n.title,
                n.breadcrumb,
                n.labels,
                n.utc_date_modified,
                n.body,
                n.truncated,
                bm25(notes_fts, 0.0, 4.0, 2.0, 1.5, 1.0) AS rank,
                snippet(notes_fts, 4, '[', ']', ' ... ', 24) AS snippet
            FROM notes_fts
            JOIN notes n ON n.note_id = notes_fts.note_id
            WHERE notes_fts MATCH ?
            ORDER BY rank
            LIMIT ?
            """,
            (fts_query, clamped),
        ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Index query failed due to database error.") from None
    finally:
        conn.close()


def index_stats(db_path: Path, *, include_path: bool = True) -> dict[str, Any]:
    conn = open_db_readonly(db_path)
    try:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS note_count,
                COALESCE(SUM(LENGTH(body)), 0) AS total_chars,
                MIN(utc_date_modified) AS oldest_modified,
                MAX(utc_date_modified) AS newest_modified
            FROM notes
            """
        ).fetchone()
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM sync_meta")}
        schema_ver = detect_schema_version(conn)
        result: dict[str, Any] = {
            "protocol_version": PROTOCOL_VERSION,
            "schema_version": schema_ver,
            "note_count": row["note_count"],
            "total_chars": row["total_chars"],
            "oldest_modified": row["oldest_modified"],
            "newest_modified": row["newest_modified"],
            "meta": meta,
        }
        if include_path:
            result["db_path"] = str(db_path)
        return result
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Index stats failed due to database error.") from None
    finally:
        conn.close()


def check_index_health(
    db_path: Path,
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    status_path: Path | None = None,
    include_path: bool = False,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Return structured health/freshness status without leaking paths unless requested."""
    sidecar = read_attempt_status(status_path or default_status_path(db_path))
    current = now_utc or datetime.now(timezone.utc)
    base: dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "healthy": False,
        "corrupt": False,
        "stale": False,
        "missing": False,
        "schema_version": None,
        "note_count": 0,
        "total_chars": 0,
        "last_success_utc": sidecar.get("last_success_utc"),
        "last_attempt_utc": sidecar.get("last_attempt_utc"),
        "last_status": sidecar.get("last_status"),
        "last_error": sidecar.get("last_error"),
        "age_hours": None,
        "max_age_hours": max_age_hours,
        "allowed_root_ids": [],
        "excluded_titles": [],
    }
    if include_path:
        base["db_path"] = str(db_path)

    try:
        conn = open_db_readonly(db_path)
    except TriliumIndexError as exc:
        if exc.code == "DB_MISSING":
            base["missing"] = True
        else:
            base["corrupt"] = True
        base["error_code"] = exc.code
        base["error_message"] = exc.message
        return base

    try:
        integrity = conn.execute("PRAGMA quick_check;").fetchone()
        if not integrity or integrity[0] != "ok":
            base["corrupt"] = True
            base["error_code"] = "DB_CORRUPT"
            base["error_message"] = "Database integrity check failed."
            return base
        row = conn.execute(
            "SELECT COUNT(*) AS note_count, COALESCE(SUM(LENGTH(body)), 0) AS total_chars FROM notes"
        ).fetchone()
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM sync_meta")}
        base["schema_version"] = detect_schema_version(conn)
        base["note_count"] = row["note_count"]
        base["total_chars"] = row["total_chars"]
        last_success = meta.get("last_success_utc") or meta.get("last_sync_utc") or base["last_success_utc"]
        base["last_success_utc"] = last_success
        base["last_attempt_utc"] = base["last_attempt_utc"] or meta.get("last_attempt_utc") or last_success
        for key in ("allowed_root_ids", "excluded_titles"):
            if key in meta:
                try:
                    parsed = json.loads(meta[key])
                    if isinstance(parsed, list):
                        base[key] = parsed
                except json.JSONDecodeError:
                    pass
        dt = parse_utc_iso(last_success)
        if dt is None:
            base["stale"] = True
        else:
            age_h = max(0.0, (current - dt).total_seconds() / 3600.0)
            base["age_hours"] = round(age_h, 2)
            base["stale"] = age_h > max_age_hours
        base["healthy"] = (not base["corrupt"]) and (not base["missing"]) and (not base["stale"])
        return base
    except sqlite3.Error:
        base["corrupt"] = True
        base["error_code"] = "DB_CORRUPT"
        base["error_message"] = "Database read failed."
        return base
    finally:
        conn.close()
