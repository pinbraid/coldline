#!/usr/bin/env python3
"""Read-only stdio JSON-RPC 2.0 MCP server for mcp_boundary notes FTS5 index."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

from .index import (
    DEFAULT_DB_PATH,
    DEFAULT_MAX_AGE_HOURS,
    MAX_QUERY_CHARS,
    PROTOCOL_VERSION,
    TriliumIndexError,
    build_fts_query,
    check_index_health,
    open_db_readonly,
)

SERVER_NAME = "mcp-boundary-readonly"
VERSION = "1.0.0"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"})
DEFAULT_PROTOCOL_VERSION = "2025-11-25"

MAX_SEARCH_BYTES = 16 * 1024
MAX_READ_BYTES = 32 * 1024
MAX_READ_LINES = 120
MAX_PREFIX_CHARS = 200
MAX_START_LINE = 1_000_000
MAX_STDIN_FRAME_BYTES = 128 * 1024
NOTE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "mcp_boundary_status",
        "description": "Return read-only index health, schema version, note count, and freshness metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_trilium_notes",
        "description": "List indexed Trilium notes (excluding protected/system/excluded notes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "maxLength": MAX_PREFIX_CHARS, "description": "Optional literal breadcrumb substring filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "search_trilium",
        "description": "Search indexed Trilium notes via Unicode FTS5.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_CHARS},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 6},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_trilium_note",
        "description": "Read a paginated slice of an indexed Trilium note by note_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "note_id": {"type": "string", "pattern": NOTE_ID_RE.pattern},
                "start_line": {"type": "integer", "minimum": 1, "maximum": MAX_START_LINE, "default": 1},
                "max_lines": {"type": "integer", "minimum": 1, "maximum": MAX_READ_LINES, "default": MAX_READ_LINES},
            },
            "required": ["note_id"],
            "additionalProperties": False,
        },
    },
)


def resolve_db_path(override: Path | None = None) -> Path:
    if override is not None:
        return override.expanduser()
    env = os.environ.get("MCP_BOUNDARY_DB_PATH", "").strip()
    if env:
        return Path(env).expanduser()
    return DEFAULT_DB_PATH


def _bounded_int(value: Any, *, field: str, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise TriliumIndexError("INVALID_ARGUMENT", f"{field} must be an integer.")
    if value < minimum or value > maximum:
        raise TriliumIndexError("INVALID_ARGUMENT", f"{field} must be between {minimum} and {maximum}.")
    return value


def _check_allowed_keys(args: dict[str, Any], allowed: set[str]) -> None:
    extra = set(args.keys()) - allowed
    if extra:
        raise TriliumIndexError("INVALID_ARGUMENT", "Unexpected tool argument(s).")


def _escape_like_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _cap_with_footer(header: str, entries: list[str], footer: str, max_bytes: int) -> str:
    """Guarantee UTF-8 byte length <= max_bytes including header and optional footer."""
    selected = list(entries)
    while selected:
        candidate = header + "\n".join(selected) + (footer if footer else "")
        if len(candidate.encode("utf-8")) <= max_bytes:
            return candidate
        selected.pop()
    base = header + (footer if footer else "")
    if len(base.encode("utf-8")) <= max_bytes:
        return base
    return base.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")


def _tool_status(db_path: Path, args: dict[str, Any], max_age_hours: float) -> str:
    _check_allowed_keys(args, set())
    health = check_index_health(db_path, max_age_hours=max_age_hours, include_path=False)
    return json.dumps(health, indent=2)


def _tool_list(db_path: Path, args: dict[str, Any]) -> str:
    _check_allowed_keys(args, {"prefix", "limit"})
    prefix = args.get("prefix", "")
    if not isinstance(prefix, str):
        raise TriliumIndexError("INVALID_ARGUMENT", "prefix must be a string.")
    if len(prefix) > MAX_PREFIX_CHARS:
        raise TriliumIndexError("INVALID_ARGUMENT", f"prefix exceeds {MAX_PREFIX_CHARS} characters.")
    limit = _bounded_int(args.get("limit"), field="limit", default=100, minimum=1, maximum=200)

    conn = open_db_readonly(db_path)
    try:
        if prefix.strip():
            escaped = _escape_like_literal(prefix.strip().lower())
            rows = conn.execute(
                """
                SELECT note_id, title, breadcrumb, utc_date_modified
                FROM notes
                WHERE LOWER(breadcrumb) LIKE ? ESCAPE '\\'
                ORDER BY breadcrumb
                LIMIT ?
                """,
                (f"%{escaped}%", limit + 1),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT note_id, title, breadcrumb, utc_date_modified
                FROM notes
                ORDER BY breadcrumb
                LIMIT ?
                """,
                (limit + 1,),
            ).fetchall()
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Index listing failed due to database error.") from None
    finally:
        conn.close()

    truncated = len(rows) > limit
    rows = rows[:limit]
    if not rows:
        return "No indexed notes matched."
    entries = [
        f"- {r['note_id']} | {r['breadcrumb']} (modified: {r['utc_date_modified'] or 'unknown'})"
        for r in rows
    ]
    header = "Indexed Trilium notes:\n"
    footer = "\n[...listing truncated...]" if truncated else ""
    result = _cap_with_footer(header, entries, footer, MAX_SEARCH_BYTES)
    if not truncated and result.count("\n- ") + (1 if result.startswith("- ") else 0) < len(entries):
        result = _cap_with_footer(header, entries, "\n[...listing truncated...]", MAX_SEARCH_BYTES)
    return result


def _tool_search(db_path: Path, args: dict[str, Any]) -> str:
    _check_allowed_keys(args, {"query", "limit"})
    raw_query = args.get("query")
    if not isinstance(raw_query, str) or not raw_query.strip():
        raise TriliumIndexError("INVALID_ARGUMENT", "query must be a non-empty string.")
    fts_query = build_fts_query(raw_query)
    limit = _bounded_int(args.get("limit"), field="limit", default=6, minimum=1, maximum=20)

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
                bm25(notes_fts, 0.0, 4.0, 2.0, 1.5, 1.0) AS rank,
                snippet(notes_fts, 4, '[', ']', ' ... ', 24) AS snippet
            FROM notes_fts
            JOIN notes n ON n.note_id = notes_fts.note_id
            WHERE notes_fts MATCH ?
            ORDER BY rank
            LIMIT ?
            """,
            (fts_query, limit + 1),
        ).fetchall()
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Index search failed due to database error.") from None
    finally:
        conn.close()

    truncated = len(rows) > limit
    rows = rows[:limit]
    if not rows:
        return "No matching indexed notes found."
    entries = []
    for idx, r in enumerate(rows, 1):
        label_part = f" | labels: {r['labels']}" if r["labels"] else ""
        snip = (r["snippet"] or "").strip()
        entries.append(
            f"{idx}. [{r['note_id']}] {r['title']} ({r['breadcrumb']} | modified: {r['utc_date_modified'] or 'unknown'}{label_part})\n   {snip}"
        )
    header = "Trilium search results:\n"
    footer = "\n[...results truncated...]" if truncated else ""
    result = _cap_with_footer(header, entries, footer, MAX_SEARCH_BYTES)
    if not truncated and len(entries) > 1 and entries[-1] not in result:
        result = _cap_with_footer(header, entries, "\n[...results truncated...]", MAX_SEARCH_BYTES)
    return result


def _tool_read(db_path: Path, args: dict[str, Any]) -> str:
    _check_allowed_keys(args, {"note_id", "start_line", "max_lines"})
    note_id = args.get("note_id")
    if not isinstance(note_id, str) or not NOTE_ID_RE.fullmatch(note_id):
        raise TriliumIndexError("INVALID_ARGUMENT", "Invalid note_id format.")
    start_line = _bounded_int(args.get("start_line"), field="start_line", default=1, minimum=1, maximum=MAX_START_LINE)
    max_lines = _bounded_int(args.get("max_lines"), field="max_lines", default=MAX_READ_LINES, minimum=1, maximum=MAX_READ_LINES)

    conn = open_db_readonly(db_path)
    try:
        row = conn.execute(
            """
            SELECT note_id, title, breadcrumb, labels, utc_date_modified, body, truncated
            FROM notes WHERE note_id = ?
            """,
            (note_id,),
        ).fetchone()
    except sqlite3.Error:
        raise TriliumIndexError("DB_CORRUPT", "Index read failed due to database error.") from None
    finally:
        conn.close()

    if row is None:
        raise TriliumIndexError("NOT_FOUND", "Note not found in index.")

    body = row["body"] or ""
    lines = body.splitlines()
    total_lines = len(lines)
    label_part = f" | labels: {row['labels']}" if row["labels"] else ""
    trunc_note = " | content_truncated=true" if row["truncated"] else ""
    header = (
        f"[source: trilium:{row['note_id']} | title: {row['title']} | "
        f"path: {row['breadcrumb']} | modified: {row['utc_date_modified'] or 'unknown'}"
        f"{label_part}{trunc_note}]\n"
    )
    if total_lines == 0:
        return header + "(empty note)"
    if start_line > total_lines:
        return header + f"(start_line {start_line} is past end of note; total lines: {total_lines})"

    slice_lines = lines[start_line - 1 : start_line - 1 + max_lines]
    selected: list[str] = []
    partial_line = False
    has_more = (start_line - 1 + max_lines) < total_lines

    reserve = 128
    budget = max(256, MAX_READ_BYTES - len(header.encode("utf-8")) - reserve)
    used = 0
    for offset, raw_line in enumerate(slice_lines):
        line_num = start_line + offset
        formatted = f"{line_num}: {raw_line}"
        fb = len(formatted.encode("utf-8")) + 1
        if not selected and fb > budget:
            # First requested line exceeds cap: return bounded partial line (never inverted range!).
            clipped = formatted.encode("utf-8")[:budget].decode("utf-8", errors="ignore")
            selected.append(clipped)
            partial_line = True
            has_more = line_num < total_lines
            break
        if used + fb > budget:
            has_more = True
            break
        selected.append(formatted)
        used += fb

    end_line = start_line + len(selected) - 1
    footer_parts: list[str] = []
    if partial_line:
        footer_parts.append(f"partial line {start_line} clipped to {MAX_READ_BYTES} B")
    if has_more:
        footer_parts.append(f"showing lines {start_line}-{end_line} of {total_lines}; continue with start_line={end_line + 1}")
    footer = f"\n[...{'; '.join(footer_parts)}...]" if footer_parts else ""
    return _cap_with_footer(header, selected, footer, MAX_READ_BYTES)


def _call_tool(name: Any, args: Any, db_path: Path, max_age_hours: float) -> tuple[str, bool]:
    if not isinstance(name, str):
        raise TriliumIndexError("INVALID_REQUEST", "Tool name must be a string.")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise TriliumIndexError("INVALID_ARGUMENT", "Tool arguments must be a JSON object.")
    if name == "mcp_boundary_status":
        return _tool_status(db_path, args, max_age_hours), False
    if name == "list_trilium_notes":
        return _tool_list(db_path, args), False
    if name == "search_trilium":
        return _tool_search(db_path, args), False
    if name == "read_trilium_note":
        return _tool_read(db_path, args), False
    raise TriliumIndexError("UNKNOWN_TOOL", "Unknown tool requested.")


def handle_message(
    message: Any,
    *,
    db_path: Path | None = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> dict[str, Any] | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": message.get("id") if isinstance(message, dict) else None,
            "error": {"code": -32600, "message": "Invalid Request."},
        }
    method = message.get("method")
    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {"code": -32600, "message": "Invalid Request."},
        }
    if "id" not in message or method.startswith("notifications/"):
        return None
    msg_id = message["id"]

    if method == "initialize":
        params = message.get("params") or {}
        req_ver = params.get("protocolVersion") if isinstance(params, dict) else None
        proto = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": list(TOOLS)}}
    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params."},
            }
        resolved_db = resolve_db_path(db_path)
        try:
            text, is_err = _call_tool(params.get("name"), params.get("arguments"), resolved_db, max_age_hours)
        except TriliumIndexError as exc:
            text, is_err = f"{exc.code}: {exc.message}", True
        except (sqlite3.Error, OSError):
            text, is_err = "DB_ERROR: Read-only index operation failed.", True
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_err},
        }
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": "Method not found."},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Report local index health JSON and exit.")
    parser.add_argument("--status", action="store_true", help="Alias for --check.")
    parser.add_argument("--db", type=Path, help="Override index DB path.")
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS)
    args = parser.parse_args(argv)

    db_path = resolve_db_path(args.db)
    if args.check or args.status:
        health = check_index_health(db_path, max_age_hours=args.max_age_hours, include_path=False)
        print(json.dumps(health, indent=2))
        return 0 if health["healthy"] else 1

    for raw_line in sys.stdin.buffer:
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_STDIN_FRAME_BYTES:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request frame too large."}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        try:
            message = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error."}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        response = handle_message(message, db_path=db_path, max_age_hours=args.max_age_hours)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
