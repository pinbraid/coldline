#!/usr/bin/env python3
"""Read-only Trilium ETAPI sync & offline FTS5 CLI for mcp_boundary.

Pure Python 3.11+ stdlib. Strictly GET-only ETAPI access, positive allowed
roots, multi-hop clone exclusion before content fetch, atomic DB publication,
and fail-closed truncation/config/response handling.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .index import (
    DEFAULT_DB_PATH,
    DEFAULT_MAX_AGE_HOURS,
    PROTOCOL_VERSION,
    SCHEMA_VERSION,
    TriliumIndexError,
    atomic_publish_db,
    check_index_health,
    check_no_symlinks,
    default_status_path,
    ensure_private_dir,
    index_stats,
    open_db,
    record_attempt_status,
    search_index,
    utc_now_iso,
)

COMPONENT = "mcp-boundary-sync"
VERSION = "1.0.0"

DEFAULT_TRILIUM_URL = "https://notes.example.internal"
DEFAULT_ENV_PATH = Path.home() / ".config" / "mcp-boundary" / "notes.env"
DEFAULT_EXCLUDED_TITLES = ("zZ",)
EXCLUDED_LABEL_NAMES = frozenset({"private", "exclude"})
MAX_META_BYTES = 1024 * 1024
MAX_CONTENT_BYTES = 256 * 1024
MAX_NOTES_DEFAULT = 5000
MAX_ANCESTOR_HOPS = 64
DEFAULT_BUNDLE_MAX_CHARS = 12000

SECRET_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        re.IGNORECASE,
    ),
    re.compile(r"\bsk-(?:bf-|proj-|ant-)?[A-Za-z0-9_-]{16,}", re.IGNORECASE),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\bPVEAPIToken=[^\s'\"]+"),
    re.compile(r"(?i)\b(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(
        r"(?i)\b((?:api[_-]?key|secret|token|password|etapi[_-]?token|trilium_etapi_token)\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})"
    ),
)


class TriliumError(Exception):
    """Explicit, secret-free sync error with machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _HTMLToText(HTMLParser):
    """Minimal stdlib HTML-to-readable-text converter for Trilium notes."""

    BLOCK_TAGS = frozenset({
        "p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6",
        "pre", "blockquote", "hr", "section", "article", "header", "footer",
    })
    SKIP_TAGS = frozenset({"script", "style", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0
        self._pre_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = int(tag[1])
            self._parts.append(f"\n{'#' * level} ")
        elif tag == "li":
            self._parts.append("\n- ")
        elif tag == "br":
            self._parts.append("\n")
        elif tag == "pre":
            if self._pre_depth == 0:
                self._parts.append("\n```\n")
            self._pre_depth += 1
        elif tag in ("td", "th"):
            self._parts.append(" | ")
        elif tag in self.BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if tag == "pre":
            if self._pre_depth > 0:
                self._pre_depth -= 1
                if self._pre_depth == 0:
                    self._parts.append("\n```\n")
        elif tag in self.BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._pre_depth > 0:
            self._parts.append(data)
        else:
            self._parts.append(re.sub(r"[ \t\r\f\v]+", " ", data))

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [line.rstrip() for line in raw.splitlines()]
        cleaned: list[str] = []
        blank_run = 0
        for line in lines:
            if not line.strip():
                blank_run += 1
                if blank_run <= 1:
                    cleaned.append("")
            else:
                blank_run = 0
                cleaned.append(line)
        return "\n".join(cleaned).strip()


def html_to_text(raw_html: str) -> str:
    parser = _HTMLToText()
    parser.feed(raw_html)
    parser.close()
    return parser.get_text()


def redact_secrets(text: str) -> str:
    redacted = text
    redacted = SECRET_PATTERNS[0].sub("<REDACTED_PRIVATE_KEY>", redacted)
    redacted = SECRET_PATTERNS[1].sub("<REDACTED_API_KEY>", redacted)
    redacted = SECRET_PATTERNS[2].sub("<REDACTED_GH_TOKEN>", redacted)
    redacted = SECRET_PATTERNS[3].sub("PVEAPIToken=<REDACTED>", redacted)
    redacted = SECRET_PATTERNS[4].sub(r"\1<REDACTED>", redacted)
    redacted = SECRET_PATTERNS[5].sub(r"\1<REDACTED>", redacted)
    return redacted


def parse_env_file(path: Path) -> dict[str, str]:
    """Read a strictly private (0600, non-symlink) env file; fail closed on loose mode."""
    values: dict[str, str] = {}
    if not path.exists() and not path.is_symlink():
        return values
    try:
        check_no_symlinks(path)
    except TriliumIndexError as exc:
        raise TriliumError("ENV_SYMLINK", exc.message) from None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise TriliumError("ENV_READ_FAILED", f"Unable to open env file ({exc.errno}).") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TriliumError("ENV_INVALID", "Env file must be a regular file.")
        if info.st_nlink != 1:
            raise TriliumError("ENV_INVALID", "Hard-linked env file is not permitted.")
        mode = stat.S_IMODE(info.st_mode)
        if mode != 0o600:
            raise TriliumError(
                "ENV_PERMISSIONS",
                f"Refusing env file mode {oct(mode)}; require chmod 600.",
            )
        if info.st_uid != os.geteuid():
            raise TriliumError(
                "ENV_OWNERSHIP",
                f"Env file must be owned by the current operator (uid {os.geteuid()}).",
            )
        raw = os.read(fd, 64 * 1024 + 1)
        if len(raw) > 64 * 1024:
            raise TriliumError("ENV_INVALID", "Env file exceeds 64 KiB limit.")
    finally:
        os.close(fd)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise TriliumError("ENV_INVALID", "Env file is not valid UTF-8.") from None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def resolve_allowed_root_ids(
    cli_roots: tuple[str, ...],
    env_file: Path,
) -> tuple[str, ...]:
    """Resolve positive allowed root IDs from CLI flags, env var, or mode-600 env file."""
    if cli_roots:
        raw_items = list(cli_roots)
    else:
        file_env = parse_env_file(env_file)
        raw = (
            os.environ.get("TRILIUM_ALLOWED_ROOT_IDS")
            or file_env.get("TRILIUM_ALLOWED_ROOT_IDS")
            or ""
        ).strip()
        raw_items = re.split(r"[\s,]+", raw) if raw else []

    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        root_id = item.strip()
        if not root_id:
            continue
        if root_id.startswith("_"):
            raise TriliumError(
                "INVALID_ROOT_ID",
                f"Refusing system root ID {root_id!r} in allowed roots.",
            )
        if root_id not in seen:
            seen.add(root_id)
            cleaned.append(root_id)
    return tuple(cleaned)


def resolve_config(
    url_arg: str | None,
    env_file: Path,
    allow_insecure_http: bool = False,
) -> tuple[str, str]:
    file_env = parse_env_file(env_file)
    base_url = (
        url_arg
        or os.environ.get("TRILIUM_URL")
        or file_env.get("TRILIUM_URL")
        or DEFAULT_TRILIUM_URL
    ).strip().rstrip("/")
    token = (
        os.environ.get("TRILIUM_ETAPI_TOKEN")
        or file_env.get("TRILIUM_ETAPI_TOKEN")
        or ""
    ).strip()

    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise TriliumError("INVALID_URL", "Invalid Trilium base URL.")
    if parsed.scheme != "https" and not allow_insecure_http:
        raise TriliumError(
            "INSECURE_URL",
            "Refusing non-HTTPS URL; use https:// (or explicit --allow-insecure-http for local testing).",
        )
    if not token:
        raise TriliumError(
            "MISSING_TOKEN",
            "Missing ETAPI token credential. Configure a chmod-600 env file or environment variable.",
        )
    return base_url, token


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class TriliumReadOnlyClient:
    """Strictly GET-only client for Trilium ETAPI with redirect blocking and decode safety."""

    def __init__(self, base_url: str, token: str, timeout: int = 15) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _get(self, path: str, max_bytes: int) -> tuple[bytes, str]:
        if not path.startswith("/etapi/"):
            raise TriliumError("FORBIDDEN_PATH", "Refusing non-ETAPI request path.")
        url = f"{self.base_url}{path}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": self._token,
                "Accept": "application/json, text/plain, text/html",
                "User-Agent": f"{COMPONENT}/{VERSION}",
            },
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                content_type = resp.headers.get("Content-Type", "")
                return resp.read(max_bytes + 1), content_type
        except urllib.error.HTTPError as exc:
            raise TriliumError("HTTP_ERROR", f"ETAPI GET {path} failed with HTTP {exc.code}.") from None
        except urllib.error.URLError:
            raise TriliumError("NETWORK_ERROR", f"ETAPI GET {path} failed (network/TLS error).") from None
        except OSError:
            raise TriliumError("NETWORK_ERROR", f"ETAPI GET {path} failed (I/O or timeout).") from None

    def _get_json(self, path: str) -> dict[str, Any]:
        raw, _ = self._get(path, MAX_META_BYTES)
        if len(raw) > MAX_META_BYTES:
            raise TriliumError("RESPONSE_TOO_LARGE", f"ETAPI metadata response for {path} exceeded byte cap.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise TriliumError("MALFORMED_RESPONSE", f"ETAPI GET {path} returned invalid UTF-8 JSON.") from None
        if not isinstance(data, dict):
            raise TriliumError("MALFORMED_RESPONSE", f"ETAPI GET {path} did not return a JSON object.")
        return data

    def app_info(self) -> dict[str, Any]:
        return self._get_json("/etapi/app-info")

    def get_note(self, note_id: str) -> dict[str, Any]:
        safe_id = urllib.parse.quote(note_id, safe="")
        return self._get_json(f"/etapi/notes/{safe_id}")

    def get_note_content(self, note_id: str, max_bytes: int = MAX_CONTENT_BYTES) -> tuple[str, bool]:
        safe_id = urllib.parse.quote(note_id, safe="")
        raw, _ = self._get(f"/etapi/notes/{safe_id}/content", max_bytes)
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        return raw.decode("utf-8", errors="replace"), truncated


def _extract_label_names(note: dict[str, Any]) -> set[str]:
    attrs = note.get("attributes")
    if not isinstance(attrs, list):
        return set()
    names: set[str] = set()
    for attr in attrs:
        if not isinstance(attr, dict) or attr.get("type") != "label":
            continue
        name = str(attr.get("name") or "").strip().lower()
        if name:
            names.add(name)
    return names


def _extract_labels(note: dict[str, Any]) -> str:
    attrs = note.get("attributes")
    if not isinstance(attrs, list):
        return ""
    labels: list[str] = []
    for attr in attrs:
        if not isinstance(attr, dict) or attr.get("type") != "label":
            continue
        name = str(attr.get("name") or "").strip()
        val = str(attr.get("value") or "").strip()
        if not name:
            continue
        labels.append(f"#{name}={val}" if val else f"#{name}")
    return " ".join(sorted(set(labels)))


def _parent_ids_of(note: dict[str, Any]) -> set[str]:
    raw_parents = note.get("parentNoteIds")
    if not isinstance(raw_parents, list):
        return set()
    return {p for p in raw_parents if isinstance(p, str) and p}


def _is_excluded_note(
    note: dict[str, Any],
    excluded_titles_lower: set[str],
    excluded_ids: set[str],
) -> str | None:
    note_id = str(note.get("noteId") or "")
    title = str(note.get("title") or "").strip()
    if not note_id:
        return "missing_id"
    if note_id != "root" and note_id.startswith("_"):
        return "system_hidden"
    if note_id in excluded_ids:
        return "excluded_id"
    if title.lower() in excluded_titles_lower:
        return "excluded_title"
    if _extract_label_names(note) & EXCLUDED_LABEL_NAMES:
        return "excluded_label"
    if note.get("isProtected"):
        return "protected"
    if note.get("isDeleted"):
        return "deleted"
    return None


def _is_indexable_content(note: dict[str, Any]) -> bool:
    note_type = str(note.get("type") or "").lower()
    if note_type == "text":
        return True
    if note_type == "code":
        mime = str(note.get("mime") or "text/plain").lower()
        return mime.startswith("text/") or mime == "application/json"
    return False


def _ancestor_is_excluded(
    note_id: str,
    note_meta: dict[str, dict[str, Any]],
    client: Any,
    excluded_titles_lower: set[str],
    discovered_excluded_ids: set[str],
    *,
    max_hops: int = MAX_ANCESTOR_HOPS,
) -> bool:
    """Resolve unvisited parentNoteIds upward (metadata-only) to catch multi-hop clones under excluded roots."""
    walk_stack: deque[tuple[str, int]] = deque()
    seen: set[str] = {note_id}
    initial = note_meta.get(note_id)
    if initial is None:
        return False
    for pid in _parent_ids_of(initial):
        if pid in discovered_excluded_ids:
            return True
        if pid not in seen:
            walk_stack.append((pid, 1))

    while walk_stack:
        pid, depth = walk_stack.popleft()
        if pid in seen:
            continue
        seen.add(pid)
        if pid in discovered_excluded_ids:
            return True
        if pid in ("root", "_share"):
            continue
        if pid.startswith("_"):
            discovered_excluded_ids.add(pid)
            return True
        if depth > max_hops:
            # Fail closed if ancestor chain exceeds bound.
            return True
        pnote = note_meta.get(pid)
        if pnote is None:
            pnote = client.get_note(pid)
            note_meta[pid] = pnote
        reason = _is_excluded_note(pnote, excluded_titles_lower, discovered_excluded_ids)
        if reason is not None:
            discovered_excluded_ids.add(pid)
            return True
        for gp in _parent_ids_of(pnote):
            if gp in discovered_excluded_ids:
                return True
            if gp not in seen:
                walk_stack.append((gp, depth + 1))
    return False


def sync_trilium(
    client: Any,
    db_path: Path,
    *,
    allowed_root_ids: tuple[str, ...] = (),
    allow_all_roots: bool = False,
    excluded_titles: tuple[str, ...] = DEFAULT_EXCLUDED_TITLES,
    excluded_ids: tuple[str, ...] = (),
    max_notes: int = MAX_NOTES_DEFAULT,
    max_content_bytes: int = MAX_CONTENT_BYTES,
    dry_run: bool = False,
    status_path: Path | None = None,
) -> dict[str, Any]:
    """Read-only, prune-before-content, atomically published Trilium FTS5 sync."""
    if isinstance(max_notes, bool) or not isinstance(max_notes, int) or max_notes < 1:
        raise TriliumError("INVALID_ARGUMENT", "--max-notes must be a positive integer.")

    cleaned_roots = tuple(dict.fromkeys(r.strip() for r in allowed_root_ids if r and r.strip()))
    if not cleaned_roots:
        if not allow_all_roots:
            raise TriliumError(
                "MISSING_ROOT_POLICY",
                "Specify at least one positive --allow-root-id (or explicit --allow-all-roots).",
            )
        start_roots = ("root",)
    else:
        start_roots = cleaned_roots

    # Deduplicate excluded titles case-insensitively while preserving order.
    dedup_titles: list[str] = []
    seen_titles: set[str] = set()
    for t in excluded_titles:
        stripped = t.strip()
        if stripped and stripped.lower() not in seen_titles:
            seen_titles.add(stripped.lower())
            dedup_titles.append(stripped)
    excluded_titles_tuple = tuple(dedup_titles)
    excluded_titles_lower = set(seen_titles)
    discovered_excluded_ids: set[str] = {i.strip() for i in excluded_ids if i.strip()}

    attempt_utc = utc_now_iso()
    s_path = status_path or default_status_path(db_path)

    existing: dict[str, tuple[str, str, str, str, str, str, str, int]] = {}
    if not dry_run and db_path.is_file() and not db_path.is_symlink():
        try:
            old_conn = sqlite3.connect(
                f"file:{urllib.parse.quote(str(db_path.resolve()), safe='/')}?mode=ro",
                uri=True,
            )
            old_conn.row_factory = sqlite3.Row
            for row in old_conn.execute(
                """
                SELECT note_id, utc_date_modified, title, breadcrumb, labels,
                       note_type, mime, content_sha256, truncated
                FROM notes
                """
            ):
                existing[row["note_id"]] = (
                    row["utc_date_modified"],
                    row["title"],
                    row["breadcrumb"],
                    row["labels"],
                    row["note_type"],
                    row["mime"],
                    row["content_sha256"],
                    int(row["truncated"] or 0),
                )
            old_conn.close()
        except sqlite3.Error:
            existing = {}

    visited: set[str] = set()
    note_meta: dict[str, dict[str, Any]] = {}
    all_nodes: dict[str, dict[str, Any]] = {}
    queue: deque[tuple[str, list[str], set[str]]] = deque([(rid, [], set()) for rid in start_roots])

    stats: dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "schema_version": SCHEMA_VERSION,
        "allowed_root_ids": list(cleaned_roots),
        "allow_all_roots": bool(allow_all_roots and not cleaned_roots),
        "visited": 0,
        "indexed": 0,
        "unchanged": 0,
        "updated": 0,
        "pruned_excluded": 0,
        "pruned_protected": 0,
        "pruned_system": 0,
        "skipped_non_text": 0,
        "deleted_stale": 0,
        "truncated_notes": 0,
        "truncated_traversal": False,
        "excluded_roots": [],
        "warnings": [],
        "dry_run": dry_run,
        "published": False,
        "last_attempt_utc": attempt_utc,
        "last_success_utc": None,
    }

    staged_path: Path | None = None
    conn: sqlite3.Connection | None = None

    try:
        # Phase 1: Metadata-only BFS across allowed roots.
        while queue and stats["visited"] < max_notes:
            current_id, ancestors, ancestor_ids = queue.popleft()
            if current_id in visited:
                continue
            if current_id != "root" and (current_id.startswith("_") or current_id in discovered_excluded_ids):
                stats["pruned_system" if current_id.startswith("_") else "pruned_excluded"] += 1
                discovered_excluded_ids.add(current_id)
                continue
            if ancestor_ids & discovered_excluded_ids:
                stats["pruned_excluded"] += 1
                discovered_excluded_ids.add(current_id)
                continue

            visited.add(current_id)
            note = client.get_note(current_id)
            note_meta[current_id] = note
            stats["visited"] += 1

            parent_ids = _parent_ids_of(note)
            reason = _is_excluded_note(note, excluded_titles_lower, discovered_excluded_ids)
            if reason is None and (parent_ids & discovered_excluded_ids):
                reason = "cloned_under_excluded"
            if reason is not None:
                discovered_excluded_ids.add(current_id)
                if reason == "protected":
                    stats["pruned_protected"] += 1
                elif reason == "system_hidden":
                    stats["pruned_system"] += 1
                else:
                    stats["pruned_excluded"] += 1
                    stats["excluded_roots"].append(
                        {
                            "noteId": note.get("noteId"),
                            "title": redact_secrets(str(note.get("title") or "")),
                            "reason": reason,
                        }
                    )
                continue

            title = str(note.get("title") or current_id).strip()
            safe_title = redact_secrets(title)
            path_parts = ancestors + [safe_title]
            safe_breadcrumb = redact_secrets(" / ".join(path_parts))
            safe_labels = redact_secrets(_extract_labels(note))
            utc_mod = str(note.get("utcDateModified") or note.get("dateModified") or "")
            note_type = str(note.get("type") or "")
            mime = str(note.get("mime") or "")
            next_ancestor_ids = ancestor_ids | {current_id}
            indexable = _is_indexable_content(note)
            if not indexable:
                stats["skipped_non_text"] += 1

            all_nodes[current_id] = {
                "note_id": current_id,
                "safe_title": safe_title,
                "safe_breadcrumb": safe_breadcrumb,
                "safe_labels": safe_labels,
                "utc_mod": utc_mod,
                "note_type": note_type,
                "mime": mime,
                "parent_ids": parent_ids,
                "ancestor_ids": ancestor_ids,
                "indexable": indexable,
            }

            child_ids = note.get("childNoteIds")
            if isinstance(child_ids, list):
                for child_id in child_ids:
                    if isinstance(child_id, str) and child_id not in visited:
                        queue.append((child_id, path_parts, next_ancestor_ids))

        # Fail closed on truncated traversal before any content fetch or DB publish.
        if queue:
            stats["truncated_traversal"] = True
            msg = (
                f"Traversal hit --max-notes={max_notes} with {len(queue)} queued note(s) remaining; "
                "refusing to publish partial index."
            )
            stats["warnings"].append(msg)
            if not dry_run:
                record_attempt_status(s_path, attempt_utc=attempt_utc, status="failed", error_message=msg)
            raise TriliumError("TRUNCATED_TRAVERSAL", msg)

        # Phase 1b: Fixed-point exclusion across ALL nodes (incl. non-indexable book/image intermediates).
        while True:
            newly_excluded = {
                nid for nid, node in all_nodes.items()
                if (node["parent_ids"] & discovered_excluded_ids)
                or (node["ancestor_ids"] & discovered_excluded_ids)
            }
            if not newly_excluded:
                break
            discovered_excluded_ids |= newly_excluded
            for nid in newly_excluded:
                del all_nodes[nid]
            stats["pruned_excluded"] += len(newly_excluded)

        # Phase 1c: Multi-hop ancestor closure check for any unvisited parent chain (catches zZ->sub->leaf clones).
        ancestor_excluded: set[str] = set()
        for nid in list(all_nodes.keys()):
            if _ancestor_is_excluded(nid, note_meta, client, excluded_titles_lower, discovered_excluded_ids):
                ancestor_excluded.add(nid)
        if ancestor_excluded:
            discovered_excluded_ids |= ancestor_excluded
            for nid in ancestor_excluded:
                all_nodes.pop(nid, None)
            stats["pruned_excluded"] += len(ancestor_excluded)
            # Re-run fixed point after multi-hop discoveries so descendants also drop.
            while True:
                more = {
                    nid for nid, node in all_nodes.items()
                    if (node["parent_ids"] & discovered_excluded_ids)
                    or (node["ancestor_ids"] & discovered_excluded_ids)
                }
                if not more:
                    break
                discovered_excluded_ids |= more
                for nid in more:
                    del all_nodes[nid]
                stats["pruned_excluded"] += len(more)

        candidates = [node for node in all_nodes.values() if node["indexable"]]
        kept_ids = {c["note_id"] for c in candidates}
        stats["indexed"] = len(candidates)

        if dry_run:
            return stats

        # Phase 2: Stage DB (copy previous DB when valid for incremental unchanged-note reuse), then atomic publish.
        ensure_private_dir(db_path.parent)
        fd, tmp_name = tempfile.mkstemp(prefix=".trilium-stage-", suffix=".db", dir=str(db_path.parent))
        os.close(fd)
        staged_path = Path(tmp_name)
        if existing and db_path.is_file() and not db_path.is_symlink():
            shutil.copy2(db_path, staged_path)
            os.chmod(staged_path, 0o600)
        else:
            staged_path.unlink(missing_ok=True)
            staged_path = Path(tmp_name)

        conn = open_db(staged_path)
        for cand in candidates:
            cid = cand["note_id"]
            prev = existing.get(cid)

            raw_content, was_truncated = client.get_note_content(cid, max_bytes=max_content_bytes)
            if was_truncated:
                stats["truncated_notes"] += 1
            plain_body = html_to_text(raw_content) if cand["note_type"].lower() == "text" else raw_content.strip()
            safe_body = redact_secrets(plain_body)
            digest = hashlib.sha256(safe_body.encode("utf-8")).hexdigest()
            if prev is not None and prev == (
                cand["utc_mod"],
                cand["safe_title"],
                cand["safe_breadcrumb"],
                cand["safe_labels"],
                cand["note_type"],
                cand["mime"],
                digest,
                1 if was_truncated else 0,
            ):
                stats["unchanged"] += 1
                continue

            conn.execute(
                """
                INSERT INTO notes (
                    note_id, title, breadcrumb, note_type, mime, labels,
                    utc_date_modified, content_sha256, body, truncated, synced_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(note_id) DO UPDATE SET
                    title=excluded.title,
                    breadcrumb=excluded.breadcrumb,
                    note_type=excluded.note_type,
                    mime=excluded.mime,
                    labels=excluded.labels,
                    utc_date_modified=excluded.utc_date_modified,
                    content_sha256=excluded.content_sha256,
                    body=excluded.body,
                    truncated=excluded.truncated,
                    synced_at_utc=excluded.synced_at_utc
                """,
                (
                    cid,
                    cand["safe_title"],
                    cand["safe_breadcrumb"],
                    cand["note_type"],
                    cand["mime"],
                    cand["safe_labels"],
                    cand["utc_mod"],
                    digest,
                    safe_body,
                    1 if was_truncated else 0,
                    attempt_utc,
                ),
            )
            conn.execute("DELETE FROM notes_fts WHERE note_id = ?", (cid,))
            conn.execute(
                "INSERT INTO notes_fts (note_id, title, breadcrumb, labels, body) VALUES (?, ?, ?, ?, ?)",
                (cid, cand["safe_title"], cand["safe_breadcrumb"], cand["safe_labels"], safe_body),
            )
            stats["updated"] += 1

        stale_ids = set(existing) - kept_ids
        for stale_id in stale_ids:
            conn.execute("DELETE FROM notes WHERE note_id = ?", (stale_id,))
            conn.execute("DELETE FROM notes_fts WHERE note_id = ?", (stale_id,))
            stats["deleted_stale"] += 1

        conn.executemany(
            "INSERT OR REPLACE INTO sync_meta (key, value) VALUES (?, ?)",
            [
                ("last_sync_utc", attempt_utc),
                ("last_success_utc", attempt_utc),
                ("last_attempt_utc", attempt_utc),
                ("schema_version", str(SCHEMA_VERSION)),
                ("allowed_root_ids", json.dumps(list(cleaned_roots))),
                ("excluded_titles", json.dumps(list(excluded_titles_tuple))),
            ],
        )
        conn.commit()
        conn.close()
        conn = None

        atomic_publish_db(staged_path, db_path)
        staged_path = None
        stats["published"] = True
        stats["last_success_utc"] = attempt_utc
        record_attempt_status(s_path, attempt_utc=attempt_utc, status="ok", success_utc=attempt_utc)
        return stats
    except TriliumError as exc:
        if not dry_run and exc.code != "TRUNCATED_TRAVERSAL":
            try:
                record_attempt_status(s_path, attempt_utc=attempt_utc, status="failed", error_message=exc.message)
            except (OSError, TriliumIndexError):
                pass
        raise
    except (TriliumIndexError, OSError, sqlite3.Error) as exc:
        if not dry_run:
            try:
                record_attempt_status(s_path, attempt_utc=attempt_utc, status="failed", error_message=type(exc).__name__)
            except (OSError, TriliumIndexError):
                pass
        raise
    finally:
        if conn is not None:
            conn.close()
        if staged_path is not None and staged_path.exists():
            for p in (
                staged_path,
                staged_path.with_name(staged_path.name + "-wal"),
                staged_path.with_name(staged_path.name + "-shm"),
            ):
                try:
                    p.unlink()
                except OSError:
                    pass


def format_context_bundle(
    results: list[dict[str, Any]],
    query: str,
    *,
    max_chars: int = DEFAULT_BUNDLE_MAX_CHARS,
) -> str:
    """Format ranked hits into a newline-correct, freshness-tagged context bundle."""
    header_lines = [
        f"# Trilium Context Bundle (query: {query})",
        "Note: Verify live system state before acting on older notes; check modified timestamps.",
        "",
    ]
    out_parts: list[str] = ["\n".join(header_lines) + "\n"]
    used = len(out_parts[0])
    for idx, hit in enumerate(results, 1):
        header = (
            f"## {idx}. {hit['title']}\n"
            f"[source: trilium:{hit['note_id']} | path: {hit['breadcrumb']} | "
            f"modified: {hit['utc_date_modified'] or 'unknown'}"
            + (f" | labels: {hit['labels']}" if hit.get("labels") else "")
            + "]\n"
        )
        body = (hit.get("body") or "").strip()
        remaining = max_chars - used - len(header) - 64
        if remaining <= 120:
            break
        if len(body) > remaining:
            body = body[:remaining].rstrip() + "\n[...truncated to bundle budget...]"
        block = f"{header}\n{body}\n\n"
        out_parts.append(block)
        used += len(block)
    return "".join(out_parts).strip() + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Report local index health JSON (offline).")
    parser.add_argument("--status", action="store_true", help="Alias for --check.")
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS)
    parser.add_argument("--url", help=f"Trilium base URL (default: $TRILIUM_URL or {DEFAULT_TRILIUM_URL}).")
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_PATH, help="Mode-600 env file.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Local SQLite FTS5 index path.")
    parser.add_argument("--allow-insecure-http", action="store_true", help="Allow http:// URLs (testing only).")

    sub = parser.add_subparsers(dest="command")
    sub.add_parser("check", help="Verify read-only ETAPI connectivity (/etapi/app-info).")

    p_sync = sub.add_parser("sync", help="Incrementally sync allowed roots with atomic publish.")
    p_sync.add_argument("--allow-root-id", action="append", dest="allow_root_ids", default=[], help="Positive allowed root noteId (repeatable).")
    p_sync.add_argument("--allow-all-roots", action="store_true", help="Explicitly traverse from Trilium 'root'.")
    p_sync.add_argument("--exclude-title", action="append", dest="exclude_titles", help="Additional title subtree to skip.")
    p_sync.add_argument("--exclude-id", action="append", dest="exclude_ids", default=[], help="Note ID subtree to skip.")
    p_sync.add_argument("--max-notes", type=int, default=MAX_NOTES_DEFAULT, help="Safety cap on visited notes.")
    p_sync.add_argument("--dry-run", action="store_true", help="Inspect tree and pruning counts without writing DB.")

    p_search = sub.add_parser("search", help="Search the local SQLite FTS5 index (offline).")
    p_search.add_argument("query", help="Search terms.")
    p_search.add_argument("--limit", type=int, default=8)
    p_search.add_argument("--bundle", action="store_true")
    p_search.add_argument("--max-chars", type=int, default=DEFAULT_BUNDLE_MAX_CHARS)
    p_search.add_argument("--json", action="store_true", dest="as_json")

    sub.add_parser("stats", help="Show local index statistics.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.check or args.status:
            health = check_index_health(args.db, max_age_hours=args.max_age_hours, include_path=True)
            print(json.dumps(health, indent=2))
            return 0 if health["healthy"] else 1
        if not args.command:
            parser.error("Provide --check/--status or a subcommand (check, sync, search, stats).")
        if args.command == "stats":
            print(json.dumps(index_stats(args.db), indent=2))
            return 0
        if args.command == "search":
            hits = search_index(args.db, args.query, limit=args.limit)
            if args.as_json:
                print(json.dumps(hits, indent=2, ensure_ascii=False))
            elif args.bundle:
                sys.stdout.write(format_context_bundle(hits, args.query, max_chars=args.max_chars))
            else:
                if not hits:
                    print("No matching notes found.")
                    return 0
                for idx, hit in enumerate(hits, 1):
                    print(
                        f"{idx}. [{hit['note_id']}] {hit['title']} "
                        f"({hit['breadcrumb']}) | modified: {hit['utc_date_modified']}"
                    )
            return 0

        base_url, token = resolve_config(
            args.url, args.env_file, allow_insecure_http=args.allow_insecure_http
        )
        client = TriliumReadOnlyClient(base_url, token)

        if args.command == "check":
            info = client.app_info()
            print(
                json.dumps(
                    {
                        "status": "ok",
                        "protocol_version": PROTOCOL_VERSION,
                        "url": base_url,
                        "appVersion": info.get("appVersion"),
                        "dbVersion": info.get("dbVersion"),
                        "syncVersion": info.get("syncVersion"),
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "sync":
            excludes = tuple(DEFAULT_EXCLUDED_TITLES) + tuple(args.exclude_titles or ())
            if args.allow_root_ids:
                allowed_roots = resolve_allowed_root_ids(tuple(args.allow_root_ids), args.env_file)
                allow_all = False
            elif args.allow_all_roots:
                allowed_roots = ()
                allow_all = True
            else:
                allowed_roots = resolve_allowed_root_ids((), args.env_file)
                allow_all = False
            result = sync_trilium(
                client,
                args.db,
                allowed_root_ids=allowed_roots,
                allow_all_roots=allow_all,
                excluded_titles=excludes,
                excluded_ids=tuple(args.exclude_ids),
                max_notes=args.max_notes,
                dry_run=args.dry_run,
            )
            print(json.dumps(result, indent=2))
            return 0
    except (TriliumError, TriliumIndexError) as exc:
        print(f"{COMPONENT}: {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print(f"{COMPONENT}: INTERNAL_ERROR: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
