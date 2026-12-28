#!/usr/bin/env python3
"""Standalone forced-command read helper for restricted-workspace (/srv/drop/workspace).

Pure Python 3.11+ stdlib with zero external or repository dependencies.
Follows a minimal JSON-over-stdio component interface:
- CLI: no args (JSON request on stdin) or --check / --status (read-only health)
- Output: structured JSON on stdout; concise secret-free error lines on stderr
- Exit codes: 0 ok, 1 operational/policy/IO error, 2 CLI/JSON usage error
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any

COMPONENT = "ssh-forced-read-helper"
VERSION = "1.1.0"
PROTOCOL_VERSION = "ssh-forced-v1"
DEFAULT_CONFIG_PATH = Path("/etc/codec-workspace/root.conf")
CONFIG_ROOT_RE = re.compile(r"^/srv/drop/[a-z0-9]+$")
MAX_CONFIG_BYTES = 4096

ALLOWED_DIRS = (
    "context",
    "manifests",
    "plans",
    "migrations",
    "drafts",
    "logs",
    "archive",
)
ALLOWED_DIR_SET = frozenset(ALLOWED_DIRS)
ALLOWED_SUFFIXES = frozenset({".md", ".txt", ".json", ".jsonl"})
EXCLUDED_FILES = frozenset({".env", "id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"})
EXCLUDED_SUFFIXES = frozenset(
    {".key", ".pem", ".p12", ".pfx", ".kdbx", ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm"}
)

MAX_STDIN_BYTES = 64 * 1024
MAX_LIST_FILES = 500
MAX_LIST_BYTES = 16 * 1024
MAX_READ_LINES = 120
MAX_READ_BYTES = 32 * 1024
MAX_FILE_SCAN_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 8
MAX_START_LINE = 1_000_000


class HelperError(Exception):
    """Explicit, secret-free helper error mapped to JSON error + exit code."""

    def __init__(self, code: str, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def _require_os_primitives() -> None:
    for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
        if not hasattr(os, name):
            raise HelperError("UNSUPPORTED_OS", f"Required OS flag os.{name} is unavailable.")
    if os.open not in os.supports_dir_fd:
        raise HelperError("UNSUPPORTED_OS", "Required dir_fd support for os.open is unavailable.")


def load_configured_root(
    config_path: Path = DEFAULT_CONFIG_PATH,
    *,
    require_root_owner: bool = True,
) -> Path:
    """Strictly load and validate the single root=/srv/drop/<codename> directive."""
    _require_os_primitives()
    if not isinstance(config_path, Path):
        config_path = Path(config_path)
    if not config_path.is_absolute():
        raise HelperError("CONFIG_INVALID", "Config path must be absolute.")
    parent = config_path.parent
    current = Path("/")
    for part in parent.parts[1:]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            raise HelperError("CONFIG_UNAVAILABLE", "Config directory does not exist.") from None
        except OSError as exc:
            raise HelperError("CONFIG_INVALID", f"Unable to inspect config directory ({exc.errno}).") from None
        if stat.S_ISLNK(st.st_mode):
            raise HelperError("CONFIG_INVALID", "Config directory path must not contain symlinks.")
        if not stat.S_ISDIR(st.st_mode):
            raise HelperError("CONFIG_INVALID", "Config parent path must be a directory.")

    try:
        parent_info = os.lstat(parent)
    except FileNotFoundError:
        raise HelperError("CONFIG_UNAVAILABLE", "Config directory does not exist.") from None
    except OSError as exc:
        raise HelperError("CONFIG_INVALID", f"Unable to inspect config directory ({exc.errno}).") from None
    if require_root_owner and parent_info.st_uid != 0:
        raise HelperError("CONFIG_INVALID", "Config directory must be owned by root.")
    if stat.S_IMODE(parent_info.st_mode) & 0o022:
        raise HelperError("CONFIG_INVALID", "Config directory must not be group- or world-writable.")

    try:
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise HelperError("CONFIG_UNAVAILABLE", "Config directory does not exist.") from None
    except OSError as exc:
        raise HelperError("CONFIG_INVALID", f"Unable to open config directory ({exc.errno}).") from None

    try:
        try:
            fd = os.open(config_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise HelperError("CONFIG_UNAVAILABLE", "Config file does not exist.") from None
            if exc.errno == errno.ELOOP:
                raise HelperError("CONFIG_INVALID", "Config file must not be a symlink.") from None
            raise HelperError("CONFIG_INVALID", f"Unable to open config file ({exc.errno}).") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise HelperError("CONFIG_INVALID", "Config file must be a regular file.")
            if info.st_nlink != 1:
                raise HelperError("CONFIG_INVALID", "Config file must not be hard-linked.")
            if info.st_size > MAX_CONFIG_BYTES:
                raise HelperError("CONFIG_INVALID", "Config file exceeds maximum allowed size.")
            if require_root_owner and info.st_uid != 0:
                raise HelperError("CONFIG_INVALID", "Config file must be owned by root.")
            if stat.S_IMODE(info.st_mode) & 0o022:
                raise HelperError("CONFIG_INVALID", "Config file must not be group- or world-writable.")
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_CONFIG_BYTES:
                chunk = os.read(fd, MAX_CONFIG_BYTES + 1 - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > MAX_CONFIG_BYTES:
                raise HelperError("CONFIG_INVALID", "Config file exceeds maximum allowed size.")
            raw = b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HelperError("CONFIG_INVALID", "Config file is not valid UTF-8.") from None
    if any((ord(ch) < 32 and ch not in "\n\r\t") or ord(ch) == 127 for ch in text):
        raise HelperError("CONFIG_INVALID", "Config file contains disallowed control characters.")

    root_value: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("root="):
            raise HelperError("CONFIG_INVALID", "Config file contains an unsupported directive.")
        if root_value is not None:
            raise HelperError("CONFIG_INVALID", "Config file must contain exactly one root= directive.")
        root_value = line[5:]

    if root_value is None or not CONFIG_ROOT_RE.fullmatch(root_value):
        raise HelperError("CONFIG_INVALID", "Config root must match /srv/drop/<codename>.")
    return Path(root_value)


def _open_root_fd(root: Path) -> int:
    _require_os_primitives()
    try:
        info = os.lstat(root)
    except OSError as exc:
        raise HelperError("ROOT_UNAVAILABLE", f"Configured root is unavailable ({exc.errno}).") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise HelperError("ROOT_INVALID", "Configured root must be a non-symlink directory.")
    try:
        return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise HelperError("ROOT_UNAVAILABLE", f"Unable to open configured root ({exc.errno}).") from None


def _is_excluded_name(name: str) -> bool:
    folded = name.casefold()
    if folded in EXCLUDED_FILES or folded.startswith(".env."):
        return True
    return PurePosixPath(folded).suffix in EXCLUDED_SUFFIXES


def _validate_path(value: Any, *, directory: bool, allow_root: bool = False) -> list[str]:
    if not isinstance(value, str):
        raise HelperError("INVALID_PATH", "Path must be a string.")
    if allow_root and value == "":
        return []
    if not value:
        raise HelperError("INVALID_PATH", "Path must not be empty.")
    if value.startswith("/") or value.startswith("~") or "\\" in value or ":" in value:
        raise HelperError("INVALID_PATH", "Path must be relative under an allowed directory.")
    if any((ord(ch) < 32) or ord(ch) == 127 for ch in value):
        raise HelperError("INVALID_PATH", "Path contains disallowed control characters.")
    parts = value.split("/")
    if any(not part or part in {".", ".."} or part.startswith(".") for part in parts):
        raise HelperError("INVALID_PATH", "Path must not contain empty, dot, or hidden segments.")
    if len(parts) > MAX_DEPTH + 1:
        raise HelperError("INVALID_PATH", f"Path exceeds maximum depth ({MAX_DEPTH}).")
    if parts[0] not in ALLOWED_DIR_SET:
        raise HelperError("PATH_FORBIDDEN", "Top-level directory is not allowlisted.")
    if not directory:
        if len(parts) < 2:
            raise HelperError("INVALID_PATH", "File path must include an allowed directory and filename.")
        leaf = parts[-1]
        if _is_excluded_name(leaf):
            raise HelperError("PATH_FORBIDDEN", "File name or extension is excluded.")
        if PurePosixPath(leaf).suffix.lower() not in ALLOWED_SUFFIXES:
            raise HelperError("PATH_FORBIDDEN", "File extension is not allowlisted.")
    return parts


def _bounded_int(value: Any, *, field: str, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise HelperError("INVALID_ARGUMENT", f"{field} must be an integer.")
    if value < minimum or value > maximum:
        raise HelperError("INVALID_ARGUMENT", f"{field} must be between {minimum} and {maximum}.")
    return value


def _open_dir_chain(root_fd: int, parts: list[str]) -> int:
    current_fd = os.dup(root_fd)
    try:
        for part in parts:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            is_symlink = False
            try:
                is_symlink = stat.S_ISLNK(os.stat(part, dir_fd=current_fd, follow_symlinks=False).st_mode)
            except OSError:
                pass
            os.close(current_fd)
            if is_symlink:
                raise HelperError("SYMLINK_REJECTED", "Symlinks are not permitted in path traversal.") from None
            raise HelperError("NOT_A_DIRECTORY", "Path segment is not a directory.") from None
        os.close(current_fd)
        if exc.errno == errno.ELOOP:
            raise HelperError("SYMLINK_REJECTED", "Symlinks are not permitted in path traversal.") from None
        if exc.errno == errno.ENOENT:
            raise HelperError("NOT_FOUND", "Requested directory does not exist.") from None
        raise HelperError("IO_ERROR", f"Unable to open directory ({exc.errno}).") from None


def _trim_incomplete_utf8(raw: bytes) -> bytes:
    """Trim up to 3 trailing bytes if they form a truncated UTF-8 sequence."""
    if not raw:
        return raw
    # Find start of last code point within final 4 bytes.
    limit = min(4, len(raw))
    for i in range(1, limit + 1):
        b = raw[-i]
        if b < 0x80:
            return raw
        if b >= 0xC0:
            if b < 0xE0:
                expected = 2
            elif b < 0xF0:
                expected = 3
            elif b < 0xF8:
                expected = 4
            else:
                return raw
            if i < expected:
                return raw[:-i]
            return raw
    return raw


def _run_status(root: Path, config_path: Path | None = None) -> dict[str, Any]:
    root_fd = _open_root_fd(root)
    try:
        directories: dict[str, str] = {}
        for name in ALLOWED_DIRS:
            try:
                info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                directories[name] = "missing"
                continue
            except OSError:
                directories[name] = "error"
                continue
            if stat.S_ISLNK(info.st_mode):
                directories[name] = "symlink_rejected"
            elif stat.S_ISDIR(info.st_mode):
                directories[name] = "ok"
            else:
                directories[name] = "not_a_directory"
    finally:
        os.close(root_fd)

    result: dict[str, Any] = {
        "status": "ok",
        "component": COMPONENT,
        "version": VERSION,
        "protocol_version": PROTOCOL_VERSION,
        "op": "status",
        "root": str(root),
        "allowed_dirs": list(ALLOWED_DIRS),
        "allowed_suffixes": sorted(ALLOWED_SUFFIXES),
        "limits": {
            "max_stdin_bytes": MAX_STDIN_BYTES,
            "max_list_files": MAX_LIST_FILES,
            "max_list_bytes": MAX_LIST_BYTES,
            "max_read_lines": MAX_READ_LINES,
            "max_read_bytes": MAX_READ_BYTES,
            "max_file_scan_bytes": MAX_FILE_SCAN_BYTES,
            "max_depth": MAX_DEPTH,
        },
        "root_accessible": True,
        "directories": directories,
    }
    if config_path is not None:
        result["config_path"] = str(config_path)
    return result


def _walk_dir(
    dir_fd: int,
    rel_parts: list[str],
    files: list[str],
    state: dict[str, Any],
) -> None:
    try:
        names = sorted(os.listdir(dir_fd))
    except OSError as exc:
        raise HelperError("IO_ERROR", f"Unable to list directory ({exc.errno}).") from None

    for name in names:
        if state["truncated"]:
            return
        if name.startswith(".") or any((ord(ch) < 32) or ord(ch) == 127 for ch in name):
            continue
        if "\\" in name or ":" in name:
            continue
        try:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            # Tolerate concurrent deletion during listing.
            continue
        except OSError:
            continue

        if stat.S_ISLNK(info.st_mode):
            continue
        if stat.S_ISDIR(info.st_mode):
            if len(rel_parts) >= MAX_DEPTH:
                continue
            try:
                child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                _walk_dir(child_fd, rel_parts + [name], files, state)
            finally:
                os.close(child_fd)
            continue

        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            continue
        if _is_excluded_name(name):
            continue
        if PurePosixPath(name).suffix.lower() not in ALLOWED_SUFFIXES:
            continue

        rel_path = "/".join(rel_parts + [name])
        entry_bytes = len(rel_path.encode("utf-8")) + 1
        if len(files) >= MAX_LIST_FILES or state["bytes"] + entry_bytes > MAX_LIST_BYTES:
            state["truncated"] = True
            return
        files.append(rel_path)
        state["bytes"] += entry_bytes


def _run_list(root: Path, subdir: Any) -> dict[str, Any]:
    parts = _validate_path(subdir, directory=True, allow_root=True)
    root_fd = _open_root_fd(root)
    files: list[str] = []
    missing_dirs: list[str] = []
    state: dict[str, Any] = {"bytes": 0, "truncated": False}
    try:
        if not parts:
            for top in ALLOWED_DIRS:
                if state["truncated"]:
                    break
                try:
                    info = os.stat(top, dir_fd=root_fd, follow_symlinks=False)
                except FileNotFoundError:
                    missing_dirs.append(top)
                    continue
                except OSError as exc:
                    raise HelperError("IO_ERROR", f"Unable to inspect directory ({exc.errno}).") from None
                if stat.S_ISLNK(info.st_mode):
                    raise HelperError("SYMLINK_REJECTED", "Top-level directory must not be a symlink.")
                if not stat.S_ISDIR(info.st_mode):
                    raise HelperError("NOT_A_DIRECTORY", "Top-level entry is not a directory.")
                dir_fd = _open_dir_chain(root_fd, [top])
                try:
                    _walk_dir(dir_fd, [top], files, state)
                finally:
                    os.close(dir_fd)
        else:
            dir_fd = _open_dir_chain(root_fd, parts)
            try:
                _walk_dir(dir_fd, parts, files, state)
            finally:
                os.close(dir_fd)
    finally:
        os.close(root_fd)

    return {
        "status": "ok",
        "protocol_version": PROTOCOL_VERSION,
        "op": "list",
        "subdir": "/".join(parts),
        "files": files,
        "count": len(files),
        "truncated": state["truncated"],
        "missing_dirs": missing_dirs,
    }


def _run_read(root: Path, path_value: Any, start_line_raw: Any, max_lines_raw: Any) -> dict[str, Any]:
    parts = _validate_path(path_value, directory=False)
    start_line = _bounded_int(start_line_raw, field="start_line", default=1, minimum=1, maximum=MAX_START_LINE)
    max_lines = _bounded_int(max_lines_raw, field="max_lines", default=MAX_READ_LINES, minimum=1, maximum=MAX_READ_LINES)

    root_fd = _open_root_fd(root)
    try:
        dir_fd = _open_dir_chain(root_fd, parts[:-1])
        try:
            try:
                file_fd = os.open(
                    parts[-1],
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise HelperError("SYMLINK_REJECTED", "Symlinks are not permitted.") from None
                if exc.errno == errno.ENOENT:
                    raise HelperError("NOT_FOUND", "Requested file does not exist.") from None
                raise HelperError("IO_ERROR", f"Unable to open file ({exc.errno}).") from None

            try:
                info = os.fstat(file_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise HelperError("NOT_REGULAR_FILE", "Target must be a regular file.")
                if info.st_nlink != 1:
                    raise HelperError("HARDLINK_REJECTED", "Hard-linked files are not permitted.")

                selected_lines: list[str] = []
                selected_bytes = 0
                bytes_scanned = 0
                total_lines = 0
                total_lines_capped = False
                truncated = False
                partial_line = False
                has_more_lines = False
                end_line: int | None = None
                next_start_line: int | None = None
                stop_collecting = False

                with os.fdopen(file_fd, "rb", closefd=False) as stream:
                    while True:
                        if bytes_scanned >= MAX_FILE_SCAN_BYTES:
                            peek = stream.read(1)
                            if peek:
                                total_lines_capped = True
                                if not stop_collecting and len(selected_lines) >= max_lines:
                                    has_more_lines = True
                            break

                        remaining_scan = MAX_FILE_SCAN_BYTES - bytes_scanned
                        line_limit = min(MAX_READ_BYTES, remaining_scan)

                        # Advance full line safely even when a single line exceeds line_limit.
                        chunk = stream.readline(line_limit + 1)
                        if not chunk:
                            break
                        total_lines += 1
                        hit_cap = False
                        if len(chunk) > line_limit:
                            hit_cap = True
                            line_bytes = chunk[:line_limit]
                            excess = chunk[line_limit:]
                        else:
                            line_bytes = chunk
                            excess = b""
                        bytes_scanned += len(line_bytes)

                        if start_line <= total_lines < start_line + max_lines and not stop_collecting:
                            if b"\x00" in line_bytes:
                                raise HelperError("BINARY_FILE", "Binary files containing NUL bytes are not readable.")
                            if hit_cap and line_limit == MAX_READ_BYTES:
                                if not selected_lines:
                                    # First requested line exceeds MAX_READ_BYTES: return bounded partial slice.
                                    trimmed = _trim_incomplete_utf8(line_bytes)
                                    try:
                                        text = trimmed.decode("utf-8")
                                    except UnicodeDecodeError:
                                        raise HelperError("INVALID_UTF8", "File is not valid UTF-8 text.") from None
                                    selected_lines.append(text.rstrip("\r\n"))
                                    selected_bytes += len(trimmed)
                                    end_line = total_lines
                                    partial_line = True
                                    truncated = True
                                    stop_collecting = True
                                else:
                                    truncated = True
                                    has_more_lines = True
                                    next_start_line = total_lines
                                    stop_collecting = True
                            elif selected_bytes + len(line_bytes) > MAX_READ_BYTES:
                                if not selected_lines:
                                    available = MAX_READ_BYTES
                                    trimmed = _trim_incomplete_utf8(line_bytes[:available])
                                    try:
                                        text = trimmed.decode("utf-8")
                                    except UnicodeDecodeError:
                                        raise HelperError("INVALID_UTF8", "File is not valid UTF-8 text.") from None
                                    selected_lines.append(text.rstrip("\r\n"))
                                    selected_bytes += len(trimmed)
                                    end_line = total_lines
                                    partial_line = True
                                    truncated = True
                                    stop_collecting = True
                                else:
                                    truncated = True
                                    has_more_lines = True
                                    next_start_line = total_lines
                                    stop_collecting = True
                            else:
                                try:
                                    text = line_bytes.decode("utf-8")
                                except UnicodeDecodeError:
                                    raise HelperError("INVALID_UTF8", "File is not valid UTF-8 text.") from None
                                selected_lines.append(text.rstrip("\r\n"))
                                selected_bytes += len(line_bytes)
                                end_line = total_lines
                                if hit_cap:
                                    partial_line = True
                                    truncated = True
                                    stop_collecting = True
                        elif total_lines >= start_line + max_lines:
                            has_more_lines = True
                            if next_start_line is None:
                                next_start_line = total_lines
                        elif stop_collecting and partial_line and total_lines > (end_line or start_line):
                            has_more_lines = True
                            if next_start_line is None:
                                next_start_line = (end_line or start_line) + 1

                        # Drain rest of an overlong line so line numbering stays accurate (up to scan cap).
                        if hit_cap:
                            drain = excess
                            while drain and not drain.endswith(b"\n"):
                                if bytes_scanned >= MAX_FILE_SCAN_BYTES:
                                    total_lines_capped = True
                                    drain = b""
                                    break
                                if b"\x00" in drain and start_line <= total_lines < start_line + max_lines and partial_line:
                                    raise HelperError("BINARY_FILE", "Binary files containing NUL bytes are not readable.")
                                bytes_scanned += len(drain)
                                step = min(64 * 1024, MAX_FILE_SCAN_BYTES - bytes_scanned)
                                if step <= 0:
                                    total_lines_capped = True
                                    break
                                drain = stream.readline(step)
                            if drain:
                                bytes_scanned += len(drain)
                                if not drain.endswith(b"\n") and bytes_scanned >= MAX_FILE_SCAN_BYTES:
                                    total_lines_capped = True
                        elif bytes_scanned >= MAX_FILE_SCAN_BYTES and not line_bytes.endswith(b"\n"):
                            total_lines_capped = True

                if partial_line and has_more_lines and next_start_line is None:
                    next_start_line = (end_line or start_line) + 1
                if total_lines >= start_line + max_lines and has_more_lines and next_start_line is None:
                    next_start_line = start_line + max_lines
                if has_more_lines:
                    truncated = True

                joined = "\n".join(selected_lines)
                slice_sha256 = hashlib.sha256(joined.encode("utf-8")).hexdigest()
                return {
                    "status": "ok",
                    "protocol_version": PROTOCOL_VERSION,
                    "op": "read",
                    "path": "/".join(parts),
                    "start_line": start_line,
                    "end_line": end_line,
                    "total_lines": total_lines,
                    "total_lines_capped": total_lines_capped,
                    "truncated": truncated,
                    "partial_line": partial_line,
                    "next_start_line": next_start_line,
                    "bytes": len(joined.encode("utf-8")),
                    "slice_sha256": slice_sha256,
                    "lines": selected_lines,
                }
            finally:
                os.close(file_fd)
        finally:
            os.close(dir_fd)
    finally:
        os.close(root_fd)


def handle_request(payload: Any, root: Path, *, config_path: Path | None = None) -> dict[str, Any]:
    """Validate and execute a single JSON request dict against root."""
    if not isinstance(payload, dict):
        raise HelperError("INVALID_REQUEST", "Request payload must be a JSON object.", exit_code=2)
    op = payload.get("op")
    if not isinstance(op, str):
        raise HelperError("INVALID_REQUEST", "Request must include string field 'op'.", exit_code=2)

    keys = set(payload.keys())
    if op == "status":
        if keys != {"op"}:
            raise HelperError("INVALID_ARGUMENT", "Unexpected fields for 'status' operation.")
        return _run_status(root, config_path=config_path)
    if op == "list":
        if not keys.issubset({"op", "subdir"}):
            raise HelperError("INVALID_ARGUMENT", "Unexpected fields for 'list' operation.")
        return _run_list(root, payload.get("subdir", ""))
    if op == "read":
        if not keys.issubset({"op", "path", "start_line", "max_lines"}) or "path" not in payload:
            raise HelperError("INVALID_ARGUMENT", "Invalid fields for 'read' operation.")
        return _run_read(root, payload["path"], payload.get("start_line"), payload.get("max_lines"))
    raise HelperError("UNSUPPORTED_OP", "Unsupported operation.")


def _emit_error(exc: HelperError) -> int:
    err_obj = {
        "status": "error",
        "protocol_version": PROTOCOL_VERSION,
        "code": exc.code,
        "message": exc.message,
    }
    print(json.dumps(err_obj))
    print(f"{COMPONENT}: {exc.code}: {exc.message}", file=sys.stderr)
    return exc.exit_code


def main(
    argv: list[str] | None = None,
    root: Path | None = None,
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    require_root_owner: bool = True,
) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        if args and args not in (["--check"], ["--status"]):
            raise HelperError("INVALID_CLI_ARGS", "Only no arguments, --check, or --status are permitted.", exit_code=2)
        active_config_path: Path | None = None
        if root is None:
            active_root = load_configured_root(config_path, require_root_owner=require_root_owner)
            active_config_path = config_path
        else:
            active_root = root
        if args in (["--check"], ["--status"]):
            result = _run_status(active_root, config_path=active_config_path)
            print(json.dumps(result))
            return 0
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw) > MAX_STDIN_BYTES:
            raise HelperError("STDIN_TOO_LARGE", f"Request exceeds {MAX_STDIN_BYTES} byte limit.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise HelperError("INVALID_JSON", "Request stdin is not valid UTF-8.", exit_code=2) from None
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            raise HelperError("INVALID_JSON", "Request stdin is not valid JSON.", exit_code=2) from None
        result = handle_request(payload, root=active_root, config_path=active_config_path)
        print(json.dumps(result))
        return 0
    except HelperError as exc:
        return _emit_error(exc)
    except OSError as exc:
        return _emit_error(HelperError("IO_ERROR", f"Unexpected OS error ({exc.errno})."))


if __name__ == "__main__":
    raise SystemExit(main())
