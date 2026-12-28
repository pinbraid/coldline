#!/usr/bin/env python3
"""Standalone forced-command write helper for restricted-workspace (/srv/drop/workspace).

Pure Python 3.11+ stdlib with zero external or repository dependencies.
Follows a minimal JSON-over-stdio component interface:
- CLI: no args (JSON request on stdin) or --check / --status (read-only health)
- Output: structured JSON on stdout; concise secret-free error lines on stderr
- Exit codes: 0 ok, 1 operational/policy/IO error, 2 CLI/JSON usage error
- Allowed write dirs: plans/, migrations/, drafts/, logs/ (create & append only)
- Blocked operator-only dirs: context/, manifests/, archive/
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any

COMPONENT = "ssh-forced-write-helper"
VERSION = "1.1.0"
PROTOCOL_VERSION = "ssh-forced-v1"
DEFAULT_CONFIG_PATH = Path("/etc/codec-workspace/root.conf")
CONFIG_ROOT_RE = re.compile(r"^/srv/drop/[a-z0-9]+$")
MAX_CONFIG_BYTES = 4096

ALLOWED_WRITE_DIRS = frozenset({"plans", "migrations", "drafts", "logs"})
BLOCKED_OPERATOR_DIRS = frozenset({"context", "manifests", "archive"})
ALL_KNOWN_DIRS = (
    "context",
    "manifests",
    "plans",
    "migrations",
    "drafts",
    "logs",
    "archive",
)
ALLOWED_SUFFIXES = frozenset({".md", ".txt", ".json", ".jsonl"})
EXCLUDED_FILES = frozenset({".env", "id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"})
EXCLUDED_SUFFIXES = frozenset(
    {".key", ".pem", ".p12", ".pfx", ".kdbx", ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm"}
)

MAX_STDIN_BYTES = 128 * 1024
MAX_FILE_BYTES = 64 * 1024
MAX_DEPTH = 8
FILE_MODE = 0o640

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:trilium_etapi_token|service_api_key|cloud_api_key)\b", re.IGNORECASE),
    re.compile(r"\bsk-bf-[A-Za-z0-9_-]+"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bPVEAPIToken=", re.IGNORECASE),
    re.compile(r"\bAuthorization\s*:\s*Bearer\s+\S+", re.IGNORECASE),
    re.compile(r"\betapi[_-]?token\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(
        r"\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{6,}",
        re.IGNORECASE,
    ),
)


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


def _validate_write_path(value: Any) -> list[str]:
    if not isinstance(value, str) or not value:
        raise HelperError("INVALID_PATH", "Path must be a non-empty string.")
    if value.startswith("/") or value.startswith("~") or "\\" in value or ":" in value:
        raise HelperError("INVALID_PATH", "Path must be relative under an allowed write directory.")
    if any((ord(ch) < 32) or ord(ch) == 127 for ch in value):
        raise HelperError("INVALID_PATH", "Path contains disallowed control characters.")
    parts = value.split("/")
    if any(
        not part or part in {".", ".."} or part.startswith(".") or "[url-holder]" in part.casefold()
        for part in parts
    ):
        raise HelperError("INVALID_PATH", "Path must not contain empty, dot, hidden, or placeholder segments.")
    if len(parts) < 2:
        raise HelperError("INVALID_PATH", "Path must include an allowed write directory and filename.")
    if len(parts) > MAX_DEPTH + 1:
        raise HelperError("INVALID_PATH", f"Path exceeds maximum depth ({MAX_DEPTH}).")
    top = parts[0]
    if top in BLOCKED_OPERATOR_DIRS:
        raise HelperError("OPERATOR_DIR_BLOCKED", f"Directory '{top}/' is operator-published and read-only.")
    if top not in ALLOWED_WRITE_DIRS:
        raise HelperError("PATH_FORBIDDEN", "Top-level directory is not allowlisted for writes.")
    leaf = parts[-1]
    if _is_excluded_name(leaf):
        raise HelperError("PATH_FORBIDDEN", "File name or extension is excluded.")
    if PurePosixPath(leaf).suffix.lower() not in ALLOWED_SUFFIXES:
        raise HelperError("PATH_FORBIDDEN", "File extension is not allowlisted.")
    return parts


def _validate_content(content: Any) -> bytes:
    if not isinstance(content, str):
        raise HelperError("INVALID_CONTENT", "Content must be a string.")
    normalized = content.replace("\r\n", "\n")
    if any((ord(ch) < 32 and ch not in "\n\t") or ord(ch) == 127 for ch in normalized):
        raise HelperError("INVALID_CONTENT", "Content contains disallowed control characters.")
    for pattern in SECRET_PATTERNS:
        if pattern.search(normalized):
            raise HelperError("SECRET_BLOCKED", "Content matched a blocked secret pattern.")
    try:
        data = normalized.encode("utf-8")
    except UnicodeEncodeError:
        raise HelperError("INVALID_CONTENT", "Content must be valid UTF-8 text.") from None
    if len(data) > MAX_FILE_BYTES:
        raise HelperError("CONTENT_TOO_LARGE", f"Content exceeds {MAX_FILE_BYTES} byte limit.")
    return data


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
            raise HelperError("NOT_FOUND", "Target directory does not exist.") from None
        raise HelperError("IO_ERROR", f"Unable to open target directory ({exc.errno}).") from None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError(errno.EIO, "Short write returned no progress.")
        offset += written


def _run_status(root: Path, config_path: Path | None = None) -> dict[str, Any]:
    root_fd = _open_root_fd(root)
    try:
        directories: dict[str, str] = {}
        for name in ALL_KNOWN_DIRS:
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
                policy = "writable" if name in ALLOWED_WRITE_DIRS else "operator_only"
                directories[name] = f"ok:{policy}"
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
        "allowed_write_dirs": sorted(ALLOWED_WRITE_DIRS),
        "blocked_operator_dirs": sorted(BLOCKED_OPERATOR_DIRS),
        "allowed_suffixes": sorted(ALLOWED_SUFFIXES),
        "limits": {
            "max_stdin_bytes": MAX_STDIN_BYTES,
            "max_file_bytes": MAX_FILE_BYTES,
            "max_depth": MAX_DEPTH,
        },
        "root_accessible": True,
        "directories": directories,
    }
    if config_path is not None:
        result["config_path"] = str(config_path)
    return result


def _run_write(root: Path, op: str, path_value: Any, content_value: Any) -> dict[str, Any]:
    parts = _validate_write_path(path_value)
    data = _validate_content(content_value)

    root_fd = _open_root_fd(root)
    try:
        dir_fd = _open_dir_chain(root_fd, parts[:-1])
        try:
            leaf = parts[-1]
            created_new = False
            flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if op == "create":
                flags |= os.O_CREAT | os.O_EXCL
            else:
                flags |= os.O_APPEND

            try:
                fd = os.open(leaf, flags, FILE_MODE, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise HelperError("SYMLINK_REJECTED", "Symlinks are not permitted.") from None
                if exc.errno == errno.EEXIST:
                    raise HelperError("FILE_EXISTS", "Target file already exists; overwrite is forbidden.") from None
                if exc.errno == errno.ENOENT:
                    raise HelperError("NOT_FOUND", "Target file does not exist for append.") from None
                if exc.errno == errno.ENXIO:
                    raise HelperError("NOT_REGULAR_FILE", "Target is not a regular file.") from None
                raise HelperError("IO_ERROR", f"Unable to open target file ({exc.errno}).") from None

            if op == "create":
                created_new = True
            completed = False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise HelperError("NOT_REGULAR_FILE", "Target must be a regular file.")
                if info.st_nlink != 1:
                    raise HelperError("HARDLINK_REJECTED", "Hard-linked files are not permitted.")
                if info.st_size + len(data) > MAX_FILE_BYTES:
                    raise HelperError("CONTENT_TOO_LARGE", f"Result would exceed {MAX_FILE_BYTES} byte limit.")
                if op == "create":
                    os.fchmod(fd, FILE_MODE)
                _write_all(fd, data)
                os.fsync(fd)
                if op == "create":
                    os.fsync(dir_fd)
                total_bytes = info.st_size + len(data)
                completed = True
            except HelperError:
                raise
            except OSError as exc:
                raise HelperError("IO_ERROR", f"Write failed ({exc.errno}).") from None
            finally:
                os.close(fd)
                if created_new and not completed:
                    try:
                        os.unlink(leaf, dir_fd=dir_fd)
                    except OSError:
                        pass

            return {
                "status": "ok",
                "protocol_version": PROTOCOL_VERSION,
                "op": op,
                "path": "/".join(parts),
                "bytes": len(data),
                "total_bytes": total_bytes,
                "written_sha256": hashlib.sha256(data).hexdigest(),
            }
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
    if op in ("create", "append"):
        if keys != {"op", "path", "content"}:
            raise HelperError("INVALID_ARGUMENT", f"Invalid fields for '{op}' operation.")
        return _run_write(root, op, payload["path"], payload["content"])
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
