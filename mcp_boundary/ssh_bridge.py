#!/usr/bin/env python3
"""Credential-free strict-SSH stdio MCP bridge for mcp_boundary notes clients (remote MCP clients)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import time
from typing import Any

from .index import PROTOCOL_VERSION, TriliumIndexError, check_no_symlinks

COMPONENT = "mcp-boundary-ssh-bridge"
VERSION = "1.0.0"
MAX_FRAME_BYTES = 128 * 1024
DEFAULT_TIMEOUT = 30
STRIPPED_ENV_KEYS = ("TRILIUM_ETAPI_TOKEN", "SERVICE_API_KEY", "CLOUD_API_KEY")


class BridgeError(Exception):
    """Explicit, secret-free SSH bridge error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def sanitized_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in STRIPPED_ENV_KEYS:
        env.pop(key, None)
    return env


def load_bridge_config(path: Path) -> dict[str, str]:
    """Load a private (0600, non-symlink) key=value bridge config; never accepts secrets."""
    try:
        check_no_symlinks(path)
    except TriliumIndexError as exc:
        raise BridgeError("CONFIG_SYMLINK", exc.message) from None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise BridgeError("CONFIG_UNAVAILABLE", f"Unable to open bridge config ({exc.errno}).") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise BridgeError("CONFIG_INVALID", "Bridge config must be a regular single-link file.")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise BridgeError("CONFIG_PERMISSIONS", "Bridge config must be chmod 600.")
        raw = os.read(fd, 16384 + 1)
        if len(raw) > 16384:
            raise BridgeError("CONFIG_INVALID", "Bridge config exceeds 16 KiB limit.")
    finally:
        os.close(fd)

    allowed_keys = {"host", "key", "known_hosts", "remote_command", "connect_timeout"}
    values: dict[str, str] = {}
    for raw_line in raw.decode("utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise BridgeError("CONFIG_INVALID", "Malformed bridge config line.")
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k not in allowed_keys:
            raise BridgeError("CONFIG_INVALID", f"Unsupported bridge config key: {k!r}.")
        if not v:
            raise BridgeError("CONFIG_INVALID", f"Empty bridge config value for {k!r}.")
        values[k] = v
    return values


def build_ssh_command(
    *,
    host: str,
    key_path: Path,
    known_hosts_path: Path,
    connect_timeout: int = 10,
    remote_command: str | None = None,
) -> list[str]:
    """Build strict, non-agent, host-key-pinned SSH command."""
    if not host or host.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise BridgeError("INVALID_HOST", "Invalid SSH target host.")
    if isinstance(connect_timeout, bool) or not isinstance(connect_timeout, int) or not (1 <= connect_timeout <= 60):
        raise BridgeError("INVALID_TIMEOUT", "connect_timeout must be between 1 and 60 seconds.")
    cmd = [
        "/usr/bin/ssh",
        "-F", "/dev/null",
        "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts_path}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", "ForwardAgent=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-i", str(key_path),
        "--",
        host,
    ]
    if remote_command is not None:
        cmd.append(remote_command)
    return cmd


def _read_bounded_line(fd: int, timeout: float, max_bytes: int) -> bytes:
    deadline = time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    buf = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BridgeError("TIMEOUT", "Timed out waiting for bridge response.")
            events = sel.select(timeout=remaining)
            if not events:
                raise BridgeError("TIMEOUT", "Timed out waiting for bridge response.")
            chunk = os.read(fd, 1)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise BridgeError("FRAME_TOO_LARGE", f"Bridge response exceeded {max_bytes} byte limit.")
            if chunk == b"\n":
                break
    finally:
        sel.close()
    return bytes(buf)


def run_check(command: list[str], *, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Run credential-free MCP initialize + ping probe through the configured transport."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=sanitized_env(),
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": COMPONENT, "version": VERSION}},
        }
        proc.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
        proc.stdin.flush()
        init_raw = _read_bounded_line(proc.stdout.fileno(), timeout, MAX_FRAME_BYTES)
        if not init_raw:
            raise BridgeError("BRIDGE_CLOSED", "Remote MCP server closed before initialize reply.")
        init_resp = json.loads(init_raw.decode("utf-8"))
        if init_resp.get("id") != 1 or "result" not in init_resp:
            raise BridgeError("HANDSHAKE_FAILED", "Remote MCP initialize failed.")

        ping_req = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        proc.stdin.write((json.dumps(ping_req) + "\n").encode("utf-8"))
        proc.stdin.flush()
        ping_raw = _read_bounded_line(proc.stdout.fileno(), timeout, MAX_FRAME_BYTES)
        if not ping_raw:
            raise BridgeError("BRIDGE_CLOSED", "Remote MCP server closed before ping reply.")
        ping_resp = json.loads(ping_raw.decode("utf-8"))
        if ping_resp.get("id") != 2 or "result" not in ping_resp:
            raise BridgeError("PING_FAILED", "Remote MCP ping failed.")

        return {
            "status": "ok",
            "component": COMPONENT,
            "version": VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "mcp_protocol_version": init_resp["result"].get("protocolVersion"),
            "server_info": init_resp["result"].get("serverInfo"),
        }
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BridgeError("MALFORMED_RESPONSE", "Remote MCP server returned invalid JSON.") from None
    except OSError as exc:
        raise BridgeError("TRANSPORT_ERROR", f"Bridge transport failed ({exc.errno}).") from None
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def run_proxy(command: list[str], *, timeout: int = DEFAULT_TIMEOUT) -> int:
    """Line-framed bounded stdio MCP proxy over the configured transport."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=sanitized_env(),
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for raw_line in sys.stdin.buffer:
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_FRAME_BYTES:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request frame too large."}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            try:
                msg = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error."}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            is_notification = (
                isinstance(msg, dict)
                and ("id" not in msg or str(msg.get("method", "")).startswith("notifications/"))
            )
            proc.stdin.write(raw_line if raw_line.endswith(b"\n") else raw_line + b"\n")
            proc.stdin.flush()
            if is_notification:
                continue
            resp = _read_bounded_line(proc.stdout.fileno(), timeout, MAX_FRAME_BYTES)
            if not resp:
                raise BridgeError("BRIDGE_CLOSED", "Remote MCP server closed unexpectedly.")
            sys.stdout.buffer.write(resp if resp.endswith(b"\n") else resp + b"\n")
            sys.stdout.buffer.flush()
        return 0
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Optional chmod-600 bridge config file.")
    parser.add_argument("--host", help="SSH target user@host.")
    parser.add_argument("--key", type=Path, help="Dedicated ED25519 identity file.")
    parser.add_argument("--known-hosts", type=Path, help="Pinned known_hosts file.")
    parser.add_argument("--connect-timeout", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--remote-command", help="Optional forced-command argument (ignored by authorized_keys command=).")
    parser.add_argument("--check", action="store_true", help="Run initialize + ping health check JSON.")
    parser.add_argument("--status", action="store_true", help="Alias for --check.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_bridge_config(args.config) if args.config else {}
        host = args.host or cfg.get("host") or ""
        key_val = args.key or (Path(cfg["key"]).expanduser() if "key" in cfg else None)
        kh_val = args.known_hosts or (Path(cfg["known_hosts"]).expanduser() if "known_hosts" in cfg else None)
        if not host or key_val is None or kh_val is None:
            raise BridgeError("CONFIG_MISSING", "Provide --host, --key, and --known-hosts (or --config).")
        ct = int(cfg.get("connect_timeout", str(args.connect_timeout)))
        rcmd = args.remote_command if args.remote_command is not None else cfg.get("remote_command")
        cmd = build_ssh_command(
            host=host,
            key_path=key_val,
            known_hosts_path=kh_val,
            connect_timeout=ct,
            remote_command=rcmd,
        )
        if args.check or args.status:
            result = run_check(cmd, timeout=args.timeout)
            print(json.dumps(result, indent=2))
            return 0
        return run_proxy(cmd, timeout=args.timeout)
    except (BridgeError, ValueError) as exc:
        code = exc.code if isinstance(exc, BridgeError) else "INVALID_ARGUMENT"
        msg = exc.message if isinstance(exc, BridgeError) else str(exc)
        print(json.dumps({"status": "error", "component": COMPONENT, "code": code, "message": msg}))
        print(f"{COMPONENT}: {code}: {msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
