# ADR-001: Confused-Deputy Defense via Read-Only MCP Boundaries

- **Status:** Accepted (Reference Pattern)
- **Date:** 2026-12-27

## Context

Connecting AI agents directly to a read/write note or wiki API creates a **confused deputy** risk: untrusted text retrieved from a note, log, or web page can steer the agent into modifying, deleting, or poisoning persistent memory — or exfiltrating credentials held in the same environment.

Many self-hosted note servers (including Trilium ETAPI) do not issue granular read-only tokens. Relying purely on system prompts ("please do not edit notes") provides zero mechanical assurance.

## Decision

1. **Decouple ingestion from agent access.** A separate offline/scheduled sync job (`mcp_boundary/sync.py`) issues strictly `GET` requests, computes SHA-256 `content_hash` digests (catching silent edits where `dateModified` is unchanged), and atomically swaps a `0600` SQLite FTS5 file.
2. **Expose strictly read-only MCP tools.** `mcp_boundary/mcp_server.py` registers only `4` read-only tools over stdio JSON-RPC 2.0, rejects unknown arguments, strips environment secrets in `ssh_bridge.py`, and caps response byte counts with deterministic truncation footers.
3. **Contain filesystem helpers mechanically.** `ssh_forced_command/{ro,rw}_helper.py` validate paths strictly, traverse via `dir_fd` + `O_NOFOLLOW` to block symlink escapes, enforce file-size caps, and block common credential markers on writes.
4. **Prove guards are load-bearing.** `tests/test_mutation_guards.py` disables guards in memory to verify tests genuinely catch regressions.

## Consequences

- **Positive:** Zero agent-facing write/sync/delete surface; predictable context usage (`<500`-token Layer-1 bootstrap); zero third-party runtime dependencies; portable across local and remote SSH-bridged clients.
- **Negative / Residual Risk:** Eventual consistency (index reflects last sync, not live writes); if the upstream API token file is readable by the same OS user running the agent, a shell-capable agent can bypass the MCP layer entirely. OS UID separation and sandboxing (`bwrap --clearenv` / systemd credentials) remain mandatory for strong isolation.
