# Deployment Context Snapshot (Example Full Reference)

This file illustrates the size and content of a typical monolithic context file loaded at session start. In production deployments, keep it loaded on demand rather than injecting it into every turn.

## Service Topology
- **Sync worker (`notes-sync`):** Scheduled offline job running under a dedicated service account. Fetches upstream note bodies over HTTPS using `GET`-only requests, computes SHA-256 body digests to catch edits where modified timestamps stay unchanged, and publishes an updated SQLite FTS5 file via temp-file write + atomic rename (`0600`).
- **Query server (`mcp-notes`):** Stdio JSON-RPC 2.0 process launched by the agent harness. Opens the SQLite file in read-only URI mode (`?mode=ro`), enforces symlink checks prior to open, validates argument schemas strictly, and truncates oversized note slices with explicit continuation markers.
- **SSH bridge (`ssh-bridge`):** Optional wrapper for remote clients. Strips ambient environment tokens before spawning `ssh`, pins strict host-key checking against a dedicated `known_hosts` file, and relays stdin/stdout without allocating a PTY.
- **Workspace helper (`ro-helper` / `rw-helper`):** Standalone forced-command target restricting file operations to a configured root directory using `dir_fd` + `O_NOFOLLOW` descriptor walks, extension allowlists, byte caps, and write-time secret-marker checks.

## Operational Constraints
- **Credential boundary:** Upstream API tokens live outside the agent process and outside the workspace root. App-level harness deny rules are defense-in-depth, not OS isolation.
- **Consistency model:** Queries reflect the last completed sync snapshot, not in-flight upstream writes. Check status metadata (`last_success_utc`) before answering freshness-sensitive questions.
- **Failure modes:** Sync failures leave the previous valid database intact; oversized responses truncate deterministically; invalid FTS syntax falls back to safe token quoting or explicit error codes.
- **Dependency footprint:** Python 3.11+ standard library only (`sqlite3`, `json`, `urllib`, `hashlib`, `os`, `pathlib`, `re`). Zero third-party runtime packages.
