# coldline

*A passive, listen-only boundary: read-only retrieval from local notes, with no write path back upstream.*

Pure Python stdlib (zero external runtime dependencies) reference implementation of a **read-only MCP boundary** for local knowledge bases, paired with **forced-command SSH workspace helpers** and reproducible containment tests.

Designed to prevent prompt-injection memory poisoning and accidental write blast radius when connecting local or cloud AI agents to personal/team notes.

## Trust Boundary

```text
  [Upstream Notes Server]          (ETAPI token kept OUTSIDE agent process)
            |
     GET-only sync.py              (SHA-256 content_hash diff, zero writes)
            v
  [Local SQLite FTS5 Index]        (0600, atomic rename, O_NOFOLLOW checks)
            |
   read-only mcp_server.py         (4 read-only stdio JSON-RPC 2.0 tools)
            v
     [AI Agent Harness]            (bounded output bytes, untrusted data)
```

## Components

| Path | Purpose |
| :--- | :--- |
| `mcp_boundary/sync.py` | Strictly GET-only upstream sync (reference adapter: Trilium ETAPI) with SHA-256 body-hash diffing and atomic DB publication |
| `mcp_boundary/index.py` | SQLite FTS5 index, read-only connection helper, symlink rejection, safe FTS query builder |
| `mcp_boundary/mcp_server.py` | Stdio JSON-RPC 2.0 MCP server exposing **4 read-only tools** (0 write/sync/delete tools), bounded response bytes, unknown-argument rejection |
| `mcp_boundary/ssh_bridge.py` | Credential-free SSH stdio wrapper stripping sensitive env vars before spawning remote MCP server |
| `mcp_boundary/migrate.py` | Schema migration utility preserving existing index state |
| `ssh_forced_command/{ro,rw}_helper.py` | Standalone forced-command SSH workspace helpers using `dir_fd` + `O_NOFOLLOW` descriptor walks and secret-marker write blocking |
| `examples/bootstrap/` | Compact Layer-1 bootstrap index (`<500` tokens) and reference docs loaded on demand |
| `scripts/generate_benchmarks.py` | Runs tests + synthetic FTS5 benchmarks and writes `BENCHMARKS.md` (`--check` for CI) |
| `scripts/opsec_check.py` | Fails CI if private hostnames, domains, IPs, emails, keys, or hashes appear in the tree |

## Quick Verification

Requires **Python 3.11+** (standard library only, zero external runtime dependencies).

```bash
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
python3 -B scripts/generate_benchmarks.py --check
python3 -B scripts/opsec_check.py
```

See [ADR-001-confused-deputy-read-only-mcp.md](ADR-001-confused-deputy-read-only-mcp.md) for the threat model and [BENCHMARKS.md](BENCHMARKS.md) for reproducible measurements.

## Known Limits

- **Application policy is not OS isolation.** Harness-level `read` deny rules do not stop `grep`, `glob`, or shell tools sharing the same Linux UID. Isolate agent harnesses from credential files with separate UIDs or container/sandbox boundaries.
- **Upstream token authority.** If the upstream notes API only issues read/write tokens (as Trilium ETAPI does), this package enforces GET-only behavior in code — it cannot downgrade server-side token permissions if the env file is leaked.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
