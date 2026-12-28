"""Standalone read-only Trilium sync, FTS5 index, MCP, SSH bridge, and migration package."""

from __future__ import annotations

__version__ = "1.0.0"
PROTOCOL_VERSION = "mcp-boundary-v1"
SCHEMA_VERSION = 2

__all__ = ["__version__", "PROTOCOL_VERSION", "SCHEMA_VERSION"]
