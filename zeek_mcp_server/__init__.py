"""Zeek Network Diagnostics MCP Server."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import ZeekServerConfig
    from .diagnostics import ZeekDiagnosticsService, ZeekFileNotFoundError, ZeekMCPError

__all__ = [
    "ZeekDiagnosticsService",
    "ZeekFileNotFoundError",
    "ZeekMCPError",
    "ZeekServerConfig",
    "create_server",
]

__version__ = "0.1.0"


def create_server(*args: object, **kwargs: object):
    from .server import create_server as _create_server

    return _create_server(*args, **kwargs)
