from __future__ import annotations

import argparse
import os

from .server import create_server


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def main() -> None:
    parser = argparse.ArgumentParser(description="Zeek Network Diagnostics MCP Server")
    parser.add_argument(
        "--transport",
        default=os.getenv("ZEEK_MCP_TRANSPORT", "stdio"),
        choices=["stdio", "sse", "streamable-http"],
        help="MCP transport to use. streamable-http is recommended for remote access.",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("ZEEK_MCP_HOST", "127.0.0.1"),
        help="Bind host for HTTP-based transports.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("ZEEK_MCP_PORT", "8000")),
        help="Bind port for HTTP-based transports.",
    )
    parser.add_argument(
        "--streamable-http-path",
        default=os.getenv("ZEEK_MCP_STREAMABLE_HTTP_PATH", "/mcp"),
        help="Path for streamable HTTP transport.",
    )
    parser.add_argument(
        "--mount-path",
        default=os.getenv("ZEEK_MCP_MOUNT_PATH", "/"),
        help="Mount path for SSE transport.",
    )
    parser.add_argument(
        "--sse-path",
        default=os.getenv("ZEEK_MCP_SSE_PATH", "/sse"),
        help="SSE endpoint path when using SSE transport.",
    )
    parser.add_argument(
        "--message-path",
        default=os.getenv("ZEEK_MCP_MESSAGE_PATH", "/messages/"),
        help="Message endpoint path when using SSE transport.",
    )
    parser.add_argument(
        "--stateless-http",
        action="store_true",
        default=_env_bool("ZEEK_MCP_STATELESS_HTTP", False),
        help="Enable stateless streamable HTTP mode.",
    )
    parser.add_argument(
        "--log-level",
        default=os.getenv("ZEEK_MCP_LOG_LEVEL", "INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Application log level.",
    )
    args = parser.parse_args()
    create_server(
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        mount_path=args.mount_path,
        sse_path=args.sse_path,
        message_path=args.message_path,
        streamable_http_path=args.streamable_http_path,
        stateless_http=args.stateless_http,
    ).run(transport=args.transport, mount_path=args.mount_path)


if __name__ == "__main__":
    main()
