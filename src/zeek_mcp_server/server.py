from __future__ import annotations

from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from .config import ZeekServerConfig
from .diagnostics import ZeekDiagnosticsService


def create_server(
    config: ZeekServerConfig | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO",
    mount_path: str = "/",
    sse_path: str = "/sse",
    message_path: str = "/messages/",
    streamable_http_path: str = "/mcp",
    stateless_http: bool = False,
) -> FastMCP:
    server_config = config or ZeekServerConfig.from_env()
    service = ZeekDiagnosticsService(server_config)
    mcp = FastMCP(
        name="Zeek Network Diagnostics MCP Server",
        instructions=(
            "Use these tools to inspect recent Zeek JSON logs, compare short windows, "
            "and read the latest aggregated summary JSON."
        ),
        host=host,
        port=port,
        log_level=log_level,
        mount_path=mount_path,
        sse_path=sse_path,
        message_path=message_path,
        streamable_http_path=streamable_http_path,
        json_response=True,
        stateless_http=stateless_http,
    )

    @mcp.tool()
    def get_latest_summary() -> dict[str, Any]:
        """Read the latest Zeek summary JSON and return it as-is."""
        return service.get_latest_summary()

    @mcp.tool()
    def get_conn_overview(minutes: int = 5, top_n: int = 10) -> dict[str, Any]:
        """Summarize recent conn.log activity from the latest N minutes."""
        return service.get_conn_overview(minutes=minutes, top_n=top_n)

    @mcp.tool()
    def get_dns_health(minutes: int = 5, top_n: int = 10) -> dict[str, Any]:
        """Summarize recent dns.log activity from the latest N minutes."""
        return service.get_dns_health(minutes=minutes, top_n=top_n)

    @mcp.tool()
    def get_weird_events(minutes: int = 5, top_n: int = 10) -> dict[str, Any]:
        """Summarize recent weird.log events from the latest N minutes."""
        return service.get_weird_events(minutes=minutes, top_n=top_n)

    @mcp.tool()
    def get_notice_events(minutes: int = 5, top_n: int = 10) -> dict[str, Any]:
        """Summarize recent notice.log events from the latest N minutes."""
        return service.get_notice_events(minutes=minutes, top_n=top_n)

    @mcp.tool()
    def compare_recent_windows(window_minutes: int = 5) -> dict[str, Any]:
        """Compare the most recent window against the immediately previous window."""
        return service.compare_recent_windows(window_minutes=window_minutes)

    @mcp.tool()
    def get_capture_health() -> dict[str, Any]:
        """Return a lightweight monitoring-health view using capture_loss.log and stats.log."""
        return service.get_capture_health()

    @mcp.tool()
    def explain_network_slowdown_context(lookback_minutes: int = 30) -> dict[str, Any]:
        """Bundle recent conn/dns/weird/notice summaries into a fact-centered slowdown context."""
        return service.explain_network_slowdown_context(lookback_minutes=lookback_minutes)

    @mcp.resource("zeek://latest-summary")
    def latest_summary_resource() -> dict[str, Any]:
        """Return the latest Zeek summary JSON as a resource."""
        return service.get_latest_summary()

    @mcp.resource("zeek://config")
    def config_resource() -> dict[str, Any]:
        """Return the server configuration as a resource."""
        return server_config.as_dict()

    @mcp.resource("zeek://health")
    def health_resource() -> dict[str, Any]:
        """Return server and file health details as a resource."""
        return service.get_server_health()

    @mcp.prompt()
    def diagnose_recent_network_issue(question: str, lookback_minutes: int = 30) -> str:
        """Template prompt for diagnosing a recent network slowdown or outage."""
        return (
            "You are diagnosing a recent network issue using the Zeek Network Diagnostics MCP Server.\n"
            f"User question: {question}\n"
            f"Suggested lookback window: {lookback_minutes} minutes\n\n"
            "Recommended workflow:\n"
            "1. Call explain_network_slowdown_context for a quick fact-centered overview.\n"
            "2. If DNS looks suspicious, call get_dns_health with the same or narrower window.\n"
            "3. If connection failures look suspicious, call get_conn_overview and compare_recent_windows.\n"
            "4. If anomalies or policy events are present, call get_weird_events and get_notice_events.\n"
            "5. Use get_capture_health if data quality may be in doubt.\n"
            "6. Use get_latest_summary or zeek://latest-summary for broader environment context.\n\n"
            "Answer with observations first, clearly separate facts from inference, "
            "and mention missing data or monitoring gaps when relevant."
        )

    return mcp
