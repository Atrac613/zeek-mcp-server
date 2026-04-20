from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import httpx

try:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.client.stdio import StdioServerParameters, stdio_client
except ImportError:  # pragma: no cover - optional until dependencies are installed
    ClientSession = None
    streamable_http_client = None
    StdioServerParameters = None
    stdio_client = None

from zeek_mcp_server.config import ZeekServerConfig
from zeek_mcp_server.server import create_server


FIXTURE_ROOT = Path(__file__).parent / "fixtures"


@unittest.skipUnless(ClientSession is not None, "mcp dependency is not installed")
class MCPServerSmokeTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.original_env = dict(os.environ)
        spool = FIXTURE_ROOT / "zeek_spool"
        summary = FIXTURE_ROOT / "zeek_summary" / "latest.json"
        os.environ.pop("__PYVENV_LAUNCHER__", None)
        os.environ.update(
            {
                "ZEEK_MCP_SPOOL_DIR": str(spool),
                "ZEEK_MCP_SUMMARY_PATH": str(summary),
                "ZEEK_MCP_CONN_LOG_PATH": str(spool / "conn.log"),
                "ZEEK_MCP_DNS_LOG_PATH": str(spool / "dns.log"),
                "ZEEK_MCP_WEIRD_LOG_PATH": str(spool / "weird.log"),
                "ZEEK_MCP_NOTICE_LOG_PATH": str(spool / "notice.log"),
                "ZEEK_MCP_CAPTURE_LOSS_LOG_PATH": str(spool / "capture_loss.log"),
                "ZEEK_MCP_STATS_LOG_PATH": str(spool / "stats.log"),
                "ZEEK_MCP_NOW_TS": "1700000000",
            }
        )
        existing_pythonpath = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = (
            f"{SRC_ROOT}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else str(SRC_ROOT)
        )

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self.original_env)

    def _fixture_config(self) -> ZeekServerConfig:
        spool = FIXTURE_ROOT / "zeek_spool"
        summary = FIXTURE_ROOT / "zeek_summary" / "latest.json"
        return ZeekServerConfig(
            spool_dir=spool,
            summary_path=summary,
            conn_log_path=spool / "conn.log",
            dns_log_path=spool / "dns.log",
            weird_log_path=spool / "weird.log",
            notice_log_path=spool / "notice.log",
            capture_loss_log_path=spool / "capture_loss.log",
            stats_log_path=spool / "stats.log",
            now_ts_override=1_700_000_000.0,
        )

    async def test_stdio_server_exposes_tools_resources_and_prompt(self) -> None:
        server = StdioServerParameters(
            command=sys.executable,
            args=["-m", "zeek_mcp_server"],
            cwd=str(ROOT),
            env=dict(os.environ),
        )
        async with stdio_client(server) as (read, write):
            async with ClientSession(read, write) as session:
                init_result = await session.initialize()
                tools = await session.list_tools()
                resources = await session.list_resources()
                prompts = await session.list_prompts()
                latest = await session.call_tool("get_latest_summary")
                conn = await session.call_tool(
                    "get_conn_overview",
                    {"minutes": 5, "top_n": 3},
                )
                dns = await session.call_tool(
                    "get_dns_health",
                    {"minutes": 5, "top_n": 3},
                )
                compare = await session.call_tool(
                    "compare_recent_windows",
                    {"window_minutes": 5},
                )
                health = await session.read_resource("zeek://health")
                prompt = await session.get_prompt(
                    "diagnose_recent_network_issue",
                    {"question": "Why was the network slow?", "lookback_minutes": "30"},
                )

        self.assertEqual(init_result.serverInfo.name, "Zeek Network Diagnostics MCP Server")
        self.assertEqual(len(tools.tools), 8)
        self.assertEqual(len(resources.resources), 3)
        self.assertEqual(len(prompts.prompts), 1)
        self.assertFalse(latest.isError)
        self.assertEqual(latest.structuredContent["conn"]["total"], 1234)
        self.assertEqual(conn.structuredContent["total"], 3)
        self.assertEqual(dns.structuredContent["adjusted_failed_like_total"], 1)
        self.assertEqual(compare.structuredContent["delta"]["conn_total_change"], 1)
        self.assertEqual(len(health.contents), 1)
        self.assertEqual(len(prompt.messages), 1)

    async def test_streamable_http_app_exposes_tools_and_resources(self) -> None:
        server = create_server(
            config=self._fixture_config(),
            host="127.0.0.1",
            port=18080,
            streamable_http_path="/mcp",
        )
        app = server.streamable_http_app()

        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:18080",
            ) as http_client:
                async with streamable_http_client(
                    "http://127.0.0.1:18080/mcp",
                    http_client=http_client,
                ) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        init_result = await session.initialize()
                        tools = await session.list_tools()
                        conn = await session.call_tool(
                            "get_conn_overview",
                            {"minutes": 5, "top_n": 3},
                        )
                        health = await session.read_resource("zeek://health")

        self.assertEqual(init_result.serverInfo.name, "Zeek Network Diagnostics MCP Server")
        self.assertEqual(len(tools.tools), 8)
        self.assertEqual(conn.structuredContent["total"], 3)
        self.assertEqual(len(health.contents), 1)

    def test_create_server_accepts_http_runtime_settings(self) -> None:
        server = create_server(
            config=self._fixture_config(),
            host="0.0.0.0",
            port=8080,
            streamable_http_path="/diagnostics/mcp",
            stateless_http=True,
            log_level="DEBUG",
        )

        self.assertEqual(server.settings.host, "0.0.0.0")
        self.assertEqual(server.settings.port, 8080)
        self.assertEqual(server.settings.streamable_http_path, "/diagnostics/mcp")
        self.assertTrue(server.settings.stateless_http)
        self.assertEqual(server.settings.log_level, "DEBUG")


if __name__ == "__main__":
    unittest.main()
