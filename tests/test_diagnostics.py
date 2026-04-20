from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from zeek_mcp_server.config import ZeekServerConfig
from zeek_mcp_server.diagnostics import ZeekDiagnosticsService, ZeekFileNotFoundError


FIXTURE_ROOT = Path(__file__).parent / "fixtures"
FIXED_NOW_TS = 1_700_000_000.0


class DiagnosticsServiceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        spool_dir = FIXTURE_ROOT / "zeek_spool"
        summary_path = FIXTURE_ROOT / "zeek_summary" / "latest.json"
        self.service = ZeekDiagnosticsService(
            ZeekServerConfig(
                spool_dir=spool_dir,
                summary_path=summary_path,
                conn_log_path=spool_dir / "conn.log",
                dns_log_path=spool_dir / "dns.log",
                weird_log_path=spool_dir / "weird.log",
                notice_log_path=spool_dir / "notice.log",
                capture_loss_log_path=spool_dir / "capture_loss.log",
                stats_log_path=spool_dir / "stats.log",
                default_minutes=5,
                default_top_n=10,
            )
        )

    def test_get_latest_summary_reads_json(self) -> None:
        result = self.service.get_latest_summary()
        self.assertEqual(result["conn"]["total"], 1234)
        self.assertEqual(result["dns"]["total"], 456)

    def test_get_conn_overview_summarizes_recent_window(self) -> None:
        result = self.service.get_conn_overview(minutes=5, top_n=5, now_ts=FIXED_NOW_TS)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["by_state"], {"SF": 2, "S0": 1})
        self.assertEqual(result["by_service"], {"ssl": 2, "dns": 1})
        self.assertEqual(result["abnormal_state_count"], 1)
        self.assertAlmostEqual(result["abnormal_state_ratio"], 1 / 3)
        self.assertEqual(result["top_orig_h"][0], {"value": "10.0.0.1", "count": 2})

    def test_get_dns_health_excludes_ptr_nxdomain_from_adjusted_ratio(self) -> None:
        result = self.service.get_dns_health(minutes=5, top_n=5, now_ts=FIXED_NOW_TS)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["rcode_name"], {"NOERROR": 1, "NXDOMAIN": 1, "SERVFAIL": 1})
        self.assertEqual(result["unanswered"], 2)
        self.assertEqual(result["failed_like_total"], 2)
        self.assertAlmostEqual(result["failed_like_ratio"], 2 / 3)
        self.assertEqual(result["ptr_nxdomain_count"], 1)
        self.assertEqual(result["adjusted_failed_like_total"], 1)
        self.assertAlmostEqual(result["adjusted_failed_like_ratio"], 1 / 2)

    def test_compare_recent_windows_returns_expected_deltas(self) -> None:
        result = self.service.compare_recent_windows(window_minutes=5, now_ts=FIXED_NOW_TS)
        self.assertEqual(result["current"]["conn"]["total"], 3)
        self.assertEqual(result["previous"]["conn"]["total"], 2)
        self.assertEqual(result["delta"]["conn_total_change"], 1)
        self.assertAlmostEqual(result["delta"]["conn_abnormal_ratio_change"], 1 / 3)
        self.assertEqual(result["delta"]["dns_total_change"], 1)
        self.assertAlmostEqual(result["delta"]["dns_adjusted_failed_like_ratio_change"], 0.0)

    def test_capture_health_tolerates_optional_files(self) -> None:
        result = self.service.get_capture_health()
        self.assertTrue(result["files_present"]["capture_loss.log"])
        self.assertTrue(result["files_present"]["stats.log"])
        self.assertEqual(result["monitoring_health_summary"]["status"], "warning")

    def test_explain_network_slowdown_context_returns_fact_centered_json(self) -> None:
        result = self.service.explain_network_slowdown_context(lookback_minutes=5, now_ts=FIXED_NOW_TS)
        self.assertIn("conn_overview", result)
        self.assertIn("dns_health", result)
        self.assertGreaterEqual(len(result["notable_facts"]), 1)

    def test_missing_required_file_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_root = Path(temp_dir)
            service = ZeekDiagnosticsService(
                ZeekServerConfig(
                    spool_dir=temp_root,
                    summary_path=temp_root / "latest.json",
                    conn_log_path=temp_root / "conn.log",
                    dns_log_path=temp_root / "dns.log",
                    weird_log_path=temp_root / "weird.log",
                    notice_log_path=temp_root / "notice.log",
                    capture_loss_log_path=temp_root / "capture_loss.log",
                    stats_log_path=temp_root / "stats.log",
                )
            )
            with self.assertRaises(ZeekFileNotFoundError):
                service.get_latest_summary()


if __name__ == "__main__":
    unittest.main()
