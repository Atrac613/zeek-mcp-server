from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


DEFAULT_SPOOL_DIR = Path("/var/log/zeek/current")
DEFAULT_SUMMARY_PATH = Path("/var/lib/zeek-mcp/latest-summary.json")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _env_float(name: str) -> float | None:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return None
    return float(raw)


@dataclass(frozen=True, slots=True)
class ZeekServerConfig:
    spool_dir: Path = DEFAULT_SPOOL_DIR
    summary_path: Path = DEFAULT_SUMMARY_PATH
    conn_log_path: Path = DEFAULT_SPOOL_DIR / "conn.log"
    dns_log_path: Path = DEFAULT_SPOOL_DIR / "dns.log"
    weird_log_path: Path = DEFAULT_SPOOL_DIR / "weird.log"
    notice_log_path: Path = DEFAULT_SPOOL_DIR / "notice.log"
    capture_loss_log_path: Path = DEFAULT_SPOOL_DIR / "capture_loss.log"
    stats_log_path: Path = DEFAULT_SPOOL_DIR / "stats.log"
    default_minutes: int = 5
    default_top_n: int = 10
    now_ts_override: float | None = None

    @classmethod
    def from_env(cls) -> "ZeekServerConfig":
        defaults = cls()
        spool_dir = Path(os.getenv("ZEEK_MCP_SPOOL_DIR", str(defaults.spool_dir))).expanduser()
        summary_path = Path(
            os.getenv("ZEEK_MCP_SUMMARY_PATH", str(defaults.summary_path))
        ).expanduser()
        return cls(
            spool_dir=spool_dir,
            summary_path=summary_path,
            conn_log_path=Path(
                os.getenv("ZEEK_MCP_CONN_LOG_PATH", str(spool_dir / "conn.log"))
            ).expanduser(),
            dns_log_path=Path(
                os.getenv("ZEEK_MCP_DNS_LOG_PATH", str(spool_dir / "dns.log"))
            ).expanduser(),
            weird_log_path=Path(
                os.getenv("ZEEK_MCP_WEIRD_LOG_PATH", str(spool_dir / "weird.log"))
            ).expanduser(),
            notice_log_path=Path(
                os.getenv("ZEEK_MCP_NOTICE_LOG_PATH", str(spool_dir / "notice.log"))
            ).expanduser(),
            capture_loss_log_path=Path(
                os.getenv(
                    "ZEEK_MCP_CAPTURE_LOSS_LOG_PATH",
                    str(spool_dir / "capture_loss.log"),
                )
            ).expanduser(),
            stats_log_path=Path(
                os.getenv("ZEEK_MCP_STATS_LOG_PATH", str(spool_dir / "stats.log"))
            ).expanduser(),
            default_minutes=_env_int("ZEEK_MCP_DEFAULT_MINUTES", defaults.default_minutes),
            default_top_n=_env_int("ZEEK_MCP_DEFAULT_TOP_N", defaults.default_top_n),
            now_ts_override=_env_float("ZEEK_MCP_NOW_TS"),
        )

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return {key: str(value) if isinstance(value, Path) else value for key, value in payload.items()}
