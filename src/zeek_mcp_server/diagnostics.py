from __future__ import annotations

import json
import platform
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from .config import ZeekServerConfig

NORMAL_CONN_STATES = {"SF", "S1", "S2", "S3"}
FAILED_DNS_RCODE_NAMES = {"NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"}


class ZeekMCPError(RuntimeError):
    """Base class for operational errors surfaced to MCP clients."""


class ZeekFileNotFoundError(ZeekMCPError):
    """Raised when a required Zeek artifact is missing."""


@dataclass(frozen=True, slots=True)
class TimeWindow:
    start_ts: float
    end_ts: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "start": _isoformat(self.start_ts),
            "end": _isoformat(self.end_ts),
        }


def _isoformat(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat()


def _require_file(path: Path) -> None:
    if not path.exists():
        raise ZeekFileNotFoundError(f"Required file does not exist: {path}")
    if not path.is_file():
        raise ZeekFileNotFoundError(f"Required path is not a file: {path}")


def _label_for_value(value: Any, default: str = "(unknown)") -> str:
    if value is None:
        return default
    if isinstance(value, list):
        if not value:
            return default
        return ",".join(_label_for_value(item, default=default) for item in value)
    text = str(value).strip()
    return text if text else default


def _safe_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _top_list(counter: Counter[str], top_n: int) -> list[dict[str, Any]]:
    return [
        {"value": value, "count": count}
        for value, count in sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:top_n]
    ]


def _counter_dict(counter: Counter[str]) -> dict[str, int]:
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def _clamp_ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return numerator / denominator


def _tail_lines(path: Path, limit: int = 10) -> list[str]:
    with path.open("r", encoding="utf-8") as handle:
        lines = deque(handle, maxlen=limit)
    return [line.rstrip("\n") for line in lines]


def _parse_tail_lines(path: Path, limit: int = 10) -> list[Any]:
    parsed: list[Any] = []
    for line in _tail_lines(path, limit=limit):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed.append(json.loads(stripped))
        except json.JSONDecodeError:
            parsed.append({"raw": stripped})
    return parsed


def _json_line_records(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                yield payload


def _records_in_window(
    path: Path,
    window: TimeWindow,
) -> Iterator[dict[str, Any]]:
    for record in _json_line_records(path):
        ts = _safe_float(record.get("ts"))
        if ts is None:
            continue
        if window.start_ts <= ts < window.end_ts:
            yield record


def _coerce_minutes(minutes: int) -> int:
    if minutes <= 0:
        raise ValueError("minutes must be greater than 0")
    return minutes


def _coerce_top_n(top_n: int) -> int:
    if top_n <= 0:
        raise ValueError("top_n must be greater than 0")
    return top_n


def _window_for_minutes(minutes: int, now_ts: float | None) -> TimeWindow:
    bounded_minutes = _coerce_minutes(minutes)
    end_ts = time.time() if now_ts is None else now_ts
    start_ts = end_ts - (bounded_minutes * 60)
    return TimeWindow(start_ts=start_ts, end_ts=end_ts)


def _file_status(path: Path) -> dict[str, Any]:
    exists = path.exists()
    stat = path.stat() if exists else None
    return {
        "path": str(path),
        "exists": exists,
        "is_file": path.is_file() if exists else False,
        "size_bytes": stat.st_size if stat is not None else None,
        "modified_at": _isoformat(stat.st_mtime) if stat is not None else None,
    }


class ZeekDiagnosticsService:
    def __init__(self, config: ZeekServerConfig) -> None:
        self.config = config

    def _resolve_now_ts(self, now_ts: float | None) -> float | None:
        return self.config.now_ts_override if now_ts is None else now_ts

    def get_latest_summary(self) -> dict[str, Any]:
        _require_file(self.config.summary_path)
        with self.config.summary_path.open("r", encoding="utf-8") as handle:
            try:
                payload = json.load(handle)
            except json.JSONDecodeError as exc:
                raise ZeekMCPError(
                    f"Failed to parse latest summary JSON: {self.config.summary_path}"
                ) from exc
        if not isinstance(payload, dict):
            raise ZeekMCPError(
                f"Latest summary JSON must contain an object at the top level: {self.config.summary_path}"
            )
        return payload

    def get_conn_overview(
        self,
        minutes: int | None = None,
        top_n: int | None = None,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        minutes = self.config.default_minutes if minutes is None else minutes
        top_n = self.config.default_top_n if top_n is None else top_n
        _require_file(self.config.conn_log_path)
        window = _window_for_minutes(minutes, self._resolve_now_ts(now_ts))

        by_state: Counter[str] = Counter()
        by_service: Counter[str] = Counter()
        top_orig_h: Counter[str] = Counter()
        top_resp_h: Counter[str] = Counter()
        top_resp_p: Counter[str] = Counter()
        total = 0
        abnormal_total = 0

        for record in _records_in_window(self.config.conn_log_path, window):
            total += 1
            state = _label_for_value(record.get("conn_state"))
            service = _label_for_value(record.get("service"))
            by_state[state] += 1
            by_service[service] += 1
            top_orig_h[_label_for_value(record.get("id.orig_h"))] += 1
            top_resp_h[_label_for_value(record.get("id.resp_h"))] += 1
            top_resp_p[_label_for_value(record.get("id.resp_p"))] += 1
            if state not in NORMAL_CONN_STATES:
                abnormal_total += 1

        return {
            "window": window.as_dict(),
            "log_path": str(self.config.conn_log_path),
            "total": total,
            "by_state": _counter_dict(by_state),
            "by_service": _counter_dict(by_service),
            "top_orig_h": _top_list(top_orig_h, _coerce_top_n(top_n)),
            "top_resp_h": _top_list(top_resp_h, _coerce_top_n(top_n)),
            "top_resp_p": _top_list(top_resp_p, _coerce_top_n(top_n)),
            "abnormal_state_count": abnormal_total,
            "abnormal_state_ratio": _clamp_ratio(abnormal_total, total),
        }

    def get_dns_health(
        self,
        minutes: int | None = None,
        top_n: int | None = None,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        minutes = self.config.default_minutes if minutes is None else minutes
        top_n = self.config.default_top_n if top_n is None else top_n
        _require_file(self.config.dns_log_path)
        window = _window_for_minutes(minutes, self._resolve_now_ts(now_ts))

        rcode_name: Counter[str] = Counter()
        qtype_name: Counter[str] = Counter()
        top_queries: Counter[str] = Counter()
        top_answers: Counter[str] = Counter()
        top_orig_h: Counter[str] = Counter()
        total = 0
        unanswered = 0
        failed_like_total = 0
        ptr_nxdomain_count = 0

        for record in _records_in_window(self.config.dns_log_path, window):
            total += 1
            qtype = _label_for_value(record.get("qtype_name") or record.get("qtype"))
            rcode = _label_for_value(record.get("rcode_name") or record.get("rcode"))
            answers_value = record.get("answers") or []
            answers = answers_value if isinstance(answers_value, list) else [answers_value]
            has_answer = any(_label_for_value(answer, default="") for answer in answers)

            rcode_name[rcode] += 1
            qtype_name[qtype] += 1
            top_queries[_label_for_value(record.get("query"))] += 1
            top_orig_h[_label_for_value(record.get("id.orig_h"))] += 1
            for answer in answers:
                label = _label_for_value(answer, default="")
                if label:
                    top_answers[label] += 1

            if not has_answer:
                unanswered += 1

            is_failed_like = (not has_answer) or (rcode in FAILED_DNS_RCODE_NAMES)
            if is_failed_like:
                failed_like_total += 1

            if qtype.upper() == "PTR" and rcode.upper() == "NXDOMAIN":
                ptr_nxdomain_count += 1

        adjusted_failed_like_total = max(failed_like_total - ptr_nxdomain_count, 0)
        adjusted_denominator = max(total - ptr_nxdomain_count, 0)

        return {
            "window": window.as_dict(),
            "log_path": str(self.config.dns_log_path),
            "total": total,
            "rcode_name": _counter_dict(rcode_name),
            "qtype_name": _counter_dict(qtype_name),
            "top_queries": _top_list(top_queries, _coerce_top_n(top_n)),
            "top_answers": _top_list(top_answers, _coerce_top_n(top_n)),
            "top_orig_h": _top_list(top_orig_h, _coerce_top_n(top_n)),
            "unanswered": unanswered,
            "failed_like_total": failed_like_total,
            "failed_like_ratio": _clamp_ratio(failed_like_total, total),
            "ptr_nxdomain_count": ptr_nxdomain_count,
            "adjusted_failed_like_total": adjusted_failed_like_total,
            "adjusted_failed_like_ratio": _clamp_ratio(
                adjusted_failed_like_total,
                adjusted_denominator,
            ),
        }

    def get_weird_events(
        self,
        minutes: int | None = None,
        top_n: int | None = None,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        minutes = self.config.default_minutes if minutes is None else minutes
        top_n = self.config.default_top_n if top_n is None else top_n
        _require_file(self.config.weird_log_path)
        window = _window_for_minutes(minutes, self._resolve_now_ts(now_ts))

        by_name: Counter[str] = Counter()
        top_peer: Counter[str] = Counter()
        total = 0

        for record in _records_in_window(self.config.weird_log_path, window):
            total += 1
            by_name[_label_for_value(record.get("name"))] += 1
            top_peer[_label_for_value(record.get("peer"))] += 1

        return {
            "window": window.as_dict(),
            "log_path": str(self.config.weird_log_path),
            "total": total,
            "by_name": _counter_dict(by_name),
            "top_peer": _top_list(top_peer, _coerce_top_n(top_n)),
        }

    def get_notice_events(
        self,
        minutes: int | None = None,
        top_n: int | None = None,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        minutes = self.config.default_minutes if minutes is None else minutes
        top_n = self.config.default_top_n if top_n is None else top_n
        _require_file(self.config.notice_log_path)
        window = _window_for_minutes(minutes, self._resolve_now_ts(now_ts))

        by_note: Counter[str] = Counter()
        top_src: Counter[str] = Counter()
        top_dst: Counter[str] = Counter()
        total = 0

        for record in _records_in_window(self.config.notice_log_path, window):
            total += 1
            by_note[_label_for_value(record.get("note"))] += 1
            top_src[_label_for_value(record.get("src"))] += 1
            top_dst[_label_for_value(record.get("dst"))] += 1

        return {
            "window": window.as_dict(),
            "log_path": str(self.config.notice_log_path),
            "total": total,
            "by_note": _counter_dict(by_note),
            "top_src": _top_list(top_src, _coerce_top_n(top_n)),
            "top_dst": _top_list(top_dst, _coerce_top_n(top_n)),
        }

    def compare_recent_windows(
        self,
        window_minutes: int = 5,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        window_minutes = _coerce_minutes(window_minutes)
        resolved_now_ts = self._resolve_now_ts(now_ts)
        reference_ts = time.time() if resolved_now_ts is None else resolved_now_ts
        current = {
            "conn": self.get_conn_overview(window_minutes, self.config.default_top_n, now_ts=reference_ts),
            "dns": self.get_dns_health(window_minutes, self.config.default_top_n, now_ts=reference_ts),
            "weird": self.get_weird_events(window_minutes, self.config.default_top_n, now_ts=reference_ts),
            "notice": self.get_notice_events(window_minutes, self.config.default_top_n, now_ts=reference_ts),
        }
        previous_reference = reference_ts - (window_minutes * 60)
        previous = {
            "conn": self.get_conn_overview(window_minutes, self.config.default_top_n, now_ts=previous_reference),
            "dns": self.get_dns_health(window_minutes, self.config.default_top_n, now_ts=previous_reference),
            "weird": self.get_weird_events(window_minutes, self.config.default_top_n, now_ts=previous_reference),
            "notice": self.get_notice_events(window_minutes, self.config.default_top_n, now_ts=previous_reference),
        }

        return {
            "window_minutes": window_minutes,
            "current": current,
            "previous": previous,
            "delta": {
                "conn_total_change": current["conn"]["total"] - previous["conn"]["total"],
                "conn_abnormal_ratio_change": current["conn"]["abnormal_state_ratio"]
                - previous["conn"]["abnormal_state_ratio"],
                "dns_total_change": current["dns"]["total"] - previous["dns"]["total"],
                "dns_failed_like_ratio_change": current["dns"]["failed_like_ratio"]
                - previous["dns"]["failed_like_ratio"],
                "dns_adjusted_failed_like_ratio_change": current["dns"]["adjusted_failed_like_ratio"]
                - previous["dns"]["adjusted_failed_like_ratio"],
                "weird_total_change": current["weird"]["total"] - previous["weird"]["total"],
                "notice_total_change": current["notice"]["total"] - previous["notice"]["total"],
            },
        }

    def get_capture_health(self) -> dict[str, Any]:
        capture_loss_exists = self.config.capture_loss_log_path.exists()
        stats_exists = self.config.stats_log_path.exists()

        recent_capture_loss_lines = (
            _parse_tail_lines(self.config.capture_loss_log_path, limit=10)
            if capture_loss_exists and self.config.capture_loss_log_path.is_file()
            else []
        )
        recent_stats_lines = (
            _parse_tail_lines(self.config.stats_log_path, limit=10)
            if stats_exists and self.config.stats_log_path.is_file()
            else []
        )

        if not capture_loss_exists and not stats_exists:
            status = "unknown"
            reasons = ["capture_loss.log and stats.log are both missing"]
        elif recent_capture_loss_lines:
            status = "warning"
            reasons = ["capture_loss.log contains recent entries"]
        else:
            status = "ok"
            reasons = ["No recent capture loss entries were found in the available files"]

        return {
            "files_present": {
                "capture_loss.log": capture_loss_exists,
                "stats.log": stats_exists,
            },
            "recent_capture_loss_lines": recent_capture_loss_lines,
            "recent_stats_lines": recent_stats_lines,
            "monitoring_health_summary": {
                "status": status,
                "reasons": reasons,
            },
        }

    def explain_network_slowdown_context(
        self,
        lookback_minutes: int = 30,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        lookback_minutes = _coerce_minutes(lookback_minutes)
        resolved_now_ts = self._resolve_now_ts(now_ts)
        conn = self.get_conn_overview(lookback_minutes, self.config.default_top_n, now_ts=resolved_now_ts)
        dns = self.get_dns_health(lookback_minutes, self.config.default_top_n, now_ts=resolved_now_ts)
        weird = self.get_weird_events(lookback_minutes, self.config.default_top_n, now_ts=resolved_now_ts)
        notice = self.get_notice_events(lookback_minutes, self.config.default_top_n, now_ts=resolved_now_ts)

        notable_facts: list[str] = []
        if conn["abnormal_state_ratio"] >= 0.2:
            notable_facts.append(
                f"Connection abnormal-state ratio is {conn['abnormal_state_ratio']:.3f} over the selected window."
            )
        if dns["adjusted_failed_like_ratio"] >= 0.2:
            notable_facts.append(
                f"Adjusted DNS failed-like ratio is {dns['adjusted_failed_like_ratio']:.3f} after excluding PTR+NXDOMAIN."
            )
        if weird["total"] > 0:
            notable_facts.append(f"Weird events observed: {weird['total']}.")
        if notice["total"] > 0:
            notable_facts.append(f"Notice events observed: {notice['total']}.")
        if not notable_facts:
            notable_facts.append("No single dominant fault signal stands out from conn/dns/weird/notice summaries.")

        if dns["adjusted_failed_like_ratio"] >= 0.2:
            headline = "DNS failures look elevated in the selected window."
        elif conn["abnormal_state_ratio"] >= 0.2:
            headline = "Connection-state anomalies look elevated in the selected window."
        elif weird["total"] > 0 or notice["total"] > 0:
            headline = "Protocol anomalies or notices are present in the selected window."
        else:
            headline = "The selected window does not show a single clear fault signal."

        return {
            "lookback_minutes": lookback_minutes,
            "conn_overview": conn,
            "dns_health": dns,
            "weird_summary": weird,
            "notice_summary": notice,
            "headline": headline,
            "notable_facts": notable_facts,
            "caveats": [
                "This summary is fact-centered and does not read rotated historical logs.",
                "The server reads current spool files in a streaming manner and skips invalid JSON lines.",
            ],
        }

    def get_server_health(self) -> dict[str, Any]:
        tracked_files = {
            "summary_path": _file_status(self.config.summary_path),
            "conn_log_path": _file_status(self.config.conn_log_path),
            "dns_log_path": _file_status(self.config.dns_log_path),
            "weird_log_path": _file_status(self.config.weird_log_path),
            "notice_log_path": _file_status(self.config.notice_log_path),
            "capture_loss_log_path": _file_status(self.config.capture_loss_log_path),
            "stats_log_path": _file_status(self.config.stats_log_path),
        }
        existing_files = sum(1 for item in tracked_files.values() if item["exists"])
        health_state = "ok" if existing_files >= 5 else "degraded"
        return {
            "server_status": health_state,
            "python_version": platform.python_version(),
            "config": self.config.as_dict(),
            "tracked_files": tracked_files,
            "checked_at": _isoformat(time.time()),
        }
