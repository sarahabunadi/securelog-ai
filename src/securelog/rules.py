from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Iterable
import pandas as pd

from src.securelog.features import (
    build_account_window_features,
    build_source_window_features,
)


@dataclass
class Alert:
    account: str
    window: str
    detector: str
    score: float
    observed_features: dict[str, object]
    reasons: list[str]
    raw_score: float = field(default=0.0)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _format_window(w_start: object, w_end: object) -> str:
    s_ts = pd.Timestamp(w_start)
    e_ts = pd.Timestamp(w_end)
    return f"{s_ts.isoformat()} -> {e_ts.isoformat()}"


def detect_rule_alerts(records: Iterable[dict[str, object]]) -> list[Alert]:
    rec_list = list(records)
    if not rec_list:
        return []

    acc_df = build_account_window_features(rec_list)
    src_df = build_source_window_features(rec_list)

    # Map (window_start_iso, source_ip) -> spraying alert info
    spray_by_window_ip: dict[tuple[str, str], dict[str, object]] = {}
    for _, srow in src_df.iterrows():
        fail_c = int(srow["failure_count"])
        dist_accts = int(srow["distinct_accounts"])
        if fail_c >= 2 and dist_accts >= 2:
            w_key = str(pd.Timestamp(srow["window_start"]).isoformat())
            ip_key = str(srow["source_ip"])
            spray_by_window_ip[(w_key, ip_key)] = {
                "source_ip": ip_key,
                "source_failures": fail_c,
                "distinct_accounts": dist_accts,
            }

    # Quick lookup of source_ips per (account, window_start_iso) from raw records
    rec_df = pd.DataFrame(rec_list)
    rec_df["ts_utc"] = pd.to_datetime(rec_df["timestamp_utc"], utc=True)
    rec_df["w_start_iso"] = rec_df["ts_utc"].dt.floor("10min").apply(lambda t: t.isoformat())

    alerts: list[Alert] = []

    for _, row in acc_df.iterrows():
        acct = str(row["account"])
        w_start = row["window_start"]
        w_end = row["window_end"]
        w_iso = pd.Timestamp(w_start).isoformat()
        window_label = _format_window(w_start, w_end)

        ev_c = int(row["event_count"])
        fail_c = int(row["failure_count"])
        succ_c = int(row["success_count"])
        dist_src = int(row["distinct_sources"])
        dist_cty = int(row["distinct_countries"])
        off_c = int(row["off_hours_count"])

        reasons: list[str] = []
        raw_points = 0.0

        # Rule R-FAIL-BURST: repeated failures in one 10-minute window
        if fail_c >= 2:
            reasons.append(f"[R-FAIL-BURST] {fail_c} failed logins in 10m window (threshold >= 2)")
            raw_points += 2.0 + 0.5 * (fail_c - 2)

        # Rule R-FAIL-THEN-SUCCESS: successful login in a window that also had failures
        if fail_c >= 1 and succ_c >= 1:
            reasons.append(
                f"[R-FAIL-THEN-SUCCESS] {succ_c} success after {fail_c} failure(s) in same 10m window"
            )
            raw_points += 2.5

        # Rule R-OFF-HOURS: failed or mixed activity outside business hours (Asia/Amman)
        if off_c >= 1 and fail_c >= 1:
            reasons.append(f"[R-OFF-HOURS] {off_c} off-hours event(s) in Asia/Amman with failures")
            raw_points += 1.5

        # Rule R-SPRAY-SOURCE: account seen in a window where a source IP sprayed multiple accounts
        acct_ips = set(
            rec_df.loc[
                (rec_df["account"] == acct) & (rec_df["w_start_iso"] == w_iso),
                "source_ip",
            ].astype(str)
        )
        matched_sprays = [
            spray_by_window_ip[(w_iso, ip)]
            for ip in acct_ips
            if (w_iso, ip) in spray_by_window_ip
        ]
        if matched_sprays:
            best_spray = max(matched_sprays, key=lambda d: int(d["distinct_accounts"]))
            reasons.append(
                f"[R-SPRAY-SOURCE] Source {best_spray['source_ip']} hit {best_spray['distinct_accounts']} accounts "
                f"with {best_spray['source_failures']} failures"
            )
            raw_points += 2.0

        if reasons:
            # Higher score means higher analyst priority (descending sort)
            score = round(min(10.0, raw_points * 1.25), 2)
            observed = {
                "event_count": ev_c,
                "failure_count": fail_c,
                "success_count": succ_c,
                "distinct_sources": dist_src,
                "distinct_countries": dist_cty,
                "off_hours_count": off_c,
            }
            alerts.append(
                Alert(
                    account=acct,
                    window=window_label,
                    detector="rule-baseline-v1",
                    score=score,
                    observed_features=observed,
                    reasons=reasons,
                    raw_score=round(raw_points, 4),
                )
            )

    alerts.sort(key=lambda a: (-a.score, a.window, a.account))
    return alerts
