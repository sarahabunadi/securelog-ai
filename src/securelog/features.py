from __future__ import annotations

from typing import Iterable
import pandas as pd


def assign_ten_minute_windows(records: Iterable[dict[str, object]]) -> pd.DataFrame:
    df = pd.DataFrame(list(records))
    if df.empty:
        return pd.DataFrame(
            columns=[
                "event_id",
                "timestamp_utc",
                "account",
                "source_ip",
                "country",
                "outcome",
                "ts_utc",
                "ts_local",
                "is_off_hours",
                "window_start",
                "window_end",
            ]
        )

    df["ts_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)
    # Sort chronologically before window grouping and ordered pattern counting
    df = df.sort_values(by=["ts_utc", "event_id"], kind="mergesort").reset_index(drop=True)

    df["ts_local"] = df["ts_utc"].dt.tz_convert("Asia/Amman")
    local_hour = df["ts_local"].dt.hour
    df["is_off_hours"] = (local_hour < 6) | (local_hour >= 21)

    # Half-open [window_start, window_end): end is excluded so 10:10 starts the next window
    df["window_start"] = df["ts_utc"].dt.floor("10min")
    df["window_end"] = df["window_start"] + pd.Timedelta(minutes=10)
    return df


def build_account_window_features(records: Iterable[dict[str, object]]) -> pd.DataFrame:
    df = assign_ten_minute_windows(records)
    if df.empty:
        return pd.DataFrame(
            columns=[
                "account",
                "window_start",
                "window_end",
                "event_count",
                "failure_count",
                "success_count",
                "distinct_sources",
                "distinct_countries",
                "off_hours_count",
            ]
        )

    rows: list[dict[str, object]] = []
    for (account, w_start, w_end), grp in df.groupby(
        ["account", "window_start", "window_end"], sort=False
    ):
        source_set: set[str] = set(grp["source_ip"].astype(str))
        country_set: set[str] = set(grp["country"].astype(str))
        rows.append(
            {
                "account": account,
                "window_start": w_start,
                "window_end": w_end,
                "event_count": int(len(grp)),
                "failure_count": int((grp["outcome"] == "FAILURE").sum()),
                "success_count": int((grp["outcome"] == "SUCCESS").sum()),
                "distinct_sources": len(source_set),
                "distinct_countries": len(country_set),
                "off_hours_count": int(grp["is_off_hours"].sum()),
            }
        )

    return pd.DataFrame(rows).sort_values(by=["window_start", "account"], kind="mergesort").reset_index(drop=True)


def build_source_window_features(records: Iterable[dict[str, object]]) -> pd.DataFrame:
    """Per-source 10-minute window features to surface password-spraying patterns."""
    df = assign_ten_minute_windows(records)
    if df.empty:
        return pd.DataFrame(
            columns=[
                "source_ip",
                "window_start",
                "window_end",
                "event_count",
                "failure_count",
                "distinct_accounts",
                "distinct_countries",
                "off_hours_count",
            ]
        )

    rows: list[dict[str, object]] = []
    for (source_ip, w_start, w_end), grp in df.groupby(
        ["source_ip", "window_start", "window_end"], sort=False
    ):
        account_set: set[str] = set(grp["account"].astype(str))
        country_set: set[str] = set(grp["country"].astype(str))
        rows.append(
            {
                "source_ip": source_ip,
                "window_start": w_start,
                "window_end": w_end,
                "event_count": int(len(grp)),
                "failure_count": int((grp["outcome"] == "FAILURE").sum()),
                "distinct_accounts": len(account_set),
                "distinct_countries": len(country_set),
                "off_hours_count": int(grp["is_off_hours"].sum()),
            }
        )

    return pd.DataFrame(rows).sort_values(by=["window_start", "source_ip"], kind="mergesort").reset_index(drop=True)
