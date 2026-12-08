
from __future__ import annotations

from pathlib import Path
import pandas as pd


def load_and_evaluate(
    events_path: str | Path = "data/auth_events.csv",
    labels_path: str | Path = "data/auth_labels.csv",
) -> dict[str, object]:
    events = pd.read_csv(events_path)
    labels = pd.read_csv(labels_path)

    ts_utc = pd.to_datetime(events["timestamp_utc"], utc=True)
    ts_local = ts_utc.dt.tz_convert("Asia/Amman")
    events["hour_local"] = ts_local.dt.hour
    events["is_off_hours"] = (events["hour_local"] < 6) | (events["hour_local"] >= 21)

    failed_counts = (
        events[events["outcome"] == "FAILURE"]
        .groupby(["account", "source_ip"])["event_id"]
        .transform("count")
    )
    events["pred_attack"] = 0
    events.loc[
        (events["outcome"] == "FAILURE") & (failed_counts >= 5),
        "pred_attack",
    ] = 1

    merged = events.merge(labels, on="event_id", how="inner")

    tp = int(((merged["pred_attack"] == 1) & (merged["is_attack"] == 1)).sum())
    fp = int(((merged["pred_attack"] == 1) & (merged["is_attack"] == 0)).sum())
    fn = int(((merged["pred_attack"] == 0) & (merged["is_attack"] == 1)).sum())
    tn = int(((merged["pred_attack"] == 0) & (merged["is_attack"] == 0)).sum())

    return {
        "total_events": len(merged),
        "off_hours_events": int(merged["is_off_hours"].sum()),
        "true_positives_TP": tp,
        "false_positives_FP": fp,
        "false_negatives_FN": fn,
        "true_negatives_TN": tn,
    }


def main() -> None:
    res = load_and_evaluate()
    print("Total evaluated events:", res["total_events"])
    print("Off-hours events (Asia/Amman):", res["off_hours_events"])
    print("TP (caught attacks):", res["true_positives_TP"])
    print("FP (false alarms):", res["false_positives_FP"])
    print("FN (missed attacks):", res["false_negatives_FN"])
    print("TN (normal events):", res["true_negatives_TN"])


if __name__ == "__main__":
    main()
