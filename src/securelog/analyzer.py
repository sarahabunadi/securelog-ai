from __future__ import annotations

from pathlib import Path
import pandas as pd
from sklearn.ensemble import IsolationForest


def analyze_logs(csv_path: str | Path = "data/synthetic_auth_logs.csv") -> dict[str, object]:
    df = pd.read_csv(csv_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    # 1. Rule-based: Brute Force (many failures on same user & IP)
    failures = df[df["status"] == "FAILURE"]
    bf_counts = (
        failures[failures["reason"] == "INVALID_PASSWORD"]
        .groupby(["ip", "user"])
        .size()
        .reset_index(name="failed_attempts")
    )
    brute_force_suspects = bf_counts[bf_counts["failed_attempts"] >= 10]

    # 2. Rule-based: Credential Stuffing (single IP hitting multiple users with failures)
    cs_counts = (
        failures[failures["reason"] == "INVALID_CREDENTIALS"]
        .groupby("ip")["user"]
        .nunique()
        .reset_index(name="targeted_users")
    )
    stuffing_suspects = cs_counts[cs_counts["targeted_users"] >= 3]

    # 3. ML Anomaly Detection: Isolation Forest per IP behavior
    ip_features = (
        df.groupby("ip")
        .agg(
            total_events=("status", "count"),
            failure_rate=("status", lambda s: (s == "FAILURE").mean()),
            unique_users=("user", "nunique"),
        )
        .reset_index()
    )
    if len(ip_features) >= 3:
        model = IsolationForest(contamination=0.25, random_state=42)
        preds = model.fit_predict(ip_features[["total_events", "failure_rate", "unique_users"]])
        ip_features["anomaly"] = preds == -1
    else:
        ip_features["anomaly"] = False

    return {
        "total_records": len(df),
        "brute_force_pairs": len(brute_force_suspects),
        "credential_stuffing_ips": len(stuffing_suspects),
        "anomalous_ips": ip_features[ip_features["anomaly"]]["ip"].tolist(),
    }


def main() -> None:
    summary = analyze_logs()
    print("Total records:", summary["total_records"])
    print("Brute force (IP, user) pairs:", summary["brute_force_pairs"])
    print("Credential stuffing IPs:", summary["credential_stuffing_ips"])
    print("Anomalous IPs (Isolation Forest):", summary["anomalous_ips"])


if __name__ == "__main__":
    main()