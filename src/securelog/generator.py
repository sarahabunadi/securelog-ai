from __future__ import annotations

from pathlib import Path
import numpy as np
import pandas as pd


def generate_synthetic_logs(days: int = 14, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    users = ["alice", "bob", "charlie", "diana", "eve", "frank"]
    normal_ips = [
        "10.0.1.12",
        "10.0.1.25",
        "10.0.2.8",
        "10.0.2.19",
        "192.168.1.40",
    ]
    attacker_ips = ["185.220.101.4", "91.240.118.172", "45.155.205.233"]

    start_ts = pd.Timestamp("2026-11-01 00:00:00")
    total_minutes = days * 24 * 60
    rows: list[dict[str, object]] = []

    for day in range(days):
        day_start = start_ts + pd.Timedelta(days=day)
        # Normal business-hour logins
        normal_count = int(rng.integers(35, 65))
        for _ in range(normal_count):
            hour = int(rng.choice(np.arange(7, 22)))
            minute = int(rng.integers(0, 60))
            ts = day_start + pd.Timedelta(hours=hour, minutes=minute)
            rows.append(
                {
                    "timestamp": ts.isoformat(),
                    "user": str(rng.choice(users)),
                    "ip": str(rng.choice(normal_ips)),
                    "status": "SUCCESS" if rng.random() > 0.08 else "FAILURE",
                    "reason": "OK" if rng.random() > 0.08 else "INVALID_PASSWORD",
                    "scenario": "normal",
                }
            )

        # Brute Force burst on a single user from one attacker IP
        bf_ip = str(rng.choice(attacker_ips))
        bf_user = str(rng.choice(users))
        bf_base = day_start + pd.Timedelta(hours=int(rng.integers(0, 6)), minutes=15)
        for i in range(18):
            ts = bf_base + pd.Timedelta(seconds=i * 8)
            rows.append(
                {
                    "timestamp": ts.isoformat(),
                    "user": bf_user,
                    "ip": bf_ip,
                    "status": "FAILURE",
                    "reason": "INVALID_PASSWORD",
                    "scenario": "brute_force",
                }
            )

        # Credential Stuffing across multiple users from one attacker IP
        cs_ip = str(rng.choice(attacker_ips))
        cs_base = day_start + pd.Timedelta(hours=int(rng.integers(14, 20)), minutes=10)
        for idx, target_user in enumerate(users):
            for attempt in range(2):
                ts = cs_base + pd.Timedelta(seconds=idx * 12 + attempt * 3)
                rows.append(
                    {
                        "timestamp": ts.isoformat(),
                        "user": target_user,
                        "ip": cs_ip,
                        "status": "FAILURE",
                        "reason": "INVALID_CREDENTIALS",
                        "scenario": "credential_stuffing",
                    }
                )

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S")
    return df


def main() -> None:
    output_dir = Path("data")
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "synthetic_auth_logs.csv"
    df = generate_synthetic_logs(days=14, seed=42)
    df.to_csv(output_path, index=False)
    print(f"Generated {len(df)} records at {output_path}")


if __name__ == "__main__":
    main()