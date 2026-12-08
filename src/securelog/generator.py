from __future__ import annotations

from pathlib import Path
import numpy as np
import pandas as pd


def generate_experiment_data(days: int = 14, seed: int = 42) -> tuple[pd.DataFrame, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    accounts = [f"user_{i:02d}" for i in range(1, 51)]
    normal_ips = [f"192.0.2.{i}" for i in range(10, 35)]
    attacker_ips = ["198.51.100.10", "203.0.113.25", "198.51.100.77"]
    countries = ["JO", "DE", "US", "GB", "AE"]

    start_ts = pd.Timestamp("2026-11-01T00:00:00Z")
    event_rows: list[dict[str, object]] = []
    label_rows: list[dict[str, object]] = []
    counter = 1

    def add_event(
        ts: pd.Timestamp,
        account: str,
        source_ip: str,
        country: str,
        outcome: str,
        scenario: str,
        is_attack: int,
    ) -> None:
        nonlocal counter
        event_id = f"evt_{counter:05d}"
        counter += 1
        event_rows.append(
            {
                "event_id": event_id,
                "timestamp_utc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "account": account,
                "source_ip": source_ip,
                "country": country,
                "outcome": outcome,
            }
        )
        label_rows.append(
            {
                "event_id": event_id,
                "scenario": scenario,
                "is_attack": is_attack,
            }
        )

    for day in range(days):
        day_start = start_ts + pd.Timedelta(days=day)

        # 1. Normal logins + one unusual legitimate travel journey
        for _ in range(int(rng.integers(30, 50))):
            acc = str(rng.choice(accounts))
            ip = str(rng.choice(normal_ips))
            country = "JO" if ip.startswith("192.0.2.1") else str(rng.choice(countries))
            hour = int(rng.choice(np.arange(6, 21)))
            minute = int(rng.integers(0, 60))
            ts = day_start + pd.Timedelta(hours=hour, minutes=minute)
            ok = rng.random() > 0.07
            add_event(
                ts=ts,
                account=acc,
                source_ip=ip,
                country=country,
                outcome="SUCCESS" if ok else "FAILURE",
                scenario="normal",
                is_attack=0,
            )

        # Legitimate unusual travel (not an attack, used to test false positives)
        travel_acc = accounts[day % len(accounts)]
        add_event(
            ts=day_start + pd.Timedelta(hours=9, minutes=0),
            account=travel_acc,
            source_ip="192.0.2.11",
            country="JO",
            outcome="SUCCESS",
            scenario="legitimate_unusual_journey",
            is_attack=0,
        )
        add_event(
            ts=day_start + pd.Timedelta(hours=18, minutes=30),
            account=travel_acc,
            source_ip="192.0.2.22",
            country="DE",
            outcome="SUCCESS",
            scenario="legitimate_unusual_journey",
            is_attack=0,
        )

        # 2. Brute force on one account
        bf_acc = str(rng.choice(accounts))
        bf_ip = attacker_ips[0]
        bf_start = day_start + pd.Timedelta(hours=2, minutes=10)
        for i in range(12):
            add_event(
                ts=bf_start + pd.Timedelta(seconds=i * 10),
                account=bf_acc,
                source_ip=bf_ip,
                country="US",
                outcome="FAILURE",
                scenario="brute_force",
                is_attack=1,
            )

        # 3. Password spraying across multiple accounts
        ps_ip = attacker_ips[1]
        ps_start = day_start + pd.Timedelta(hours=13, minutes=5)
        for idx, target_acc in enumerate(accounts[:10]):
            add_event(
                ts=ps_start + pd.Timedelta(seconds=idx * 15),
                account=target_acc,
                source_ip=ps_ip,
                country="GB",
                outcome="FAILURE",
                scenario="password_spraying",
                is_attack=1,
            )

        # 4. Success after failures on one account
        saf_acc = str(rng.choice(accounts))
        saf_ip = attacker_ips[2]
        saf_start = day_start + pd.Timedelta(hours=22, minutes=20)
        for i in range(5):
            add_event(
                ts=saf_start + pd.Timedelta(seconds=i * 20),
                account=saf_acc,
                source_ip=saf_ip,
                country="AE",
                outcome="FAILURE",
                scenario="success_after_failures",
                is_attack=1,
            )
        add_event(
            ts=saf_start + pd.Timedelta(minutes=2),
            account=saf_acc,
            source_ip=saf_ip,
            country="AE",
            outcome="SUCCESS",
            scenario="success_after_failures",
            is_attack=1,
        )

    events_df = pd.DataFrame(event_rows).sort_values("timestamp_utc").reset_index(drop=True)
    labels_df = (
        pd.DataFrame(label_rows)
        .set_index("event_id")
        .loc[events_df["event_id"]]
        .reset_index()
    )
    return events_df, labels_df


def main() -> None:
    output_dir = Path("data")
    output_dir.mkdir(parents=True, exist_ok=True)
    events_df, labels_df = generate_experiment_data(days=14, seed=42)
    events_path = output_dir / "auth_events.csv"
    labels_path = output_dir / "auth_labels.csv"
    events_df.to_csv(events_path, index=False)
    labels_df.to_csv(labels_path, index=False)
    print(f"Saved {len(events_df)} events to {events_path}")
    print(f"Saved {len(labels_df)} labels to {labels_path}")


if __name__ == "__main__":
    main()
    
def generate_hand_worked_fixture(
    output_dir: str | Path = "data",
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    import numpy as np

    rng = np.random.default_rng(seed)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    accounts = ["alice", "bob"]
    ips = ["192.0.2.10", "198.51.100.25", "203.0.113.50"]
    countries = ["JO", "DE", "US"]
    base_ts = pd.Timestamp("2026-12-01T06:00:00Z")

    rows_events: list[dict[str, object]] = []
    rows_labels: list[dict[str, object]] = []

    for i in range(1, 21):
        acct = accounts[(i - 1) % 2]
        # Make indices 5..9 a clear brute-force burst on 'alice' from 203.0.113.50
        if 5 <= i <= 9:
            acct = "alice"
            ip = "203.0.113.50"
            country = "US"
            outcome = "FAILURE"
            is_attack = 1
            reason = "brute_force_burst"
        else:
            ip = ips[int(rng.integers(0, len(ips)))]
            country = countries[int(rng.integers(0, len(countries)))]
            outcome = "SUCCESS" if i % 4 != 0 else "FAILURE"
            is_attack = 0
            reason = "normal_activity"

        ts = (base_ts + pd.Timedelta(minutes=15 * (i - 1))).isoformat()
        eid = f"HW-{i:03d}"

        rows_events.append(
            {
                "event_id": eid,
                "timestamp_utc": ts,
                "account": acct,
                "source_ip": ip,
                "country": country,
                "outcome": outcome,
            }
        )
        rows_labels.append(
            {
                "event_id": eid,
                "is_attack": is_attack,
                "attack_type": reason,
            }
        )

    ev_df = pd.DataFrame(rows_events)
    lb_df = pd.DataFrame(rows_labels)
    ev_df.to_csv(out_path / "hand_worked_events.csv", index=False)
    lb_df.to_csv(out_path / "hand_worked_labels.csv", index=False)
    return ev_df, lb_df
