from __future__ import annotations

import csv
from pathlib import Path
import numpy as np

from src.securelog.features import build_account_window_features
from src.securelog.model import fit_isolation_forest, load_and_verify_bundle, score_windows
from src.securelog.parser import parse_events_csv
from src.securelog.reporter import write_outputs
from src.securelog.rules import detect_rule_alerts


def test_unit_parser_and_rules_behavior(tmp_path: Path) -> None:
    hand_recs, hand_errs = parse_events_csv("data/hand_worked_events.csv")
    assert len(hand_recs) == 20
    assert len(hand_errs) == 0

    alerts = detect_rule_alerts(hand_recs)
    assert isinstance(alerts, list)

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    empty_recs, empty_errs = parse_events_csv(empty_csv)
    assert empty_recs == []
    assert len(empty_errs) == 1

    bad_csv = tmp_path / "bad_rows.csv"
    with bad_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"])
        w.writerow(["ok1", "2026-12-01T06:00:00Z", "alice", "192.0.2.10", "JO", "FAILURE"])
        w.writerow(["ok1", "2026-12-01T06:01:00Z", "alice", "192.0.2.10", "JO", "FAILURE"])
        w.writerow(["bad_ts", "not-a-date", "bob", "192.0.2.11", "JO", "SUCCESS"])

    valid, errs = parse_events_csv(bad_csv)
    assert len(valid) == 1
    assert len(errs) == 2


def test_integration_report_and_output_safety(tmp_path: Path) -> None:
    recs, errs = parse_events_csv("data/hand_worked_events.csv")
    alerts = detect_rule_alerts(recs)
    out = write_outputs(tmp_path / "report_out", "hand_worked_events.csv", recs, errs, alerts)
    assert out.csv_path.exists()
    assert out.html_path.exists()
    html_text = out.html_path.read_text(encoding="utf-8")
    assert "SecureLog AI" in html_text


def test_smoke_model_schema_and_scores() -> None:
    auth_recs, _ = parse_events_csv("data/auth_events.csv")
    bundle, _, _, te_df = fit_isolation_forest(auth_recs, random_state=42)
    assert len(te_df) > 0
    scores = score_windows(bundle, te_df)
    assert isinstance(scores, np.ndarray)
    assert scores.shape == (len(te_df),)

    acc_df = build_account_window_features(auth_recs)
    assert not acc_df.empty
    _ = load_and_verify_bundle
