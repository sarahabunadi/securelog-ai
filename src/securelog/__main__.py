from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .features import build_account_window_features
from .model import evaluate_on_test, fit_isolation_forest, load_and_verify_bundle, score_windows
from .parser import parse_events_csv
from .reporter import write_outputs
from .rules import detect_rule_alerts


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securelog",
        description="Analyze authentication logs and generate hardened CSV and HTML reports.",
    )
    subparsers = parser.add_subparsers(dest="command")

    analyze_p = subparsers.add_parser("analyze", help="Run rule alerts and anomaly analysis on an events CSV.")
    analyze_p.add_argument("--input", required=True, help="Path to input events CSV file.")
    analyze_p.add_argument("--out", required=True, help="Directory for generated output reports.")
    analyze_p.add_argument("--model", default="", help="Optional path to trusted model bundle (.joblib).")

    parser.add_argument("--input", dest="direct_input", default="", help="Path to input events CSV file.")
    parser.add_argument("--output-dir", dest="direct_out", default="", help="Directory for generated output reports.")
    parser.add_argument("--model", dest="direct_model", default="", help="Optional path to trusted model bundle (.joblib).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    input_path = args.input if getattr(args, "input", "") else args.direct_input
    out_dir = args.out if getattr(args, "out", "") else args.direct_out
    model_path = args.model if getattr(args, "model", "") else args.direct_model

    if not input_path or not out_dir:
        _build_parser().print_help()
        return 2

    src_path = Path(input_path)
    if not src_path.exists():
        print(f"Error: input file not found: {src_path}", file=sys.stderr)
        return 1

    records, errors = parse_events_csv(src_path)
    alerts = detect_rule_alerts(records)

    if model_path:
        bundle = load_and_verify_bundle(model_path)
        win_df = build_account_window_features(records)
        if not win_df.empty:
            _ = score_windows(bundle, win_df)

    paths = write_outputs(out_dir, src_path.name, records, errors, alerts)
    print(f"Wrote CSV:  {paths.csv_path}")
    print(f"Wrote HTML: {paths.html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
