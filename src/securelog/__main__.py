from __future__ import annotations

import argparse
from pathlib import Path
import sys

from src.securelog.parser import parse_events_csv
from src.securelog.reporter import write_outputs
from src.securelog.rules import detect_rule_alerts


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m securelog",
        description="Run SecureLog AI rule-only baseline and generate CSV + HTML reports.",
    )
    parser.add_argument("--input", required=True, help="Path to input authentication events CSV")
    parser.add_argument("--output-dir", required=True, help="Directory for generated reports")
    args = parser.parse_args(argv)

    in_path = Path(args.input)
    if not in_path.exists() or not in_path.is_file():
        print(f"Error: Input file is unreadable or does not exist: {in_path}", file=sys.stderr)
        return 1

    try:
        valid_records, errors = parse_events_csv(in_path)
    except Exception as exc:
        print(f"Error: Failed to read input CSV '{in_path}': {exc}", file=sys.stderr)
        return 1

    alerts = detect_rule_alerts(valid_records)
    paths = write_outputs(
        output_dir=args.output_dir,
        input_name=in_path.name,
        valid_records=valid_records,
        errors=errors,
        alerts=alerts,
    )
    print(f"Generated CSV:  {paths.csv_path}")
    print(f"Generated HTML: {paths.html_path}")
    print(f"Valid: {len(valid_records)} | Invalid: {len(errors)} | Alerts: {len(alerts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
