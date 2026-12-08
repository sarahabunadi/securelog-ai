# CLI & Interface Reference
## Command
python -m securelog analyze --input data/hand_worked_events.csv --out outputs/demo_report
## Arguments & Outputs
- --input: Path to input CSV file (required).
- --out: Output directory for alerts.csv and report.html (required).
- --model: Optional path to trusted model bundle (.joblib).
- Exit codes: 0 success, 1 missing input file, 2 missing arguments; errors printed to stderr.
