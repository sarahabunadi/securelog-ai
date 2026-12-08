# Operations Guide

## Start & Stop
Run: python -m securelog analyze --input data/hand_worked_events.csv --out outputs/demo_report
Stop: CLI finishes and exits cleanly (0) without background daemons.

## Generated Outputs
- alerts.csv: Hardened alert rows with formula-injection protection.
- report.html: Escaped HTML summary report.

## Sample Reset (Demo Data Only)
Remove only demo output folders (e.g. outputs/demo_report) and regenerate with relative paths. Never reset live/real data.

## Backup & Restore
Copy persistent local data to a timestamped backup folder and test restore into a temporary folder with pytest before replacing working data.

## Troubleshooting
- If No module named securelog appears, set PYTHONPATH=src.
- Synthetic fixtures verify pipeline mechanics, not real-world attack detection.
