# Operations Guide
## Start, Stop & Reset
- Start: Set PYTHONPATH=src and run python -m securelog analyze --input data/hand_worked_events.csv --out outputs/demo_report.
- Stop: Exits cleanly (code 0) when finished; Ctrl+C interrupts manual runs.
- Sample reset (demo only): Remove demo output folders (e.g. outputs/demo_report) and re-run with relative paths; never reset live/persistent data.
## Backup, Restore & Troubleshooting
- Backup/restore: Copy persistent local data to a timestamped folder and test restore in a temp folder with pytest before replacing live data.
- Troubleshooting: Set PYTHONPATH=src if securelog module is not found.
