# Architecture
## Pipeline Diagram
Input CSV -> parse_events_csv (ParseError isolation) -> detect_rule_alerts + fit_isolation_forest/score_windows (StandardScaler + feature schema check) -> write_outputs (alerts.csv, report.html)
## Log Schema & Trust Boundaries
- Schema: event_id, timestamp_utc, account, source_ip, country, outcome.
- Trust boundary: Untrusted CSV rows cross into validated records; malformed rows are isolated without crashing valid telemetry.
## Design Tradeoffs
- Isolating bad rows preserves usable events while adding validation/error paths.
- Static CSV/HTML outputs avoid external services at the cost of snapshot reports.
## Practical Engineering Notes
- Keep architecture/sequence notes in text/Markdown, verify CI via GitHub Actions, and keep preprocessing (StandardScaler) paired with trusted model bundles and schema checks.
## Five Explained Mistakes & Fixes
1. Quote/newline issues in multi-line PowerShell commands -> switched to clean Set-Content commands.
2. Backtick inside -replace string in PowerShell -> replaced directly with clean Set-Content.
3. Unstaged files / outputs directory noise -> used targeted git add and kept outputs ignored.
4. Missing PYTHONPATH in fresh shell -> set PYTHONPATH=src or . when running pytest/CLI.
5. Distinguishing synthetic test runs from real-world attack calibration -> documented explicitly in docs/03-data-and-model.md.
