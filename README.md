# SecureLog AI
Authentication log analysis pipeline producing hardened alerts.csv and report.html outputs.
## Quickstart (Clean Clone)
1. Create and activate a virtual environment, then install dependencies (pip install -r requirements.txt pytest).
2. Run tests: PYTHONPATH=. python -m pytest -q
3. Run CLI: PYTHONPATH=src python -m securelog analyze --input data/hand_worked_events.csv --out outputs/demo_report
## Documentation
- docs/01-requirements.md, docs/02-architecture.md, docs/03-data-and-model.md, docs/04-security.md, docs/05-testing.md, docs/06-cli.md, docs/07-operations.md, docs/08-user-guide.md, docs/09-usage.md, docs/ai-usage.md, docs/adr/0001-key-decision.md, CHANGELOG.md
