# Dataset & Model Card
## Data & Scenarios
- Synthetic/fixture datasets: data/hand_worked_events.csv and data/auth_events.csv.
- Scenarios cover normal logins, failed bursts/spraying patterns, and malformed/boundary rows.
## Preprocessing, Feature Order & Thresholds
- Timestamps parsed in UTC with Asia/Amman local hour alignment and window features.
- StandardScaler + IsolationForest (random_state=42) with explicit feature_names check before inference.
- Measured runtime: ~3.6s on 948 events (~1.15 MB memory); synthetic metrics do not establish real-world detection rates.
## References & Licenses
- Core libraries & docs: Python, pandas, scikit-learn (IsolationForest), Jinja2, pytest, GitHub Actions, MITRE ATT&CK, and OWASP guidance per project dependencies and licenses.
