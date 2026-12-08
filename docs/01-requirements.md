# Requirements & Backlog

- Generate synthetic 14-day authentication logs with normal and attack scenarios.
- Detect anomalous login activity using rule-based checks and Isolation Forest.
- Keep repository clean, documented, and tested with pytest.
## Unit 04 - Analyst Workflow (WF-04-01)
- **ID:** WF-04-01
- **Story:** As a security analyst, I want to **import** `auth_events.csv`, **validate** schema fields and values (`event_id`, `timestamp_utc`, `account`, `source_ip`, `country`, `outcome`), **filter** suspicious/off-hours activity (`Asia/Amman`), **rank** leads by priority, and **export** an analyst report while keeping `auth_labels.csv` separate for evaluation only.
- **Runtime Target:** < 2s on ~1,000-10,000 events
- **Machine:** Lenovo ThinkBook (Windows, Python .venv)
