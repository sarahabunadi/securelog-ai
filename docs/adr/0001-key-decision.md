# ADR 0001: Deterministic Rules + IsolationForest with Hardened Static Outputs
- Title: Deterministic Rules + IsolationForest Pipeline with Hardened CSV/HTML Reports
- Context: Need reproducible local log triage, clear malformed-row handling, and safe outputs without external services or secrets.
- Options: (A) Rule-only pipeline, (B) Rules + IsolationForest with schema check and hardened CSV/HTML outputs.
- Decision: Option B, verified by pytest in GitHub Actions.
- Consequences: Reproducible local/CI runs and safe outputs; requires explicit schema checks and synthetic-vs-real scope awareness.
- Date: 2026-12-09
- Status: Accepted
