# Testing & Continuous Integration Evidence

## Test Levels & Independence

- **Behavior & Unit Tests (`tests/test_behavior_and_levels.py`):** Verify parser validation, empty/malformed/duplicate inputs, and baseline alert behavior using synthetic fixtures without production credentials or external services.
- **Integration Tests:** Verify CSV and HTML report generation and output safety checks on temporary output paths.
- **Model Smoke Check:** Verify feature shape and scoring mechanics independently from held-out evaluation.

## GitHub Actions Workflow

- Workflow file: `.github/workflows/ci.yml` on `ubuntu-latest` for `push` and `pull_request`.
- Uses pinned official actions (`actions/checkout@v4`, `actions/setup-python@v5`) and synthetic inputs only.

## Checkpoint & Review Record

- **Tested Commit:** `566aa56` (baseline prior to adding `.github/workflows/ci.yml` and `docs/05-testing.md`; update with the final commit hash after pushing)
- **Final Test Command:** `python -m pytest -q`
- **Tests Passed:** 3 passed (`test_unit_parser_and_rules_behavior`, `test_integration_report_and_output_safety`, `test_smoke_model_schema_and_scores`)
- **GitHub Actions Status:** Triggered on `push` / `pull_request` to `feature/first-workflow` (check the **Actions** tab in GitHub to link the green run URL)
