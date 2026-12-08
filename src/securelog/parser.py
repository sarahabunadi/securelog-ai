from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import pandas as pd

REQUIRED_COLUMNS = [
    "event_id",
    "timestamp_utc",
    "account",
    "source_ip",
    "country",
    "outcome",
]
ALLOWED_OUTCOMES = {"SUCCESS", "FAILURE"}


@dataclass(frozen=True)
class ParseError:
    line: int
    field: str
    message: str


def parse_events_csv(csv_path: str | Path) -> tuple[list[dict[str, object]], list[ParseError]]:
    path = Path(csv_path)
    errors: list[ParseError] = []
    valid_records: list[dict[str, object]] = []

    if not path.exists():
        errors.append(ParseError(line=1, field="file", message=f"File not found: {path}"))
        return valid_records, errors

    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        errors.append(
            ParseError(
                line=1,
                field="schema",
                message=f"Missing required columns: {', '.join(missing_cols)}",
            )
        )
        return valid_records, errors

    seen_ids: set[str] = set()

    for idx, row in df.iterrows():
        # CSV header is line 1, first data row is line 2
        line_no = int(idx) + 2
        row_errors: list[ParseError] = []

        event_id = str(row["event_id"]).strip()
        ts_raw = str(row["timestamp_utc"]).strip()
        account = str(row["account"]).strip()
        source_ip = str(row["source_ip"]).strip()
        country = str(row["country"]).strip()
        outcome = str(row["outcome"]).strip().upper()

        if not event_id:
            row_errors.append(ParseError(line=line_no, field="event_id", message="Empty event_id"))
        elif event_id in seen_ids:
            row_errors.append(
                ParseError(line=line_no, field="event_id", message=f"Duplicate event_id '{event_id}'")
            )

        parsed_ts = pd.to_datetime(ts_raw, utc=True, errors="coerce") if ts_raw else pd.NaT
        if pd.isna(parsed_ts):
            row_errors.append(
                ParseError(line=line_no, field="timestamp_utc", message=f"Invalid UTC timestamp '{ts_raw}'")
            )

        if not account:
            row_errors.append(ParseError(line=line_no, field="account", message="Empty account"))

        if not source_ip:
            row_errors.append(ParseError(line=line_no, field="source_ip", message="Empty source_ip"))

        if not country:
            row_errors.append(ParseError(line=line_no, field="country", message="Empty country"))

        if outcome not in ALLOWED_OUTCOMES:
            row_errors.append(
                ParseError(line=line_no, field="outcome", message=f"Disallowed outcome '{row['outcome']}'")
            )

        if row_errors:
            errors.extend(row_errors)
            continue

        if event_id:
            seen_ids.add(event_id)

        valid_records.append(
            {
                "event_id": event_id,
                "timestamp_utc": parsed_ts.isoformat(),
                "account": account,
                "source_ip": source_ip,
                "country": country,
                "outcome": outcome,
            }
        )

    return valid_records, errors
