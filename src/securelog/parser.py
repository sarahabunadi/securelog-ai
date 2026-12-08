from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

MAX_FILE_BYTES: int = 10 * 1024 * 1024  # 10 MB explicit input bound
MAX_ROWS: int = 250_000  # 250k rows explicit bound
REQUIRED_COLUMNS: tuple[str, ...] = (
    "event_id",
    "timestamp_utc",
    "account",
    "source_ip",
    "country",
    "outcome",
)
ALLOWED_OUTCOMES: set[str] = {"SUCCESS", "FAILURE"}


@dataclass(frozen=True)
class ParseError:
    line: int
    field: str
    message: str


def _parse_iso_utc(value: str) -> datetime | None:
    s = value.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def parse_events_csv(csv_path: str | Path) -> tuple[list[dict[str, object]], list[ParseError]]:
    path = Path(csv_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Events CSV not found: {path}")

    file_size = path.stat().st_size
    if file_size > MAX_FILE_BYTES:
        raise ValueError(
            f"Input file size ({file_size} bytes) exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES} bytes)"
        )

    valid_records: list[dict[str, object]] = []
    errors: list[ParseError] = []
    seen_ids: set[str] = set()

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return [], [ParseError(line=1, field="header", message="Empty CSV or missing header row")]

        missing_cols = [c for c in REQUIRED_COLUMNS if c not in reader.fieldnames]
        if missing_cols:
            return [], [
                ParseError(
                    line=1,
                    field="header",
                    message=f"Missing required columns: {', '.join(missing_cols)}",
                )
            ]

        for line_no, raw_row in enumerate(reader, start=2):
            if len(valid_records) + len(errors) >= MAX_ROWS:
                errors.append(
                    ParseError(
                        line=line_no,
                        field="row_limit",
                        message=f"Row count exceeded MAX_ROWS ({MAX_ROWS}); remaining rows bounded",
                    )
                )
                break

            row_errors: list[ParseError] = []
            event_id = (raw_row.get("event_id") or "").strip()
            ts_raw = (raw_row.get("timestamp_utc") or "").strip()
            account = (raw_row.get("account") or "").strip()
            source_ip = (raw_row.get("source_ip") or "").strip()
            country = (raw_row.get("country") or "").strip()
            outcome = (raw_row.get("outcome") or "").strip().upper()

            if not event_id:
                row_errors.append(ParseError(line=line_no, field="event_id", message="Missing event_id"))
            elif event_id in seen_ids:
                row_errors.append(
                    ParseError(line=line_no, field="event_id", message=f"Duplicate event_id '{event_id}'")
                )

            parsed_ts = _parse_iso_utc(ts_raw)
            if parsed_ts is None:
                row_errors.append(
                    ParseError(
                        line=line_no,
                        field="timestamp_utc",
                        message=f"Malformed or non-UTC timestamp '{ts_raw}'",
                    )
                )

            if not account:
                row_errors.append(ParseError(line=line_no, field="account", message="Missing account"))
            if not source_ip:
                row_errors.append(ParseError(line=line_no, field="source_ip", message="Missing source_ip"))
            if not country:
                row_errors.append(ParseError(line=line_no, field="country", message="Missing country"))
            if outcome not in ALLOWED_OUTCOMES:
                row_errors.append(
                    ParseError(
                        line=line_no,
                        field="outcome",
                        message=f"Invalid outcome '{outcome}'; expected SUCCESS or FAILURE",
                    )
                )

            if row_errors:
                errors.extend(row_errors)
                continue

            assert parsed_ts is not None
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
