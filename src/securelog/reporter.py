from __future__ import annotations

from dataclasses import dataclass
from html import escape
import json
from pathlib import Path
from typing import Iterable
from jinja2 import Environment, FileSystemLoader, select_autoescape
import pandas as pd

from src.securelog.parser import MAX_FILE_BYTES, MAX_ROWS, ParseError
from src.securelog.rules import Alert

_TEMPLATE_TEXT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecureLog AI - Analyst Triage Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 24px; color: #1f2937; background: #f9fafb; }
    h1, h2 { color: #111827; margin-bottom: 8px; }
    .cards { display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px 18px; min-width: 150px; }
    .card .num { font-size: 24px; font-weight: bold; color: #1d4ed8; }
    .card .lbl { font-size: 12px; color: #6b7280; margin-top: 4px; }
    .panel { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; margin-bottom: 18px; }
    .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
    .chart-note { font-size: 13px; color: #4b5563; margin-top: 8px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    th, td { border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #f3f4f6; color: #111827; }
    ul { margin: 0; padding-left: 18px; }
    .controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 10px; }
    select, input { padding: 6px 10px; border: 1px solid #d1d5db; border-radius: 6px; }
    .empty-msg { padding: 14px; background: #fef3c7; border: 1px solid #f59e0b; border-radius: 6px; color: #92400e; }
  </style>
</head>
<body>
  <h1>SecureLog AI - Baseline Alert Report</h1>
  <p><strong>Input File:</strong> {{ input_name }} | <strong>Input Bounds:</strong> max {{ max_file_mb }} MB, max {{ max_rows }} rows</p>

  <div class="cards">
    <div class="card">
      <div class="num">{{ summary.valid_records }}</div>
      <div class="lbl">Valid Parsed Events</div>
    </div>
    <div class="card">
      <div class="num">{{ summary.invalid_rows }}</div>
      <div class="lbl">Rejected / Invalid Rows</div>
    </div>
    <div class="card">
      <div class="num">{{ summary.alerts_count }}</div>
      <div class="lbl">Ranked Window Alerts</div>
    </div>
  </div>

  <div class="panel">
    <h2>Analyst Visual Questions (Observed Features Only)</h2>
    <div class="charts">
      <div>
        <strong>Chart 1: Top Alert Priority Scores</strong>
        {{ chart_scores_svg | safe }}
        <p class="chart-note">Answers: <em>Which account windows demand immediate triage first?</em> Ranked by descending baseline priority score.</p>
      </div>
      <div>
        <strong>Chart 2: Failures vs. Off-Hours Activity</strong>
        {{ chart_failures_svg | safe }}
        <p class="chart-note">Answers: <em>Are flagged windows driven by repeated failures or off-hours (Asia/Amman) logins?</em></p>
      </div>
    </div>
  </div>

  <div class="panel">
    <h2>Ranked Alerts</h2>
    {% if alerts %}
    <div class="controls">
      <label for="accountFilter"><strong>Filter by Account:</strong></label>
      <select id="accountFilter" onchange="filterAlerts()">
        <option value="ALL">All Accounts</option>
        {% for acct in accounts %}
        <option value="{{ acct }}">{{ acct }}</option>
        {% endfor %}
      </select>
      <input id="reasonSearch" type="text" placeholder="Search reason or window..." oninput="filterAlerts()" />
    </div>
    <table id="alertsTable">
      <thead>
        <tr>
          <th>Score</th>
          <th>Account</th>
          <th>Window (UTC)</th>
          <th>Detector</th>
          <th>Reasons</th>
          <th>Observed Features</th>
        </tr>
      </thead>
      <tbody>
        {% for a in alerts %}
        <tr data-account="{{ a.account }}" data-text="{{ (a.account ~ ' ' ~ a.window ~ ' ' ~ (' '.join(a.reasons))) | lower }}">
          <td><strong>{{ a.score }}</strong></td>
          <td>{{ a.account }}</td>
          <td>{{ a.window }}</td>
          <td>{{ a.detector }}</td>
          <td>
            <ul>
              {% for r in a.reasons %}
              <li>{{ r }}</li>
              {% endfor %}
            </ul>
          </td>
          <td><code>{{ a.observed_features_json }}</code></td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
    <div class="empty-msg">No alerts generated for this input (empty dataset or no rule thresholds triggered).</div>
    {% endif %}
  </div>

  {% if errors %}
  <div class="panel">
    <h2>Rejected Rows &amp; Parse Errors ({{ errors | length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Line</th>
          <th>Field</th>
          <th>Message</th>
        </tr>
      </thead>
      <tbody>
        {% for err in errors %}
        <tr>
          <td>{{ err.line }}</td>
          <td>{{ err.field }}</td>
          <td>{{ err.message }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}

  <script>
    function filterAlerts() {
      var sel = document.getElementById("accountFilter");
      var qInput = document.getElementById("reasonSearch");
      var table = document.getElementById("alertsTable");
      if (!table || !sel) return;
      var acct = sel.value;
      var query = qInput ? qInput.value.trim().toLowerCase() : "";
      var rows = table.querySelectorAll("tbody tr");
      rows.forEach(function(row) {
        var rowAcct = row.getAttribute("data-account");
        var rowText = row.getAttribute("data-text") || "";
        var acctOk = (acct === "ALL") || (rowAcct === acct);
        var textOk = !query || rowText.indexOf(query) !== -1;
        row.style.display = (acctOk && textOk) ? "" : "none";
      });
    }
  </script>
</body>
</html>
"""


@dataclass(frozen=True)
class ReportPaths:
    csv_path: Path
    html_path: Path


def _neutralize_csv_cell(value: object) -> object:
    """Prevent spreadsheet formula injection when cells start with formula triggers."""
    if not isinstance(value, str):
        return value
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _build_score_bar_svg(alerts: list[Alert]) -> str:
    top = alerts[:6]
    if not top:
        return '<svg width="360" height="120" xmlns="http://www.w3.org/2000/svg"><text x="12" y="60" fill="#6b7280" font-size="13">No alert scores to plot</text></svg>'

    max_score = max(max(float(a.score) for a in top), 1.0)
    height = 36 + len(top) * 28
    parts = [f'<svg width="420" height="{height}" xmlns="http://www.w3.org/2000/svg">']
    for idx, a in enumerate(top):
        y = 14 + idx * 28
        bar_w = int((float(a.score) / max_score) * 180)
        label = escape(f"{a.account} ({a.score})")
        parts.append(f'<text x="6" y="{y + 14}" font-size="12" fill="#111827">{label}</text>')
        parts.append(
            f'<rect x="170" y="{y + 2}" width="{max(bar_w, 4)}" height="16" rx="3" fill="#2563eb" />'
        )
    parts.append("</svg>")
    return "".join(parts)


def _build_failures_vs_offhours_svg(alerts: list[Alert]) -> str:
    top = alerts[:6]
    if not top:
        return '<svg width="360" height="120" xmlns="http://www.w3.org/2000/svg"><text x="12" y="60" fill="#6b7280" font-size="13">No feature counts to plot</text></svg>'

    max_val = max(
        max(
            max(
                int(a.observed_features.get("failure_count", 0)),
                int(a.observed_features.get("off_hours_count", 0)),
            )
            for a in top
        ),
        1,
    )
    height = 38 + len(top) * 32
    parts = [
        f'<svg width="420" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        '<text x="6" y="14" font-size="11" fill="#dc2626">Red = failures</text>',
        '<text x="115" y="14" font-size="11" fill="#d97706">Amber = off-hours</text>',
    ]
    for idx, a in enumerate(top):
        y = 24 + idx * 32
        fails = int(a.observed_features.get("failure_count", 0))
        offs = int(a.observed_features.get("off_hours_count", 0))
        w_fail = int((fails / max_val) * 150)
        w_off = int((offs / max_val) * 150)
        lbl = escape(f"{a.account} (#{idx + 1})")
        parts.append(f'<text x="6" y="{y + 14}" font-size="12" fill="#111827">{lbl}</text>')
        parts.append(
            f'<rect x="130" y="{y}" width="{max(w_fail, 2)}" height="10" rx="2" fill="#dc2626" />'
        )
        parts.append(
            f'<rect x="130" y="{y + 12}" width="{max(w_off, 2)}" height="10" rx="2" fill="#d97706" />'
        )
    parts.append("</svg>")
    return "".join(parts)


def write_outputs(
    output_dir: str | Path,
    input_name: str,
    valid_records: list[dict[str, object]],
    errors: Iterable[ParseError],
    alerts: list[Alert],
) -> ReportPaths:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    err_list = list(errors)

    csv_path = out_dir / "alerts.csv"
    html_path = out_dir / "report.html"

    csv_rows = [
        {
            "account": _neutralize_csv_cell(a.account),
            "window": _neutralize_csv_cell(a.window),
            "detector": _neutralize_csv_cell(a.detector),
            "score": a.score,
            "raw_score": a.raw_score,
            "reasons": _neutralize_csv_cell(" | ".join(a.reasons)),
            "observed_features": _neutralize_csv_cell(
                json.dumps(a.observed_features, sort_keys=True)
            ),
        }
        for a in alerts
    ]
    csv_cols = [
        "account",
        "window",
        "detector",
        "score",
        "raw_score",
        "reasons",
        "observed_features",
    ]
    pd.DataFrame(csv_rows, columns=csv_cols).to_csv(csv_path, index=False)

    template_dir = out_dir / "_templates"
    template_dir.mkdir(parents=True, exist_ok=True)
    template_file = template_dir / "report.html.j2"
    template_file.write_text(_TEMPLATE_TEXT, encoding="utf-8")

    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")

    rendered_alerts = [
        {
            "account": a.account,
            "window": a.window,
            "detector": a.detector,
            "score": a.score,
            "reasons": a.reasons,
            "observed_features_json": json.dumps(a.observed_features, sort_keys=True),
        }
        for a in alerts
    ]
    accounts = sorted({a.account for a in alerts})

    html_content = template.render(
        input_name=input_name,
        max_file_mb=round(MAX_FILE_BYTES / (1024 * 1024), 1),
        max_rows=MAX_ROWS,
        summary={
            "valid_records": len(valid_records),
            "invalid_rows": len(err_list),
            "alerts_count": len(alerts),
        },
        alerts=rendered_alerts,
        accounts=accounts,
        errors=[{"line": e.line, "field": e.field, "message": e.message} for e in err_list],
        chart_scores_svg=_build_score_bar_svg(alerts),
        chart_failures_svg=_build_failures_vs_offhours_svg(alerts),
    )
    html_path.write_text(html_content, encoding="utf-8")

    if template_file.exists():
        template_file.unlink()
    if template_dir.exists():
        template_dir.rmdir()

    return ReportPaths(csv_path=csv_path, html_path=html_path)
