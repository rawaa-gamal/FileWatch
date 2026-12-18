"""FileWatch reporting (Week 4).

- parse_log():        filewatch.log  -> list of change events
- SQLite event store: events.db with filtering by date and change type
- generate_report():  integrity report as Markdown or HTML

No global paths, so everything is easy to test with pytest.
"""

import html
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

EVENT_TYPES = ["NEW", "MODIFIED", "DELETED", "BASELINE TAMPERED"]

SEVERITY = {
    "NEW": "MEDIUM",
    "MODIFIED": "HIGH",
    "DELETED": "HIGH",
    "BASELINE TAMPERED": "CRITICAL",
}


def severity_of(event):
    return SEVERITY.get(event, "LOW")


# =====================================
# 1. PARSE filewatch.log
# =====================================
# Line format written by main.py (Week 3):
# 2026-12-18 08:26:43 | WARNING  | MODIFIED | file4.txt | OLD_SHA256=... | NEW_SHA256=...
# 2026-12-18 08:26:41 | INFO     | Watch started (interval=1.0s)
# 2026-12-18 08:30:02 | ERROR    | Permission denied, skipping: secret.txt

def _parse_line(line):
    parts = [p.strip() for p in line.rstrip("\n").split(" | ")]

    if len(parts) < 3:
        return None

    try:
        time = datetime.strptime(parts[0], TIME_FORMAT)
    except ValueError:
        return None

    return time, parts[1], parts[2:]


def parse_log(log_file):
    """Return (events, messages).

    events   = change events: NEW / MODIFIED / DELETED / BASELINE TAMPERED
    messages = other lines (INFO / ERROR), e.g. permission errors
    Malformed lines are skipped, so a damaged log never breaks the report.
    """

    events, messages = [], []

    try:
        lines = Path(log_file).read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return events, messages

    for line in lines:

        parsed = _parse_line(line)

        if parsed is None:
            continue

        time, level, rest = parsed

        if rest[0] in EVENT_TYPES and len(rest) >= 2:

            fields = {"OLD_SHA256": "N/A", "NEW_SHA256": "N/A"}

            for item in rest[2:]:
                key, _, value = item.partition("=")
                if key in fields:
                    fields[key] = value or "N/A"

            events.append({
                "time": time,
                "event": rest[0],
                "file": rest[1],
                "severity": severity_of(rest[0]),
                "old_hash": fields["OLD_SHA256"],
                "new_hash": fields["NEW_SHA256"],
            })

        else:
            messages.append({"time": time, "level": level, "message": " | ".join(rest)})

    return events, messages


def count_by_type(events):
    counts = Counter(e["event"] for e in events)
    return {t: counts.get(t, 0) for t in EVENT_TYPES}


# =====================================
# 2. SQLITE EVENT STORE (stretch goal)
# =====================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    time      TEXT NOT NULL,
    event     TEXT NOT NULL,
    file      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    old_hash  TEXT,
    new_hash  TEXT,
    UNIQUE (time, event, file, new_hash)
);
CREATE INDEX IF NOT EXISTS idx_events_time  ON events(time);
CREATE INDEX IF NOT EXISTS idx_events_event ON events(event);
"""


def connect(db_file):
    conn = sqlite3.connect(db_file)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def add_event(db_file, event, file, old_hash=None, new_hash=None, time=None):
    """Insert one event. Duplicates (same time/event/file/hash) are ignored."""

    time = (time or datetime.now()).strftime(TIME_FORMAT)

    with connect(db_file) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO events (time, event, file, severity, old_hash, new_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (time, event, file, severity_of(event), old_hash or "N/A", new_hash or "N/A"),
        )


def import_log(db_file, log_file):
    """Copy every event from filewatch.log into SQLite. Safe to run many times."""

    events, _ = parse_log(log_file)

    for e in events:
        add_event(db_file, e["event"], e["file"], e["old_hash"], e["new_hash"], e["time"])

    return len(events)


def query_events(db_file, start=None, end=None, types=None, file_contains=None):
    """Filter events by date range (datetime or date), change type and file name."""

    sql = "SELECT time, event, file, severity, old_hash, new_hash FROM events WHERE 1=1"
    params = []

    if start is not None:
        sql += " AND time >= ?"
        params.append(_as_text(start, start_of_day=True))

    if end is not None:
        sql += " AND time <= ?"
        params.append(_as_text(end, start_of_day=False))

    if types:
        sql += f" AND event IN ({','.join('?' * len(types))})"
        params.extend(types)

    if file_contains:
        sql += " AND file LIKE ?"
        params.append(f"%{file_contains}%")

    sql += " ORDER BY time DESC, id DESC"

    with connect(db_file) as conn:
        rows = conn.execute(sql, params).fetchall()

    return [
        {**dict(r), "time": datetime.strptime(r["time"], TIME_FORMAT)}
        for r in rows
    ]


def _as_text(value, start_of_day):
    if isinstance(value, datetime):
        return value.strftime(TIME_FORMAT)
    # a plain date -> whole day
    return f"{value.isoformat()} {'00:00:00' if start_of_day else '23:59:59'}"


# =====================================
# 3. INTEGRITY REPORT (Markdown / HTML)
# =====================================

def _summary(events):
    ordered = sorted(events, key=lambda e: e["time"])
    counts = count_by_type(events)
    top_files = Counter(e["file"] for e in events).most_common(5)
    per_day = Counter(e["time"].strftime("%Y-%m-%d") for e in events)
    period = (
        f"{ordered[0]['time']:%Y-%m-%d %H:%M} to {ordered[-1]['time']:%Y-%m-%d %H:%M}"
        if ordered else "no events recorded"
    )
    high = sum(1 for e in events if e["severity"] in ("HIGH", "CRITICAL"))
    return ordered, counts, top_files, per_day, period, high


def _verdict(counts, high):
    if counts["BASELINE TAMPERED"]:
        return "CRITICAL", "The baseline itself was tampered with. Do not trust any result until it is investigated."
    if high:
        return "ATTENTION", f"{high} high-severity change(s) found. Review each one and confirm it was authorised."
    if sum(counts.values()):
        return "REVIEW", "Only new files were detected. Confirm they are expected."
    return "CLEAN", "No integrity changes were recorded in this period."


def report_markdown(events, messages=(), baseline_status="unknown", max_rows=50):
    ordered, counts, top_files, per_day, period, high = _summary(events)
    verdict, advice = _verdict(counts, high)
    errors = [m for m in messages if m["level"] in ("ERROR", "CRITICAL")]

    lines = [
        "# FileWatch Integrity Report",
        "",
        f"- **Generated:** {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"- **Period:** {period}",
        f"- **Baseline signature:** {baseline_status}",
        f"- **Status:** **{verdict}** - {advice}",
        "",
        "## Summary",
        "",
        "| Change type | Count | Severity |",
        "|---|---|---|",
    ]
    lines += [f"| {t} | {counts[t]} | {severity_of(t)} |" for t in EVENT_TYPES]
    lines += ["", f"**Total changes:** {len(events)}", ""]

    lines += ["## Most changed files", ""]
    lines += [f"{i}. `{f}` - {n} change(s)" for i, (f, n) in enumerate(top_files, 1)] or ["_None_"]

    lines += ["", "## Changes per day", "", "| Day | Changes |", "|---|---|"]
    lines += [f"| {d} | {n} |" for d, n in sorted(per_day.items())] or ["| - | 0 |"]

    lines += ["", f"## Latest changes (up to {max_rows})", "",
              "| Time | Type | Severity | File | New SHA-256 |", "|---|---|---|---|---|"]
    for e in list(reversed(ordered))[:max_rows]:
        short = e["new_hash"][:16] + "..." if e["new_hash"] != "N/A" else "N/A"
        lines.append(f"| {e['time']:%Y-%m-%d %H:%M:%S} | {e['event']} | {e['severity']} | `{e['file']}` | `{short}` |")
    if not ordered:
        lines.append("| - | - | - | - | - |")

    lines += ["", "## Monitoring errors", ""]
    lines += [f"- {m['time']:%Y-%m-%d %H:%M:%S} - {m['message']}" for m in errors[-20:]] or ["_No errors recorded._"]

    lines += ["", "---", "_Generated by FileWatch from `filewatch.log`. "
              "SHA-256 values are evidence for incident investigation._", ""]
    return "\n".join(lines)


def report_html(events, messages=(), baseline_status="unknown", max_rows=50):
    ordered, counts, top_files, per_day, period, high = _summary(events)
    verdict, advice = _verdict(counts, high)
    errors = [m for m in messages if m["level"] in ("ERROR", "CRITICAL")]
    esc = html.escape

    colors = {"CLEAN": "#16a34a", "REVIEW": "#ca8a04", "ATTENTION": "#dc2626", "CRITICAL": "#9333ea"}
    sev_color = {"MEDIUM": "#ca8a04", "HIGH": "#dc2626", "CRITICAL": "#9333ea"}

    cards = "".join(
        f'<div class="card"><div class="num">{counts[t]}</div><div>{esc(t)}</div></div>'
        for t in EVENT_TYPES
    )

    max_day = max(per_day.values(), default=1)
    bars = "".join(
        f'<div class="bar-row"><span>{d}</span><div class="bar" style="width:{n / max_day * 100:.0f}%"></div><b>{n}</b></div>'
        for d, n in sorted(per_day.items())
    ) or "<p>No events.</p>"

    rows = "".join(
        f"<tr><td>{e['time']:%Y-%m-%d %H:%M:%S}</td><td>{esc(e['event'])}</td>"
        f"<td style='color:{sev_color.get(e['severity'], '#555')};font-weight:600'>{e['severity']}</td>"
        f"<td><code>{esc(e['file'])}</code></td><td><code>{esc(e['new_hash'][:16])}</code></td></tr>"
        for e in list(reversed(ordered))[:max_rows]
    ) or "<tr><td colspan=5>No changes recorded.</td></tr>"

    top = "".join(f"<li><code>{esc(f)}</code> - {n} change(s)</li>" for f, n in top_files) or "<li>None</li>"
    errs = "".join(f"<li>{m['time']:%Y-%m-%d %H:%M:%S} - {esc(m['message'])}</li>" for m in errors[-20:]) \
        or "<li>No errors recorded.</li>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FileWatch Integrity Report</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0b1120; color:#e5e7eb; margin:0; padding:32px; }}
main {{ max-width: 960px; margin: auto; }}
h1 {{ margin-bottom: 4px; }} h2 {{ margin-top: 32px; border-bottom: 1px solid #293957; padding-bottom: 6px; }}
.meta {{ color:#94a3b8; }}
.status {{ padding:14px 18px; border-radius:10px; background:{colors[verdict]}22; border-left:6px solid {colors[verdict]}; margin:18px 0; }}
.cards {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:12px; }}
.card {{ background:#172238; border:1px solid #293957; border-radius:12px; padding:16px; text-align:center; }}
.num {{ font-size: 32px; font-weight: 700; color:#60a5fa; }}
table {{ width:100%; border-collapse: collapse; font-size: 14px; }}
th, td {{ text-align:left; padding:8px; border-bottom:1px solid #293957; }}
th {{ color:#94a3b8; }}
code {{ color:#93c5fd; }}
.bar-row {{ display:flex; align-items:center; gap:10px; margin:6px 0; }}
.bar-row span {{ width:100px; color:#94a3b8; }}
.bar {{ height:14px; background:#3b82f6; border-radius:4px; min-width:4px; }}
footer {{ margin-top:40px; color:#64748b; font-size:13px; }}
</style></head>
<body><main>
<h1>🛡️ FileWatch Integrity Report</h1>
<div class="meta">Generated {datetime.now():%Y-%m-%d %H:%M:%S} · Period: {esc(period)} · Baseline signature: {esc(baseline_status)}</div>
<div class="status"><b>{verdict}</b> - {esc(advice)}</div>
<h2>Summary</h2>
<div class="cards">{cards}</div>
<p>Total changes: <b>{len(events)}</b> · High/critical: <b>{high}</b></p>
<h2>Changes per day</h2>{bars}
<h2>Most changed files</h2><ol>{top}</ol>
<h2>Latest changes</h2>
<table><tr><th>Time</th><th>Type</th><th>Severity</th><th>File</th><th>New SHA-256</th></tr>{rows}</table>
<h2>Monitoring errors</h2><ul>{errs}</ul>
<footer>Generated by FileWatch from filewatch.log. SHA-256 values are evidence for incident investigation.</footer>
</main></body></html>
"""


def generate_report(events, messages, out_dir, fmt="html", baseline_status="unknown"):
    """Write the report to out_dir and return its path."""

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "md":
        path = out_dir / f"integrity_report_{stamp}.md"
        path.write_text(report_markdown(events, messages, baseline_status), encoding="utf-8")
    else:
        path = out_dir / f"integrity_report_{stamp}.html"
        path.write_text(report_html(events, messages, baseline_status), encoding="utf-8")

    return path
