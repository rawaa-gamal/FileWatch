"""FileWatch Security Dashboard (Week 4).

Run with:  python -m streamlit run dashboard.py
"""

from datetime import date, timedelta
from pathlib import Path
from datetime import datetime

import pandas as pd
import streamlit as st

import integrity
import reports


BASE_DIR = Path(__file__).resolve().parent
TEST_FOLDER = BASE_DIR / "test_folder"
BASELINE_FILE = BASE_DIR / "baseline.json"
APP_LOG_FILE = BASE_DIR / "filewatch.log"
DB_FILE = BASE_DIR / "events.db"
REPORTS_DIR = BASE_DIR / "reports"
KEY_FILE = BASE_DIR / ".filewatch.key"
CONFIG = integrity.load_config(BASE_DIR / "config.json")

TYPE_COLORS = {
    "NEW": "#f59e0b",
    "MODIFIED": "#ef4444",
    "DELETED": "#a855f7",
    "BASELINE TAMPERED": "#ec4899",
}


st.set_page_config(
    page_title="FileWatch Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)


st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #e5e7eb;
}

h1, h2, h3 {
    color: #ffffff;
}

[data-testid="stMetricLabel"] p {
    color: #94a3b8;
}

[data-testid="stMetric"] {
    background-color: #172238;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #293957;
}

[data-testid="stMetricValue"] {
    color: #60a5fa;
}

div.stButton > button, div.stDownloadButton > button {
    background-color: #2563eb;
    color: white;
    border-radius: 8px;
    border: none;
    padding: 8px 18px;
}

div.stButton > button:hover, div.stDownloadButton > button:hover {
    background-color: #1d4ed8;
    color: white;
}
</style>
""", unsafe_allow_html=True)


# ==============================
# DATA LOADING
# ==============================

def load_history():
    """Sync filewatch.log into SQLite, then return (all events, log messages)."""

    messages = []

    try:
        reports.import_log(DB_FILE, APP_LOG_FILE)
        _, messages = reports.parse_log(APP_LOG_FILE)
        events = reports.query_events(DB_FILE)

    except Exception as error:
        st.warning(f"Could not read the event history: {error}")
        events = []

    return events, messages


def current_file_status():
    """Compare the folder right now with the baseline (like `python main.py check`)."""

    try:
        baseline = integrity.load_baseline(BASELINE_FILE)
    except (OSError, ValueError):
        baseline = {}

    current = integrity.build_snapshot(TEST_FOLDER, CONFIG["ignore"])

    if current is None:
        return None

    changes = integrity.compare(baseline, current)
    status = {p: "SAFE" for p in current}
    status.update({p: "NEW" for p in changes["added"]})
    status.update({p: "MODIFIED" for p in changes["modified"]})
    status.update({p: "DELETED" for p in changes["deleted"]})

    rows = []
    for path, state in sorted(status.items()):
        info = current.get(path) or baseline.get(path) or {}
        rows.append({
            "File": path,
            "Status": state,
            "Severity": reports.severity_of(state) if state != "SAFE" else "SAFE",
            "Size (bytes)": info.get("size"),
            "Current SHA-256": current[path]["hash"] if path in current else "N/A",
        })

    return rows


def baseline_signature():
    try:
        key = integrity.load_or_create_key(KEY_FILE)
        return integrity.verify_baseline(BASELINE_FILE, key)
    except OSError:
        return "unknown"


events, messages = load_history()
df = pd.DataFrame(events, columns=["time", "event", "file", "severity", "old_hash", "new_hash"])


# ==============================
# HEADER
# ==============================

st.title("🛡️ FileWatch")
st.subheader("File Integrity Monitoring Dashboard")

st.caption(
    "Change history, integrity reports and SHA-256 evidence "
    "from filewatch.log."
)

if st.button("🔄 Refresh Dashboard"):
    st.rerun()

signature = baseline_signature()

if signature == "tampered":
    st.error("🚨 CRITICAL: baseline.json was modified outside FileWatch. Results cannot be trusted.")
elif signature == "missing":
    st.warning("⚠️ Baseline is not signed yet. Run: python main.py baseline")
else:
    st.success("🔐 Baseline HMAC signature is valid.")


# ==============================
# SIDEBAR FILTERS (SQLite)
# ==============================

st.sidebar.header("🔎 Filters")

if df.empty:
    first_day = last_day = date.today()
else:
    first_day = df["time"].min().date()
    last_day = df["time"].max().date()

date_range = st.sidebar.date_input(
    "Date range",
    value=(max(first_day, last_day - timedelta(days=30)), last_day),
    min_value=first_day,
    max_value=max(last_day, date.today()),
)

selected_types = st.sidebar.multiselect(
    "Change type",
    reports.EVENT_TYPES,
    default=reports.EVENT_TYPES,
)

file_search = st.sidebar.text_input("File name contains")

start, end = (date_range if isinstance(date_range, tuple) and len(date_range) == 2
              else (first_day, last_day))

filtered = pd.DataFrame(
    reports.query_events(DB_FILE, start, end, selected_types or None, file_search or None)
    if DB_FILE.exists() else [],
    columns=df.columns,
)

st.sidebar.caption(f"Showing {len(filtered)} of {len(df)} events")


# ==============================
# CURRENT FILE STATUS
# ==============================

st.divider()
st.subheader("📁 Current Integrity Status")

file_rows = current_file_status()

if file_rows is None:
    st.error("Test folder does not exist. Please check your project.")
else:
    status_counts = pd.Series([r["Status"] for r in file_rows]).value_counts()

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Files", len(file_rows))
    c2.metric("Safe", int(status_counts.get("SAFE", 0)))
    c3.metric("Modified", int(status_counts.get("MODIFIED", 0)))
    c4.metric("New", int(status_counts.get("NEW", 0)))
    c5.metric("Deleted", int(status_counts.get("DELETED", 0)))

    with st.expander("Show every monitored file"):
        st.dataframe(file_rows, use_container_width=True, hide_index=True)


# ==============================
# CHANGE HISTORY: COUNTS BY TYPE
# ==============================

st.divider()
st.subheader("📊 Change History")

counts = filtered["event"].value_counts()

k1, k2, k3, k4, k5 = st.columns(5)
k1.metric("Total Changes", len(filtered))
k2.metric("🟠 New", int(counts.get("NEW", 0)))
k3.metric("🔴 Modified", int(counts.get("MODIFIED", 0)))
k4.metric("🟣 Deleted", int(counts.get("DELETED", 0)))
k5.metric("🚨 Tampered", int(counts.get("BASELINE TAMPERED", 0)))

if filtered.empty:
    st.info("No change events for these filters yet. Run `python main.py watch` and edit a file.")
else:
    left, right = st.columns([2, 1])

    with left:
        span = filtered["time"].max() - filtered["time"].min()
        freq, label = (("10s", "10 seconds") if span <= pd.Timedelta(minutes=15)
                       else ("min", "minute") if span <= pd.Timedelta(hours=3)
                       else ("h", "hour") if span <= pd.Timedelta(days=3)
                       else ("D", "day"))
        st.markdown(f"**⏱️ Timeline (changes per {label})**")
        timeline = (
            filtered.assign(bucket=filtered["time"].dt.floor(freq))
            .groupby(["bucket", "event"]).size()
            .unstack(fill_value=0)
        )
        # include empty time slots so gaps are visible, and use text labels
        # so the bars are drawn wide
        full_range = pd.date_range(timeline.index.min(), timeline.index.max(), freq=freq)
        if len(full_range) <= 200:
            timeline = timeline.reindex(full_range, fill_value=0)
        fmt = {"10s": "%H:%M:%S", "min": "%H:%M", "h": "%m-%d %H:00", "D": "%Y-%m-%d"}[freq]
        timeline.index = timeline.index.strftime(fmt)
        st.bar_chart(
            timeline,
            color=[TYPE_COLORS[c] for c in timeline.columns],
        )

    with right:
        st.markdown("**Counts by type**")
        by_type = counts.reindex(reports.EVENT_TYPES, fill_value=0)
        st.bar_chart(by_type, color="#3b82f6", horizontal=True)

    st.markdown("**🔥 Most changed files**")
    st.dataframe(
        filtered["file"].value_counts().head(5).rename_axis("File").reset_index(name="Changes"),
        use_container_width=True, hide_index=True,
    )


# ==============================
# LATEST CHANGES
# ==============================

st.divider()
st.subheader("🚨 Latest Changes")

if filtered.empty:
    st.info("No security events recorded yet.")
else:
    latest = filtered.head(25).rename(columns={
        "time": "Time", "event": "Event", "file": "File", "severity": "Severity",
        "old_hash": "Old SHA-256", "new_hash": "New SHA-256",
    })
    st.dataframe(latest, use_container_width=True, hide_index=True)


# ==============================
# MONITORING ERRORS
# ==============================

errors = [m for m in messages if m["level"] in ("ERROR", "CRITICAL")]

if errors:
    st.divider()
    st.subheader("⚠️ Monitoring Errors")
    st.dataframe(pd.DataFrame(errors[-20:]).iloc[::-1], use_container_width=True, hide_index=True)


# ==============================
# INTEGRITY REPORT
# ==============================

st.divider()
st.subheader("📝 Integrity Report")
st.caption("Builds a report from filewatch.log and saves it in the reports/ folder.")

log_events, log_messages = reports.parse_log(APP_LOG_FILE)

b1, b2 = st.columns(2)

with b1:
    if st.button("📄 Generate HTML report"):
        path = reports.generate_report(log_events, log_messages, REPORTS_DIR, "html", signature)
        st.success(f"Saved: reports/{path.name}")
        st.download_button("⬇️ Download HTML report", path.read_bytes(),
                           file_name=path.name, mime="text/html")

with b2:
    if st.button("📝 Generate Markdown report"):
        path = reports.generate_report(log_events, log_messages, REPORTS_DIR, "md", signature)
        st.success(f"Saved: reports/{path.name}")
        st.download_button("⬇️ Download Markdown report", path.read_bytes(),
                           file_name=path.name, mime="text/markdown")


# ==============================
# FOOTER
# ==============================

st.divider()

st.caption(
    "FILEWATCH | SHA-256 File Integrity Monitoring System"
)

st.caption(
    f"Last dashboard refresh: "
    f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
)
