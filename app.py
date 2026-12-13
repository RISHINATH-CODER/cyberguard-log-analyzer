import io
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from detector import analyze_events
from log_parser import parse_log_line
from report_generator import write_csv_report, write_json_report

st.set_page_config(
    page_title="CyberGuard | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp { background: #0b1020; color: #e8edf7; }
    [data-testid="stSidebar"] { background: #10182b; }
    [data-testid="stMetric"] {
        background: #131f35; border: 1px solid #243653;
        padding: 16px; border-radius: 12px;
    }
    [data-testid="stMetricValue"] { color: #f4f7ff; }
    .cg-subtitle { color: #9fb0ca; margin-top: -12px; }
    .cg-card {
        background: #131f35; border: 1px solid #243653;
        border-radius: 12px; padding: 16px; margin-bottom: 8px;
    }
    div[data-testid="stFileUploader"] {
        background: #131f35; border: 1px dashed #385176;
        border-radius: 12px; padding: 12px;
    }
    .stButton button, .stDownloadButton button {
        border-radius: 8px; font-weight: 600;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ CyberGuard")
st.markdown('<p class="cg-subtitle">Security Log Analyzer · Defensive monitoring workspace</p>', unsafe_allow_html=True)

with st.sidebar:
    st.header("Analysis settings")
    threshold = st.slider("Failed-login alert threshold", min_value=2, max_value=20, value=5)
    st.caption("An alert is raised when the same source IP and username reach this count.")
    st.divider()
    st.markdown("**Data source**")
    use_sample = st.toggle("Use included sample log", value=True)
    uploaded = st.file_uploader("Or upload a log file", type=["log", "txt", "csv"])
    st.divider()
    st.caption("CyberGuard analyzes only the file selected here. Use logs you own or are authorized to review.")

def read_events(text: str):
    events, unparsed = [], 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        event = parse_log_line(line, line_number)
        if event is None:
            unparsed += 1
        else:
            events.append(event)
    return events, unparsed

source_name = None
raw_text = ""
if uploaded is not None:
    raw_text = uploaded.getvalue().decode("utf-8", errors="replace")
    source_name = uploaded.name
elif use_sample:
    sample_path = Path(__file__).parent / "sample_logs" / "sample.log"
    raw_text = sample_path.read_text(encoding="utf-8")
    source_name = "sample_logs/sample.log"

if not raw_text:
    st.info("Choose a log file in the sidebar or turn on the included sample log to begin.")
    st.stop()

events, unparsed_count = read_events(raw_text)
findings = analyze_events(events, threshold=threshold)
df = pd.DataFrame(events)

failed_count = sum(1 for event in events if event.get("event") == "login_failed")
critical_count = sum(1 for item in findings if item.get("severity") == "HIGH")
unique_sources = len({e.get("src_ip") for e in events if e.get("src_ip") not in (None, "", "unknown")})

st.caption(f"Analyzing: **{source_name}** · {len(events)} parsed events · {unparsed_count} unparsed lines")

m1, m2, m3, m4 = st.columns(4)
m1.metric("Events analyzed", f"{len(events):,}")
m2.metric("Failed logins", f"{failed_count:,}")
m3.metric("Security findings", f"{len(findings):,}")
m4.metric("High-severity indicators", f"{critical_count:,}")

st.divider()
left, right = st.columns([1.35, 1])
with left:
    st.subheader("Event activity")
    if not df.empty:
        activity = df.copy()
        activity["timestamp"] = pd.to_datetime(activity["timestamp"], errors="coerce", utc=True)
        activity = activity.dropna(subset=["timestamp"])
        if not activity.empty:
            activity["time"] = activity["timestamp"].dt.strftime("%H:%M")
            chart_data = activity.groupby(["time", "level"], as_index=False).size()
            fig = px.bar(chart_data, x="time", y="size", color="level",
                         labels={"time": "Time (UTC)", "size": "Events", "level": "Log level"},
                         template="plotly_dark", barmode="stack")
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                              margin=dict(l=10, r=10, t=20, b=10), legend_title_text="")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No valid timestamps available for the activity chart.")
    else:
        st.info("No events were parsed from this file.")

with right:
    st.subheader("Event levels")
    if not df.empty:
        level_data = df["level"].value_counts().rename_axis("level").reset_index(name="count")
        fig2 = px.pie(level_data, names="level", values="count", hole=0.62,
                      template="plotly_dark")
        fig2.update_layout(paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=5, r=5, t=20, b=5),
                           legend_title_text="")
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("No event-level data.")

st.divider()
st.subheader("Security findings")
if findings:
    findings_df = pd.DataFrame(findings)
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings_df["_order"] = findings_df["severity"].map(severity_order).fillna(3)
    findings_df = findings_df.sort_values("_order").drop(columns=["_order"])
    st.dataframe(
        findings_df[["severity", "title", "description", "count", "src_ip", "user"]],
        use_container_width=True, hide_index=True
    )
else:
    st.success("No findings matched the current detection rules and threshold.")

with st.expander("Explore parsed log events"):
    if not df.empty:
        st.dataframe(df[["timestamp", "level", "event", "user", "src_ip", "message"]],
                     use_container_width=True, hide_index=True)
    else:
        st.write("No parsed events.")

with st.expander("About this analysis"):
    st.write(
        "CyberGuard uses simple, explainable rules. Repeated failed logins are grouped "
        "by source IP and username. Selected keywords are flagged for human review. "
        "A finding is an indicator, not proof of compromise; false positives and missed "
        "events are possible. The current parser supports the documented timestamped "
        "format rather than every operating-system log format."
    )

st.divider()
st.subheader("Export reports")
json_buffer = io.BytesIO()
import json
json_buffer.write(json.dumps({
    "tool": "CyberGuard",
    "source": source_name,
    "summary": {
        "parsed_events": len(events),
        "unparsed_lines": unparsed_count,
        "findings": len(findings),
        "failed_logins": failed_count,
    },
    "findings": findings,
}, indent=2).encode("utf-8"))
csv_buffer = io.StringIO()
pd.DataFrame(findings).to_csv(csv_buffer, index=False)
c1, c2 = st.columns(2)
with c1:
    st.download_button("⬇ Download JSON report", data=json_buffer.getvalue(),
                       file_name="cyberguard_report.json", mime="application/json",
                       use_container_width=True)
with c2:
    st.download_button("⬇ Download CSV findings", data=csv_buffer.getvalue(),
                       file_name="cyberguard_findings.csv", mime="text/csv",
                       use_container_width=True)

st.caption("CyberGuard · Local analysis · No log data is uploaded to a CyberGuard server.")
