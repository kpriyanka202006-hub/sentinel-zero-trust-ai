
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent

AUDIT_FILE = Path(
    os.getenv("SENTINEL_AUDIT_LOG", str(ROOT / "audit.jsonl"))
)

st.set_page_config(
    page_title="SENTINEL | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# --------------------------------------------------
# STYLING
# --------------------------------------------------

st.markdown("""
<style>
.stApp {
    background-color: #080e1b;
    color: #e5eaf3;
}
[data-testid="stSidebar"] {
    background-color: #101a2b;
}
[data-testid="stMetric"] {
    background-color: #121d30;
    border: 1px solid #263750;
    padding: 18px;
    border-radius: 10px;
}
[data-testid="stMetricValue"] {
    color: #62d6c5;
}
h1, h2, h3 {
    color: #edf3ff;
}
div.stButton > button {
    border-radius: 8px;
    border: 1px solid #38516f;
}
.small-muted {
    color: #91a2bb;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# DATA LOADING
# --------------------------------------------------

def load_records():
    records = []

    if not AUDIT_FILE.exists():
        return records

    try:
        with AUDIT_FILE.open("r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return records

    return records


def safe(value, limit=100):
    if value is None:
        return ""
    return str(value)[:limit]


def severity(record):
    decision = str(record.get("decision", "")).upper()
    reason = str(record.get("reason", "")).lower()
    flag = str(record.get("flag", "")).lower()

    if any(word in reason + " " + flag for word in
           ["injection", "exfiltration", "credential theft",
            "privilege escalation", "forged credential"]):
        return "HIGH"

    if decision == "BLOCK":
        return "MEDIUM"

    if decision == "STEP_UP":
        return "MEDIUM"

    if decision == "MONITOR":
        return "LOW"

    return "INFO"


def make_dataframe(records):
    rows = []

    for record in records:
        rows.append({
            "Time": safe(record.get("ts"), 25),
            "Agent": safe(record.get("agent")),
            "Tool": safe(record.get("tool")),
            "Decision": safe(record.get("decision")),
            "Severity": severity(record),
            "Reason": safe(record.get("reason")),
        })

    return pd.DataFrame(rows)


# --------------------------------------------------
# AUDIT VERIFICATION
# --------------------------------------------------

def verify_audit():
    command = [
        sys.executable,
        "-m",
        "mybroker.verify",
        str(AUDIT_FILE),
    ]

    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        output = (result.stdout + "\n" + result.stderr).strip()

        return result.returncode == 0, output

    except Exception as error:
        return False, str(error)


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.markdown("# 🛡️ SENTINEL")
st.sidebar.caption("SECURITY OPERATIONS CENTER")
st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Overview",
        "Live Threat Monitor",
        "Agent & Tool Activity",
        "Audit Integrity",
    ],
)

st.sidebar.divider()

auto_refresh = st.sidebar.toggle(
    "Live refresh (5 seconds)",
    value=False,
)

if st.sidebar.button("↻ Refresh data", width="stretch"):
    st.cache_data.clear()

st.sidebar.divider()
st.sidebar.markdown("### SYSTEM INFORMATION")
st.sidebar.caption("Audit source")

st.sidebar.code(str(AUDIT_FILE), language=None)

if AUDIT_FILE.exists():
    st.sidebar.caption(
        f"File size: {AUDIT_FILE.stat().st_size:,} bytes"
    )
else:
    st.sidebar.warning("Audit file not found")


# --------------------------------------------------
# DASHBOARD CONTENT
# --------------------------------------------------

def render_dashboard():

    records = load_records()
    df = make_dataframe(records)

    total = len(records)

    decisions = Counter(
        str(r.get("decision", "UNKNOWN")).upper()
        for r in records
    )

    agents = Counter(
        str(r.get("agent", "Unknown"))
        for r in records
    )

    tools = Counter(
        str(r.get("tool", "Unknown"))
        for r in records
    )

    severities = Counter(severity(r) for r in records)

    # ----------------------------------------------
    # OVERVIEW
    # ----------------------------------------------

    if page == "Overview":

        st.title("🛡️ Security Operations Center")
        st.caption("SENTINEL · Agentic AI Security Monitoring")

        st.divider()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Events", total)
        c2.metric("Blocked", decisions["BLOCK"])
        c3.metric("Monitored", decisions["MONITOR"])
        c4.metric("Step-up", decisions["STEP_UP"])

        st.divider()

        left, right = st.columns(2)

        with left:
            st.subheader("Security Decisions")

            if decisions:
                chart = pd.DataFrame({
                    "Decision": list(decisions.keys()),
                    "Events": list(decisions.values()),
                }).set_index("Decision")

                st.bar_chart(chart)
            else:
                st.info("No audit events available.")

        with right:
            st.subheader("Agent Activity")

            if agents:
                chart = pd.DataFrame({
                    "Agent": list(agents.keys()),
                    "Events": list(agents.values()),
                }).set_index("Agent")

                st.bar_chart(chart)
            else:
                st.info("No agent activity available.")

        st.divider()
        st.subheader("Recent Security Events")

        if not df.empty:
            st.dataframe(
                df.tail(15).iloc[::-1],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Waiting for audit events.")

    # ----------------------------------------------
    # LIVE THREAT MONITOR
    # ----------------------------------------------

    elif page == "Live Threat Monitor":

        st.title("⚡ Live Threat Monitor")
        st.caption("Real-time broker audit event monitoring")

        st.divider()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Events", total)
        c2.metric("High Severity", severities["HIGH"])
        c3.metric("Medium Severity", severities["MEDIUM"])
        c4.metric("Blocked", decisions["BLOCK"])

        st.divider()

        st.subheader("Recent Events")

        if not df.empty:
            st.dataframe(
                df.tail(100).iloc[::-1],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No security events have been recorded yet.")

        st.divider()
        st.subheader("High Severity Events")

        if not df.empty:
            high = df[df["Severity"] == "HIGH"]

            if not high.empty:
                st.dataframe(
                    high.iloc[::-1],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("No high-severity events detected.")
        else:
            st.info("Waiting for audit events.")

    # ----------------------------------------------
    # AGENT AND TOOL ACTIVITY
    # ----------------------------------------------

    elif page == "Agent & Tool Activity":

        st.title("👥 Agent & Tool Activity")
        st.caption("Activity breakdown across agents and tools")

        st.divider()

        c1, c2 = st.columns(2)

        with c1:
            st.subheader("Agent Activity")

            if agents:
                chart = pd.DataFrame({
                    "Agent": list(agents.keys()),
                    "Events": list(agents.values()),
                }).set_index("Agent")

                st.bar_chart(chart)
            else:
                st.info("No agent data available.")

        with c2:
            st.subheader("Tool Usage")

            if tools:
                chart = pd.DataFrame({
                    "Tool": list(tools.keys()),
                    "Calls": list(tools.values()),
                }).set_index("Tool")

                st.bar_chart(chart)
            else:
                st.info("No tool data available.")

        st.divider()
        st.subheader("Agent / Tool Event Details")

        if not df.empty:
            st.dataframe(
                df[["Agent", "Tool", "Decision", "Severity"]],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No activity available.")

    # ----------------------------------------------
    # AUDIT INTEGRITY
    # ----------------------------------------------

    elif page == "Audit Integrity":

        st.title("🔐 Audit Integrity")
        st.caption("HMAC-SHA256 tamper-evident audit verification")

        st.divider()

        c1, c2 = st.columns(2)

        c1.metric("Audit Records", total)

        if AUDIT_FILE.exists():
            c2.metric(
                "Audit File Size",
                f"{AUDIT_FILE.stat().st_size:,} bytes",
            )
        else:
            c2.metric("Audit File Size", "Unavailable")

        st.divider()

        st.subheader("Verify Audit Integrity")

        st.write(
            "Run the actual Sentinel HMAC verifier against "
            "the selected audit log."
        )

        if st.button("🔍 Verify Audit Integrity", type="primary"):
            with st.spinner("Verifying audit records..."):
                valid, output = verify_audit()

            if valid:
                st.success("AUDIT INTEGRITY: VALID")
            else:
                st.error("AUDIT INTEGRITY: INVALID")

            st.code(output or "No verifier output.")

        st.divider()

        st.subheader("Audit File Information")
        st.code(str(AUDIT_FILE), language=None)

        if AUDIT_FILE.exists():
            st.caption(
                f"Last modified: "
                f"{datetime.fromtimestamp(AUDIT_FILE.stat().st_mtime)}"
            )
        else:
            st.warning("Audit log does not exist.")


# --------------------------------------------------
# REFRESHABLE DASHBOARD CONTENT
# --------------------------------------------------

st.caption(
    "SENTINEL SECURITY OPERATIONS CENTER · "
    "Powered by broker audit records"
)

@st.fragment(run_every=5 if auto_refresh else None)
def dashboard_fragment():
    render_dashboard()

dashboard_fragment()
