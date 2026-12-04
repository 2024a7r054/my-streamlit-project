
import hashlib
import io
import json
import os
import platform
import socket
import sqlite3
import uuid
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import psutil
import streamlit as st

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)

# =====================================================
# 1. PAGE SETTINGS AND PROFESSIONAL DARK THEME
# =====================================================

st.set_page_config(
    page_title="Endpoint Forensic Triage Kit",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.stApp {
    background-color: #08111f;
    color: #e5edf7;
}

[data-testid="stSidebar"] {
    background-color: #0d1929;
    border-right: 1px solid #20334d;
}

[data-testid="stMetric"] {
    background: linear-gradient(135deg, #11243a, #102033);
    border: 1px solid #25415f;
    padding: 14px;
    border-radius: 12px;
}

div[data-testid="stMetricValue"] {
    color: #54c7ff;
}

.main-title {
    font-size: 2rem;
    font-weight: 800;
    color: #eaf5ff;
}
</style>
""", unsafe_allow_html=True)

st.markdown(
    '<div class="main-title">🛡️ Endpoint Forensic Snapshot & Triage Kit</div>',
    unsafe_allow_html=True
)

st.caption(
    "Professional Educational Prototype | Windows | Python + Streamlit"
)

st.info(
    "Use this application only on computers you own "
    "or are authorized to examine."
)

DB_PATH = "forensic_history.db"


# =====================================================
# 2. DATABASE AND HELPER FUNCTIONS
# =====================================================

def utc_now():
    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )


def get_connection():
    conn = sqlite3.connect(
        DB_PATH,
        check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    return conn


def init_db():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                status TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                data_json TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                added_at TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                notes TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                event_time TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL
            )
        """)

        conn.commit()


def add_event(case_id, event_type, description):

    with get_connection() as conn:

        conn.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                case_id,
                utc_now(),
                event_type,
                description
            )
        )

        conn.commit()


def get_cases():

    with get_connection() as conn:

        rows = conn.execute(
            "SELECT * FROM cases ORDER BY started_at DESC"
        ).fetchall()

    return [dict(row) for row in rows]


def get_case_snapshots(case_id):

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT * FROM snapshots
            WHERE case_id=?
            ORDER BY collected_at DESC
            """,
            (case_id,)
        ).fetchall()

    result = []

    for row in rows:

        item = dict(row)

        item["data"] = json.loads(
            item.pop("data_json")
        )

        result.append(item)

    return result


def get_case_events(case_id):

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT event_time, event_type, description
            FROM events
            WHERE case_id=?
            ORDER BY event_time DESC
            """,
            (case_id,)
        ).fetchall()

    return [dict(row) for row in rows]


def get_case_evidence(case_id):

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT * FROM evidence
            WHERE case_id=?
            ORDER BY added_at DESC
            """,
            (case_id,)
        ).fetchall()

    return [dict(row) for row in rows]


# =====================================================
# 3. SYSTEM INFORMATION COLLECTION
# =====================================================

def collect_system_info():

    memory = psutil.virtual_memory()

    try:

        disk = psutil.disk_usage(
            os.path.abspath(os.sep)
        )

        disk_data = {
            "total_gb": round(
                disk.total / (1024 ** 3), 2
            ),

            "used_gb": round(
                disk.used / (1024 ** 3), 2
            ),

            "free_gb": round(
                disk.free / (1024 ** 3), 2
            ),

            "used_percent": float(disk.percent)
        }

    except OSError:

        disk_data = {}

    return {

        "collected_at": utc_now(),

        "hostname": socket.gethostname(),

        "operating_system": platform.system(),

        "os_version": platform.version(),

        "architecture": platform.machine(),

        "python_version": platform.python_version(),

        "cpu_cores": psutil.cpu_count(),

        "cpu_usage_percent": float(
            psutil.cpu_percent(interval=0.4)
        ),

        "ram_total_gb": round(
            memory.total / (1024 ** 3), 2
        ),

        "ram_used_percent": float(memory.percent),

        "disk": disk_data
    }


# =====================================================
# 4. RUNNING PROCESS ANALYSIS
# =====================================================

def collect_processes():

    rows = []

    for proc in psutil.process_iter(
        [
            "pid",
            "name",
            "username",
            "status",
            "memory_percent",
            "exe"
        ]
    ):

        try:

            info = proc.info

            rows.append({

                "PID": info.get("pid"),

                "Name": info.get("name") or "",

                "Username": info.get("username") or "",

                "Status": info.get("status") or "",

                "Memory Percent": round(
                    float(info.get("memory_percent") or 0),
                    2
                ),

                "Executable": info.get("exe") or ""

            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):

            continue

    return rows


# =====================================================
# 5. NETWORK CONNECTION ANALYSIS
# =====================================================

def collect_network():

    rows = []

    try:

        connections = psutil.net_connections(
            kind="inet"
        )

    except (psutil.AccessDenied, OSError):

        return rows

    for item in connections:

        local = ""

        remote = ""

        if item.laddr:

            local = (
                f"{item.laddr.ip}:"
                f"{item.laddr.port}"
            )

        if item.raddr:

            remote = (
                f"{item.raddr.ip}:"
                f"{item.raddr.port}"
            )

        process_name = ""

        if item.pid:

            try:

                process_name = psutil.Process(
                    item.pid
                ).name()

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ):

                pass

        rows.append({

            "PID": item.pid,

            "Process": process_name,

            "Local Address": local,

            "Remote Address": remote,

            "Status": item.status or ""

        })

    return rows


# =====================================================
# 6. SNAPSHOT COLLECTION AND STORAGE
# =====================================================

def create_snapshot():

    return {

        "system": collect_system_info(),

        "processes": collect_processes(),

        "network": collect_network()

    }


def save_snapshot(case_id, snapshot):

    snapshot_id = str(uuid.uuid4())

    collected_at = snapshot["system"]["collected_at"]

    with get_connection() as conn:

        conn.execute(
            """
            INSERT INTO snapshots
            VALUES (?, ?, ?, ?)
            """,
            (
                snapshot_id,
                case_id,
                collected_at,
                json.dumps(
                    snapshot,
                    ensure_ascii=False,
                    default=str
                )
            )
        )

        conn.commit()

    add_event(
        case_id,
        "Snapshot",
        f"System snapshot collected ({snapshot_id[:8]})."
    )

    return snapshot_id


# =====================================================
# 7. SYSTEM HEALTH SCORE
# =====================================================

def calculate_health(system):

    cpu = float(
        system.get("cpu_usage_percent", 0)
    )

    ram = float(
        system.get("ram_used_percent", 0)
    )

    disk = float(
        system.get("disk", {}).get(
            "used_percent", 0
        )
    )

    score = 100

    score -= 25 if cpu >= 90 else 12 if cpu >= 75 else 0

    score -= 25 if ram >= 90 else 12 if ram >= 80 else 0

    score -= 25 if disk >= 95 else 12 if disk >= 85 else 0

    score = max(0, min(100, score))

    if score >= 80:

        label = "Healthy"

    elif score >= 55:

        label = "Needs attention"

    else:

        label = "Review recommended"

    return score, label


# =====================================================
# 8. PDF INVESTIGATION REPORT
# =====================================================

def make_pdf(case, snapshots, events, evidence):

    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#123451"),
            fontSize=18,
            spaceAfter=12
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallText",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10
        )
    )

    story = [

        Paragraph(
            "Endpoint Forensic Investigation Report",
            styles["ReportTitle"]
        ),

        Paragraph(
            "Educational Prototype Report",
            styles["Italic"]
        ),

        Spacer(1, 10),

        Paragraph(
            f"<b>Case ID:</b> {case['case_id']}",
            styles["BodyText"]
        ),

        Paragraph(
            f"<b>Case title:</b> {case['title']}",
            styles["BodyText"]
        ),

        Paragraph(
            f"<b>Started:</b> {case['started_at']}",
            styles["BodyText"]
        ),

        Paragraph(
            f"<b>Ended:</b> {case.get('ended_at') or 'Still open'}",
            styles["BodyText"]
        ),

        Paragraph(
            f"<b>Generated:</b> {utc_now()}",
            styles["BodyText"]
        ),

        Spacer(1, 12)
    ]

    if snapshots:

        latest = snapshots[0]["data"]

        system = latest["system"]

        score, label = calculate_health(system)

        story.append(
            Paragraph(
                "Latest System Snapshot",
                styles["Heading2"]
            )
        )

        rows = [

            ["Item", "Value"],

            ["Hostname", system.get("hostname", "")],

            ["Operating System", system.get("operating_system", "")],

            ["OS Version", system.get("os_version", "")],

            [
                "CPU Usage",
                f"{system.get('cpu_usage_percent', 0):.1f}%"
            ],

            [
                "RAM Usage",
                f"{system.get('ram_used_percent', 0):.1f}%"
            ],

            [
                "Disk Usage",
                f"{system.get('disk', {}).get('used_percent', 0):.1f}%"
            ],

            ["Health Score", f"{score}/100 - {label}"],

            [
                "Processes",
                str(len(latest.get("processes", [])))
            ],

            [
                "Network Rows",
                str(len(latest.get("network", [])))
            ]

        ]

        table = Table(
            rows,
            colWidths=[55 * mm, 110 * mm],
            repeatRows=1
        )

        table.setStyle(
            TableStyle([

                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#123451")
                ),

                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),

                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.grey
                ),

                (
                    "BACKGROUND",
                    (0, 1),
                    (-1, -1),
                    colors.HexColor("#f2f6fa")
                ),

                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    8
                ),

                (
                    "PADDING",
                    (0, 0),
                    (-1, -1),
                    6
                )

            ])
        )

        story.extend([
            table,
            Spacer(1, 12)
        ])

    story.append(
        Paragraph(
            "Evidence Register",
            styles["Heading2"]
        )
    )

    if evidence:

        ev_rows = [
            [
                "Evidence ID",
                "Filename",
                "Size",
                "SHA-256"
            ]
        ]

        for item in evidence:

            ev_rows.append([

                item["evidence_id"][:8],

                item["filename"],

                str(item["file_size"]),

                item["sha256"]

            ])

        ev_table = Table(
            ev_rows,
            colWidths=[
                22 * mm,
                45 * mm,
                25 * mm,
                73 * mm
            ],
            repeatRows=1
        )

        ev_table.setStyle(
            TableStyle([

                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#123451")
                ),

                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),

                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.35,
                    colors.grey
                ),

                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    6.5
                ),

                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                )

            ])
        )

        story.extend([
            ev_table,
            Spacer(1, 10)
        ])

    else:

        story.append(
            Paragraph(
                "No evidence files registered.",
                styles["BodyText"]
            )
        )

    story.append(
        Paragraph(
            "Forensic Timeline",
            styles["Heading2"]
        )
    )

    if events:

        event_rows = [
            ["UTC Time", "Type", "Description"]
        ]

        for event in events:

            event_rows.append([

                event["event_time"],

                event["event_type"],

                event["description"]

            ])

        event_table = Table(
            event_rows,
            colWidths=[
                43 * mm,
                25 * mm,
                97 * mm
            ],
            repeatRows=1
        )

        event_table.setStyle(
            TableStyle([

                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#123451")
                ),

                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),

                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.35,
                    colors.grey
                ),

                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    6.5
                )

            ])
        )

        story.append(event_table)

    else:

        story.append(
            Paragraph(
                "No timeline events recorded.",
                styles["BodyText"]
            )
        )

    story.extend([

        Spacer(1, 16),

        Paragraph(
            "Limitations: This report is an educational triage aid, "
            "not a validated forensic acquisition or malware verdict. "
            "The health score is based on CPU, RAM and disk utilization. "
            "Network visibility may be limited by Windows permissions.",
            styles["SmallText"]
        )

    ])

    doc.build(story)

    buffer.seek(0)

    return buffer.getvalue()


# =====================================================
# 9. SESSION STATE
# =====================================================

init_db()

if "active_case_id" not in st.session_state:

    st.session_state.active_case_id = None

if "latest_snapshot" not in st.session_state:

    st.session_state.latest_snapshot = None


# =====================================================
# 10. SIDEBAR NAVIGATION
# =====================================================

with st.sidebar:

    st.markdown("## 🛡️ Control Center")

    st.caption("Endpoint Forensic Triage Kit")

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Live Monitor",
            "Forensic Collection",
            "Evidence Manager",
            "Timeline & History",
            "Snapshot Comparison",
            "Reports"
        ]
    )

    st.divider()

    st.markdown("### Investigation Case")

    cases = get_cases()

    case_options = {

        f"{c['title']} | {c['case_id'][:8]} | {c['status']}":
        c["case_id"]

        for c in cases

    }

    if case_options:

        labels = list(case_options.keys())

        current_label = next(

            (
                label
                for label, cid in case_options.items()
                if cid == st.session_state.active_case_id
            ),

            labels[0]

        )

        selected_label = st.selectbox(
            "Select case",
            labels,
            index=labels.index(current_label)
        )

        st.session_state.active_case_id = case_options[
            selected_label
        ]

    else:

        st.caption("No cases created yet.")

    with st.expander("Create a New Case"):

        case_title = st.text_input(
            "Case Title",
            value="Endpoint triage review"
        )

        if st.button("Start Investigation"):

            if not case_title.strip():

                st.error("Enter a case title.")

            else:

                case_id = str(uuid.uuid4())

                with get_connection() as conn:

                    conn.execute(
                        "INSERT INTO cases VALUES (?, ?, ?, ?, ?)",

                        (
                            case_id,
                            case_title.strip(),
                            utc_now(),
                            None,
                            "Open"
                        )
                    )

                    conn.commit()

                add_event(
                    case_id,
                    "Case opened",
                    f"Investigation started: {case_title.strip()}"
                )

                st.session_state.active_case_id = case_id

                st.success("Investigation started.")

                st.rerun()

    if st.session_state.active_case_id:

        active = next(

            (
                c for c in get_cases()
                if c["case_id"] == st.session_state.active_case_id
            ),

            None

        )

        if active and active["status"] == "Open":

            if st.button("Close Investigation"):

                with get_connection() as conn:

                    conn.execute(
                        """
                        UPDATE cases
                        SET status='Closed', ended_at=?
                        WHERE case_id=?
                        """,
                        (
                            utc_now(),
                            active["case_id"]
                        )
                    )

                    conn.commit()

                add_event(
                    active["case_id"],
                    "Case closed",
                    "Investigation marked as closed."
                )

                st.success("Investigation closed.")

                st.rerun()

    st.divider()

    st.caption("Local database: forensic_history.db")


# =====================================================
# 11. ACTIVE CASE
# =====================================================

active_case = None

if st.session_state.active_case_id:

    active_case = next(

        (
            c for c in get_cases()
            if c["case_id"] == st.session_state.active_case_id
        ),

        None

    )


# =====================================================
# 12. OVERVIEW DASHBOARD
# =====================================================

if page == "Overview":

    st.header("Investigation Overview")

    if not active_case:

        st.warning(
            "Create or select an investigation case from the sidebar."
        )

    else:

        snapshots = get_case_snapshots(
            active_case["case_id"]
        )

        evidence = get_case_evidence(
            active_case["case_id"]
        )

        events = get_case_events(
            active_case["case_id"]
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Case Status",
            active_case["status"]
        )

        col2.metric(
            "Snapshots",
            len(snapshots)
        )

        col3.metric(
            "Evidence Items",
            len(evidence)
        )

        col4.metric(
            "Timeline Events",
            len(events)
        )

        st.write(
            f"**Case:** {active_case['title']}"
        )

        st.write(
            f"**Case ID:** `{active_case['case_id']}`"
        )

        st.write(
            f"**Started:** {active_case['started_at']}"
        )

        if snapshots:

            system = snapshots[0]["data"]["system"]

            score, label = calculate_health(system)

            x, y = st.columns([1, 2])

            x.metric(
                "System Health Score",
                f"{score}/100",
                label
            )

            y.progress(
                score / 100,
                text=f"Resource health: {label}"
            )

            st.caption(
                "Resource-usage heuristic only, not a security verdict."
            )

        else:

            st.info(
                "No snapshot collected yet."
            )

        st.subheader("Quick Actions")

        if st.button(
            "Collect Forensic Snapshot",
            type="primary"
        ):

            try:

                snapshot = create_snapshot()

                save_snapshot(
                    active_case["case_id"],
                    snapshot
                )

                st.session_state.latest_snapshot = snapshot

                st.success(
                    "Snapshot collected successfully!"
                )

                st.rerun()

            except Exception as error:

                st.error(
                    f"Snapshot collection failed: {error}"
                )


# =====================================================
# 13. LIVE SYSTEM MONITOR
# =====================================================

elif page == "Live Monitor":

    st.header("Live System Monitoring")

    st.caption(
        "Metrics refresh every 3 seconds."
    )

    @st.fragment(run_every="3s")
    def live_panel():

        cpu = psutil.cpu_percent(
            interval=0.2
        )

        memory = psutil.virtual_memory()

        try:

            disk = psutil.disk_usage(
                os.path.abspath(os.sep)
            )

            disk_percent = disk.percent

        except OSError:

            disk_percent = 0

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "CPU Usage",
            f"{cpu:.1f}%"
        )

        col2.metric(
            "RAM Usage",
            f"{memory.percent:.1f}%"
        )

        col3.metric(
            "Disk Usage",
            f"{disk_percent:.1f}%"
        )

        col4.metric(
            "Running Processes",
            len(psutil.pids())
        )

        metrics = pd.DataFrame({

            "Resource": [
                "CPU",
                "RAM",
                "Disk"
            ],

            "Usage (%)": [
                cpu,
                memory.percent,
                disk_percent
            ]

        })

        fig = px.bar(
            metrics,
            x="Resource",
            y="Usage (%)",
            range_y=[0, 100],
            title="Current Resource Utilization",
            template="plotly_dark"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.caption(
            f"Last refreshed: {utc_now()}"
        )

    live_panel()


# =====================================================
# 14. FORENSIC COLLECTION
# =====================================================

elif page == "Forensic Collection":

    st.header("Forensic Snapshot Collection")

    if not active_case:

        st.warning("Create a case first.")

    else:

        st.write(
            "Collect system details, running processes "
            "and visible network connections."
        )

        if active_case["status"] != "Open":

            st.warning(
                "This case is closed. Create a new case to collect more records."
            )

        elif st.button(
            "Collect & Save Snapshot",
            type="primary"
        ):

            try:

                snapshot = create_snapshot()

                save_snapshot(
                    active_case["case_id"],
                    snapshot
                )

                st.session_state.latest_snapshot = snapshot

                st.success(
                    "Snapshot saved successfully."
                )

                st.rerun()

            except Exception as error:

                st.error(
                    f"Collection failed: {error}"
                )

        snapshots = get_case_snapshots(
            active_case["case_id"]
        )

        if snapshots:

            latest = snapshots[0]["data"]

            system = latest["system"]

            score, label = calculate_health(system)

            c1, c2, c3, c4 = st.columns(4)

            c1.metric(
                "CPU",
                f"{system['cpu_usage_percent']:.1f}%"
            )

            c2.metric(
                "RAM",
                f"{system['ram_used_percent']:.1f}%"
            )

            c3.metric(
                "Disk",
                f"{system.get('disk', {}).get('used_percent', 0):.1f}%"
            )

            c4.metric(
                "Health",
                f"{score}/100",
                label
            )

            with st.expander("System Details"):

                st.json(system)

            with st.expander("Process List"):

                st.dataframe(
                    pd.DataFrame(latest["processes"]),
                    use_container_width=True,
                    hide_index=True
                )

            with st.expander("Network Connections"):

                st.dataframe(
                    pd.DataFrame(latest["network"]),
                    use_container_width=True,
                    hide_index=True
                )

            process_df = pd.DataFrame(
                latest["processes"]
            )

            if not process_df.empty:

                top = process_df.nlargest(
                    10,
                    "Memory Percent"
                )

                fig = px.bar(
                    top,
                    x="Name",
                    y="Memory Percent",
                    title="Top 10 Processes by Memory Usage",
                    template="plotly_dark"
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

        else:

            st.info(
                "No snapshots available."
            )


# =====================================================
# 15. EVIDENCE MANAGEMENT
# =====================================================

elif page == "Evidence Manager":

    st.header("Evidence Management")

    st.caption(
        "Records file metadata and SHA-256 without modifying the source file."
    )

    if not active_case:

        st.warning("Create a case first.")

    else:

        if active_case["status"] != "Open":

            st.warning(
                "This case is closed. Evidence registration is disabled."
            )

        else:

            uploaded = st.file_uploader(
                "Choose Evidence File",
                key="evidence_upload"
            )

            notes = st.text_area(
                "Evidence Notes",
                placeholder="Enter evidence description..."
            )

            if uploaded and st.button(
                "Register Evidence & Calculate SHA-256",
                type="primary"
            ):

                file_bytes = uploaded.getvalue()

                digest = hashlib.sha256(
                    file_bytes
                ).hexdigest()

                evidence_id = str(uuid.uuid4())

                with get_connection() as conn:

                    conn.execute(
                        "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)",

                        (
                            evidence_id,
                            active_case["case_id"],
                            utc_now(),
                            uploaded.name,
                            len(file_bytes),
                            digest,
                            notes.strip()
                        )
                    )

                    conn.commit()

                add_event(
                    active_case["case_id"],
                    "Evidence registered",
                    f"Registered {uploaded.name}; SHA-256 {digest}."
                )

                st.success(
                    "Evidence registered successfully!"
                )

                st.write("SHA-256 Hash:")

                st.code(digest)

        evidence = get_case_evidence(
            active_case["case_id"]
        )

        if evidence:

            st.subheader("Evidence Register")

            ev_df = pd.DataFrame(evidence)

            st.dataframe(
                ev_df[
                    [
                        "evidence_id",
                        "added_at",
                        "filename",
                        "file_size",
                        "sha256",
                        "notes"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

            st.caption(
                "Only metadata and hash are stored, not the original file."
            )

        else:

            st.info(
                "No evidence registered."
            )


# =====================================================
# 16. FORENSIC TIMELINE AND HISTORY
# =====================================================

elif page == "Timeline & History":

    st.header(
        "Forensic Timeline & Investigation History"
    )

    cases = get_cases()

    if not cases:

        st.info(
            "No investigation cases found."
        )

    else:

        history_rows = [

            {

                "Case ID": c["case_id"][:8],

                "Title": c["title"],

                "Status": c["status"],

                "Started": c["started_at"],

                "Ended": c["ended_at"] or "",

                "Snapshots": len(
                    get_case_snapshots(c["case_id"])
                ),

                "Evidence": len(
                    get_case_evidence(c["case_id"])
                )

            }

            for c in cases

        ]

        st.subheader(
            "All Investigations"
        )

        st.dataframe(
            pd.DataFrame(history_rows),
            use_container_width=True,
            hide_index=True
        )

        if active_case:

            st.subheader(
                f"Timeline: {active_case['title']}"
            )

            events = get_case_events(
                active_case["case_id"]
            )

            if events:

                event_df = pd.DataFrame(events)

                st.dataframe(
                    event_df,
                    use_container_width=True,
                    hide_index=True
                )

                fig = px.scatter(
                    event_df,
                    x="event_time",
                    y="event_type",
                    hover_data=["description"],
                    title="Investigation Event Timeline",
                    template="plotly_dark"
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

            else:

                st.info(
                    "No timeline events recorded."
                )


# =====================================================
# 17. BEFORE VS AFTER COMPARISON
# =====================================================

elif page == "Snapshot Comparison":

    st.header(
        "Before vs After Snapshot Comparison"
    )

    if not active_case:

        st.warning(
            "Create a case first."
        )

    else:

        snapshots = get_case_snapshots(
            active_case["case_id"]
        )

        if len(snapshots) < 2:

            st.info(
                "Collect at least two snapshots to compare."
            )

        else:

            options = {

                f"{s['collected_at']} | {s['snapshot_id'][:8]}": s

                for s in snapshots

            }

            labels = list(options.keys())

            before_label = st.selectbox(
                "Before Snapshot",
                labels,
                index=min(1, len(labels) - 1)
            )

            after_label = st.selectbox(
                "After Snapshot",
                labels,
                index=0
            )

            before = options[before_label]["data"]["system"]

            after = options[after_label]["data"]["system"]

            compare_rows = [

                (
                    "CPU Usage (%)",
                    before.get("cpu_usage_percent", 0),
                    after.get("cpu_usage_percent", 0)
                ),

                (
                    "RAM Usage (%)",
                    before.get("ram_used_percent", 0),
                    after.get("ram_used_percent", 0)
                ),

                (
                    "Disk Usage (%)",
                    before.get("disk", {}).get("used_percent", 0),
                    after.get("disk", {}).get("used_percent", 0)
                )

            ]

            comparison = pd.DataFrame([

                {

                    "Metric": name,

                    "Before": old,

                    "After": new,

                    "Change": round(new - old, 2)

                }

                for name, old, new in compare_rows

            ])

            st.dataframe(
                comparison,
                use_container_width=True,
                hide_index=True
            )

            chart_df = comparison.melt(
                id_vars="Metric",
                value_vars=["Before", "After"],
                var_name="Snapshot",
                value_name="Usage (%)"
            )

            fig = px.bar(
                chart_df,
                x="Metric",
                y="Usage (%)",
                color="Snapshot",
                barmode="group",
                title="Resource Usage Comparison",
                template="plotly_dark"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

            p_before = len(
                options[before_label]["data"].get("processes", [])
            )

            p_after = len(
                options[after_label]["data"].get("processes", [])
            )

            n_before = len(
                options[before_label]["data"].get("network", [])
            )

            n_after = len(
                options[after_label]["data"].get("network", [])
            )

            st.write(
                f"**Process count:** {p_before} → {p_after} "
                f"(change: {p_after - p_before:+})"
            )

            st.write(
                f"**Network rows:** {n_before} → {n_after} "
                f"(change: {n_after - n_before:+})"
            )


# =====================================================
# 18. REPORT GENERATION
# =====================================================

elif page == "Reports":

    st.header(
        "Investigation Reports"
    )

    if not active_case:

        st.warning(
            "Create a case first."
        )

    else:

        snapshots = get_case_snapshots(
            active_case["case_id"]
        )

        events = get_case_events(
            active_case["case_id"]
        )

        evidence = get_case_evidence(
            active_case["case_id"]
        )

        report_data = {

            "report_title":
            "Endpoint Forensic Snapshot & Triage Kit",

            "generated_at_utc": utc_now(),

            "case": active_case,

            "snapshots": snapshots,

            "timeline": events,

            "evidence": evidence

        }

        st.download_button(

            "⬇️ Download Full JSON Case Report",

            data=json.dumps(
                report_data,
                indent=2,
                ensure_ascii=False,
                default=str
            ),

            file_name=(
                f"forensic_case_"
                f"{active_case['case_id'][:8]}.json"
            ),

            mime="application/json",

            use_container_width=True

        )

        pdf_bytes = make_pdf(
            active_case,
            snapshots,
            events,
            evidence
        )

        st.download_button(

            "⬇️ Download PDF Investigation Report",

            data=pdf_bytes,

            file_name=(
                f"forensic_case_"
                f"{active_case['case_id'][:8]}.pdf"
            ),

            mime="application/pdf",

            use_container_width=True

        )

        if snapshots:

            latest = snapshots[0]["data"]

            process_df = pd.DataFrame(
                latest.get("processes", [])
            )

            network_df = pd.DataFrame(
                latest.get("network", [])
            )

            st.download_button(

                "Download Latest Processes CSV",

                data=process_df.to_csv(
                    index=False
                ).encode("utf-8-sig"),

                file_name="latest_processes.csv",

                mime="text/csv",

                disabled=process_df.empty

            )

            st.download_button(

                "Download Latest Network CSV",

                data=network_df.to_csv(
                    index=False
                ).encode("utf-8-sig"),

                file_name="latest_network_connections.csv",

                mime="text/csv",

                disabled=network_df.empty

            )

        else:

            st.info(
                "Collect a snapshot to include system information in reports."
            )


# =====================================================
# 19. FOOTER
# =====================================================

st.divider()

st.caption(
    "Endpoint Forensic Snapshot & Triage Kit | "
    "Educational Cybersecurity Project"
)

st.caption(
    "System health score is a resource-usage heuristic, "
    "not a security verdict."
)
