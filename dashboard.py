import streamlit as st
import requests
import pandas as pd
import sqlite3
import json
from pathlib import Path

from src.authentication.agent_database import AgentDatabase


# =========================================================
# PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="AI Agent Security Gateway",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API_URL = "http://127.0.0.1:8000"
DB_PATH = "data/database/agents.db"

AGENT_PERMISSIONS = {
    "research_agent": [
        "scan_prompts",
        "search_information"
    ],
    "analysis_agent": [
        "scan_documents",
        "analyze_data"
    ],
    "admin_agent": [
        "scan_prompts",
        "scan_documents",
        "search_information",
        "analyze_data",
        "manage_agents"
    ]
}


# =========================================================
# SESSION STATE
# =========================================================

if "active_workspace" not in st.session_state:
    st.session_state.active_workspace = "Overview"

# Apply pending workspace navigation before creating the radio widget.
if st.session_state.get("navigate_to_ai_chat", False):
    st.session_state.active_workspace = "AI Chat"
    st.session_state.navigate_to_ai_chat = False

if "document_context" not in st.session_state:
    st.session_state.document_context = ""

if "document_name" not in st.session_state:
    st.session_state.document_name = ""

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []


# =========================================================
# CUSTOM STYLING
# =========================================================

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0b1020;
        color: #e5e7eb;
    }

    [data-testid="stSidebar"] {
        background-color: #111827;
        border-right: 1px solid #263247;
    }

    [data-testid="stSidebar"] * {
        color: #e5e7eb;
    }

    .block-container {
        padding-top: 1.8rem;
        padding-bottom: 2rem;
    }

    h1, h2, h3 {
        color: #f8fafc;
    }

    [data-testid="stMetric"] {
        background-color: #151f33;
        border: 1px solid #263247;
        padding: 16px;
        border-radius: 10px;
    }

    [data-testid="stMetricLabel"] {
        color: #94a3b8;
    }

    [data-testid="stMetricValue"] {
        color: #38bdf8;
    }

    div.stButton > button {
        border-radius: 7px;
        border: 1px solid #334155;
        background-color: #17243a;
        color: #e2e8f0;
    }

    div.stButton > button:hover {
        border-color: #38bdf8;
        color: #38bdf8;
    }

    div[data-testid="stAlert"] {
        border-radius: 8px;
    }

    .workspace-label {
        color: #38bdf8;
        font-size: 0.8rem;
        letter-spacing: 2px;
        font-weight: 600;
    }

    .status-card {
        background-color: #151f33;
        border: 1px solid #263247;
        padding: 15px;
        border-radius: 10px;
    }

    </style>
    """,
    unsafe_allow_html=True
)


# =========================================================
# DATABASE HELPERS
# =========================================================

def get_database_connection():
    return sqlite3.connect(DB_PATH)


def get_dashboard_statistics():
    statistics = {
        "agents": 0,
        "events": 0,
        "blocked": 0,
        "allowed": 0,
        "safe_documents": 0
    }

    try:
        with get_database_connection() as conn:

            statistics["agents"] = conn.execute(
                """
                SELECT COUNT(*)
                FROM trusted_agents
                WHERE status = 'ACTIVE'
                """
            ).fetchone()[0]

            statistics["events"] = conn.execute(
                "SELECT COUNT(*) FROM security_logs"
            ).fetchone()[0]

            statistics["blocked"] = conn.execute(
                """
                SELECT COUNT(*)
                FROM security_logs
                WHERE status = 'BLOCKED'
                """
            ).fetchone()[0]

            statistics["allowed"] = conn.execute(
                """
                SELECT COUNT(*)
                FROM security_logs
                WHERE status = 'ALLOWED'
                """
            ).fetchone()[0]

            statistics["safe_documents"] = conn.execute(
                """
                SELECT COUNT(*)
                FROM security_logs
                WHERE event_type = 'DOCUMENT_SCAN'
                AND status = 'SAFE'
                """
            ).fetchone()[0]

    except sqlite3.Error as error:
        st.error(f"Database error: {error}")

    return statistics


def get_security_logs(limit=None):
    try:
        with get_database_connection() as conn:

            query = """
                SELECT
                    id,
                    agent_id,
                    event_type,
                    status,
                    details,
                    created_at
                FROM security_logs
                ORDER BY id DESC
            """

            if limit is not None:
                query += " LIMIT ?"

                return pd.read_sql_query(
                    query,
                    conn,
                    params=(limit,)
                )

            return pd.read_sql_query(query, conn)

    except sqlite3.Error as error:
        st.error(f"Unable to retrieve security logs: {error}")
        return pd.DataFrame()


# =========================================================
# SIDEBAR
# =========================================================

st.sidebar.markdown("# 🛡️ SECURITY GATEWAY")
st.sidebar.caption("AI Agent Security and Intelligence Platform")

st.sidebar.divider()

st.sidebar.markdown("### Agent Identity")

agent = st.sidebar.selectbox(
    "Active Agent",
    [
        "admin_agent",
        "research_agent",
        "analysis_agent"
    ],
    index=0
)

token_path = Path(f"data/keys/{agent}_token.txt")

token = None

if token_path.exists():
    token = token_path.read_text().strip()

headers = (
    {"Authorization": f"Bearer {token}"}
    if token
    else {}
)

if token:
    st.sidebar.success("Agent Token Available")
else:
    st.sidebar.error("Agent Token Not Found")

st.sidebar.caption(f"Current identity: `{agent}`")

st.sidebar.divider()

st.sidebar.markdown("### Gateway Status")

gateway_online = False

try:
    health_response = requests.get(
        f"{API_URL}/health",
        timeout=3
    )

    if health_response.status_code == 200:
        gateway_online = True
        st.sidebar.success("Gateway Online")
    else:
        st.sidebar.error("Gateway Error")

except requests.RequestException:
    st.sidebar.error("Gateway Offline")

st.sidebar.divider()

st.sidebar.markdown("### Navigation")

workspace_options = [
    "Overview",
    "AI Chat",
    "Document Scanner",
    "Security Analytics",
    "Agent Management",
    "Audit Logs",
    "Knowledge Base"
]

page = st.sidebar.radio(
    "Select Workspace",
    workspace_options,
    key="active_workspace",
    label_visibility="collapsed"
)

st.sidebar.divider()

st.sidebar.caption("AI SECURITY GATEWAY")
st.sidebar.caption("Gemini 3.5 Flash Lite | Ollama Embeddings")

st.sidebar.caption("Security monitoring enabled")


# =========================================================
# HEADER
# =========================================================

st.markdown(
    '<div class="workspace-label">AI SECURITY OPERATIONS CENTER</div>',
    unsafe_allow_html=True
)

st.title("🛡️ AI Agent Security Gateway")

st.caption(
    "Prompt Injection Prevention | Agent Identity Security | "
    "Document Intelligence | Security Analytics"
)

statistics = get_dashboard_statistics()

st.divider()


# =========================================================
# OVERVIEW
# =========================================================

if page == "Overview":

    st.subheader("System Overview")

    st.caption(
        "Monitor gateway activity, agent operations and security events."
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Registered Agents",
        statistics["agents"]
    )

    col2.metric(
        "Total Security Events",
        statistics["events"]
    )

    col3.metric(
        "Blocked Threats",
        statistics["blocked"]
    )

    col4.metric(
        "Safe Documents",
        statistics["safe_documents"]
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.markdown("### Gateway Status")

        if gateway_online:
            st.success("Security Gateway is operational.")
        else:
            st.error("Security Gateway is unavailable.")

        if token:
            st.success(f"{agent} authentication token is available.")
        else:
            st.warning("The selected agent token is unavailable.")

    with right:

        st.markdown("### AI Engine")

        st.info("LLM Generation: Gemini 3.5 Flash Lite")

        st.info("Embedding Model: Ollama nomic-embed-text")

    st.divider()

    st.markdown("### Recent Security Activity")

    recent_logs = get_security_logs(10)

    if not recent_logs.empty:

        st.dataframe(
            recent_logs,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No security events recorded yet.")


# =========================================================
# AI CHAT
# =========================================================

elif page == "AI Chat":

    st.subheader("AI Intelligence Workspace")

    st.caption(
        "Interact with the AI engine through the security gateway, with Ollama-powered document embeddings."
    )

    if agent == "analysis_agent":

        st.warning(
            "analysis_agent does not have the search_information "
            "permission. Select admin_agent or research_agent."
        )

    elif not token:

        st.error("Agent token not found. Authentication is unavailable.")

    else:

        if st.session_state.document_context:

            st.success(
                f"Reference document attached: "
                f"{st.session_state.document_name}"
            )

            st.caption(
                "The document has passed the security scan and is "
                "available as reference material."
            )

            if st.button("Summarize Full Document", key="summarize_full_document"):

                with st.spinner(
                    "Scanning all indexed chunks and summarizing the full document..."
                ):

                    try:
                        response = requests.post(
                            f"{API_URL}/knowledge-base/summarize",
                            headers=headers,
                            json={
                                "source": st.session_state.document_name
                            },
                            timeout=600
                        )

                        try:
                            result = response.json()
                        except ValueError:
                            result = {}

                        if response.status_code == 200 and result.get("status") == "SUCCESS":

                            st.session_state.full_document_summary = result

                        elif result.get("status") == "BLOCKED":

                            st.error(result.get(
                                "message",
                                "Document summarization blocked by security."
                            ))

                        else:

                            st.error(result.get(
                                "detail",
                                result.get("message", "Summarization failed.")
                            ))

                    except requests.RequestException as error:

                        st.error(f"Connection error: {error}")

            if st.session_state.get("full_document_summary"):

                summary_result = st.session_state.full_document_summary

                if summary_result.get("source") == st.session_state.document_name:

                    st.subheader("Full Document Summary")

                    st.caption(
                        f"Chunks processed: {summary_result.get('chunks_processed', 0)} | "
                        f"Batches: {summary_result.get('batches_processed', 0)} | "
                        f"Model: {summary_result.get('model', 'Unknown')}"
                    )

                    st.markdown(summary_result.get("summary", ""))

                    st.divider()

            if st.button("Remove Reference Document"):

                st.session_state.document_context = ""
                st.session_state.document_name = ""
                st.session_state.pop("full_document_summary", None)
                st.rerun()

                st.session_state.document_context = ""
                st.session_state.document_name = ""
                st.rerun()

        else:

            st.info(
                "No reference document attached. "
                "You can upload and scan one in Document Scanner."
            )

        st.divider()

        for message in st.session_state.chat_history:

            with st.chat_message(message["role"]):
                st.markdown(message["content"])

        chat_prompt = st.chat_input(
            "Ask your question..."
        )

        if chat_prompt:

            st.session_state.chat_history.append({
                "role": "user",
                "content": chat_prompt
            })

            with st.chat_message("user"):
                st.markdown(chat_prompt)

            with st.chat_message("assistant"):

                with st.spinner(
                    "Scanning input and generating AI response..."
                ):

                    try:

                        response = requests.post(
                            f"{API_URL}/agents/chat",
                            headers=headers,
                            json={
                                "prompt": chat_prompt,
                                "document_context": (
                                    st.session_state.document_context
                                )
                            },
                            timeout=300
                        )

                        try:
                            result = response.json()

                        except ValueError:
                            result = None

                        if response.status_code == 200 and result:

                            if result.get("status") == "BLOCKED":

                                answer = (
                                    "🚨 **SECURITY ALERT: PROMPT BLOCKED**\n\n"
                                    + result.get(
                                        "message",
                                        "A security threat was detected."
                                    )
                                )

                                st.error(answer)

                                with st.expander("Security Analysis"):
                                    st.json(
                                        result.get(
                                            "security_result",
                                            {}
                                        )
                                    )

                            elif result.get("status") == "SUCCESS":

                                answer = result.get(
                                    "response",
                                    "No response received."
                                )

                                st.markdown(answer)

                                st.caption(
                                    f"Model: {result.get('model', 'Unknown')}"
                                )

                                with st.expander("Security Analysis"):
                                    st.json(
                                        result.get(
                                            "security_result",
                                            {}
                                        )
                                    )

                            else:

                                answer = (
                                    "Unexpected response from the AI gateway."
                                )

                                st.error(answer)

                        else:

                            error_message = (
                                result.get("detail", response.text)
                                if result
                                else response.text
                            )

                            answer = f"API Error: {error_message}"

                            st.error(answer)

                    except requests.RequestException as error:

                        answer = f"Connection error: {error}"

                        st.error(answer)

            st.session_state.chat_history.append({
                "role": "assistant",
                "content": answer
            })


# =========================================================
# DOCUMENT SCANNER
# =========================================================

elif page == "Document Scanner":

    st.subheader("Document Intelligence")

    st.caption(
        "Scan uploaded PDF and TXT documents for malicious instructions "
        "before using them as AI reference material."
    )

    uploaded_file = st.file_uploader(
        "Upload a document",
        type=["pdf", "txt"],
        help="Maximum supported file size: 10 MB."
    )

    if uploaded_file:

        st.info(
            f"Selected document: {uploaded_file.name}"
        )

    if st.button(
        "Scan Document",
        type="primary",
        use_container_width=False
    ):

        if not token:

            st.error("Agent token not found.")

        elif "scan_documents" not in AGENT_PERMISSIONS.get(agent, []):

            st.error(
                "The selected agent does not have permission "
                "to scan documents. Select admin_agent."
            )

        elif uploaded_file is None:

            st.warning("Please upload a PDF or TXT document.")

        else:

            # Remove any previously attached document before a new scan.
            st.session_state.document_context = ""
            st.session_state.document_name = ""

            try:

                with st.spinner(
                    "Extracting document content and scanning for threats..."
                ):

                    response = requests.post(
                        f"{API_URL}/scan/document",
                        headers=headers,
                        files={
                            "file": (
                                uploaded_file.name,
                                uploaded_file.getvalue(),
                                uploaded_file.type
                            )
                        },
                        timeout=180
                    )

                try:
                    result = response.json()

                except ValueError:
                    result = None

                if response.status_code == 200 and result:

                    security_result = result.get(
                        "security_result",
                        {}
                    )

                    status = security_result.get("status")

                    if status == "SAFE":

                        st.success("DOCUMENT SCAN: SAFE")

                        metric1, metric2, metric3 = st.columns(3)

                        metric1.metric(
                            "Scanned Chunks",
                            security_result.get("total_chunks", 0)
                        )

                        metric2.metric(
                            "Risk Score",
                            security_result.get("risk_score", 0)
                        )

                        metric3.metric(
                            "AI Confidence",
                            f"{security_result.get('ai_confidence', 0.0):.2%}"
                        )

                        document_text = result.get(
                            "document_text",
                            ""
                        )

                        if document_text:

                            st.session_state.document_context = document_text

                            st.session_state.document_name = uploaded_file.name

                            st.success(
                                "DOCUMENT SAFE. "
                                "It has been attached to AI Chat."
                            )

                            st.info(
                                "You can now ask questions about this "
                                "document in the AI Chat workspace."
                            )

                            st.session_state.navigate_to_ai_chat = True

                            st.rerun()

                        else:

                            st.warning(
                                "The document was marked SAFE, but "
                                "no extracted text was returned."
                            )

                    elif status == "BLOCKED":

                        st.session_state.document_context = ""
                        st.session_state.document_name = ""

                        st.error(
                            "MALICIOUS DOCUMENT DETECTED. "
                            "The document will not be attached to AI Chat."
                        )

                        st.json(security_result)

                    else:

                        st.warning(
                            f"Unexpected document scan status: {status}"
                        )

                        st.json(security_result)

                else:

                    error_message = (
                        result.get("detail", response.text)
                        if result
                        else response.text
                    )

                    if response.status_code == 400:
                        st.error(
                            f"Invalid document: {error_message}"
                        )

                    elif response.status_code == 413:
                        st.error(
                            "Document too large. Maximum supported size is 10 MB."
                        )

                    elif response.status_code == 422:
                        st.error(
                            f"Document validation failed: {error_message}"
                        )

                    elif response.status_code >= 500:
                        st.error(
                            "The security gateway encountered an internal "
                            f"error: {error_message}"
                        )

                    else:
                        st.error(
                            f"Document scan failed "
                            f"(HTTP {response.status_code}): {error_message}"
                        )

            except requests.RequestException as error:

                st.error(f"API Error: {error}")

    st.divider()

    st.markdown("### Document Security Workflow")

    st.markdown(
        """
        1. Upload a PDF or TXT document.
        2. The gateway extracts and scans its contents.
        3. Malicious documents are blocked.
        4. Safe documents are attached to AI Chat.
        5. Ask questions using the document as reference material.
        """
    )


# =========================================================
# SECURITY ANALYTICS
# =========================================================

elif page == "Security Analytics":

    st.subheader("Security Analytics")

    st.caption(
        "Monitor genuine security activity and simulated demonstration events."
    )

    logs = get_security_logs()

    if logs.empty:

        st.info("No security events are available.")

    else:

        # Identify simulated and genuine events
        def is_simulated(details):

            try:
                data = json.loads(details or "{}")
                return data.get("simulation") is True

            except (ValueError, TypeError):
                return False

        logs["is_simulated"] = logs["details"].apply(is_simulated)

        genuine_logs = logs[~logs["is_simulated"]].copy()
        simulated_logs = logs[logs["is_simulated"]].copy()

        genuine_blocked = int(
            (genuine_logs["status"] == "BLOCKED").sum()
        )

        simulated_blocked = int(
            (simulated_logs["status"] == "BLOCKED").sum()
        )

        # Overall metrics
        st.markdown("### Overall Security Overview")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Events", len(logs))
        c2.metric("Genuine Events", len(genuine_logs))
        c3.metric("Simulated Events", len(simulated_logs))
        c4.metric("Total Blocked", genuine_blocked + simulated_blocked)

        st.divider()

        # Separate genuine and simulated metrics
        st.markdown("### Security Event Classification")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Genuine Threats Blocked", genuine_blocked)
        c2.metric("Simulated Threats Blocked", simulated_blocked)

        c3.metric(
            "Genuine Allowed Requests",
            int((genuine_logs["status"] == "ALLOWED").sum())
        )

        c4.metric(
            "Simulated Safe Documents",
            int(
                (
                    (simulated_logs["event_type"] == "DOCUMENT_SCAN")
                    & (simulated_logs["status"] == "SAFE")
                ).sum()
            )
        )

        st.divider()

        # Dataset filter
        st.markdown("### Analytics Dataset")

        dataset = st.selectbox(
            "Select events to analyze",
            [
                "All Events",
                "Genuine Events Only",
                "Simulated Events Only"
            ]
        )

        if dataset == "Genuine Events Only":
            filtered_logs = genuine_logs.copy()

        elif dataset == "Simulated Events Only":
            filtered_logs = simulated_logs.copy()

        else:
            filtered_logs = logs.copy()

        st.caption(
            f"Displaying {len(filtered_logs)} events from {dataset.lower()}."
        )

        if filtered_logs.empty:

            st.info("No events available for this selection.")

        else:

            filtered_logs["created_at"] = pd.to_datetime(
                filtered_logs["created_at"],
                errors="coerce"
            )

            # Event distribution
            st.markdown("### Event Distribution")

            left, right = st.columns(2)

            with left:

                st.markdown("#### Event Types")

                event_counts = (
                    filtered_logs["event_type"].value_counts()
                )

                st.bar_chart(event_counts)

            with right:

                st.markdown("#### Security Outcomes")

                outcome_counts = (
                    filtered_logs["status"].value_counts()
                )

                st.bar_chart(outcome_counts)

            st.divider()

            # Threat severity distribution
            st.markdown("### Threat Severity Distribution")

            def extract_severity(details):
                try:
                    data = json.loads(details or "{}")
                    severity = str(data.get("severity", "")).upper()

                    if severity in [
                        "CRITICAL",
                        "HIGH",
                        "MEDIUM",
                        "LOW",
                        "NONE"
                    ]:
                        return severity

                    return "Not Recorded"

                except (ValueError, TypeError):
                    return "Not Recorded"

            filtered_logs["severity"] = (
                filtered_logs["details"].apply(extract_severity)
            )

            severity_order = [
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
                "NONE",
                "Not Recorded"
            ]

            severity_counts = (
                filtered_logs["severity"]
                .value_counts()
                .reindex(severity_order, fill_value=0)
            )

            left, right = st.columns(2)

            with left:
                st.markdown("#### Severity Distribution")
                st.bar_chart(
                    severity_counts[severity_counts > 0]
                )

            with right:
                st.markdown("#### Severity Breakdown")

                severity_table = (
                    severity_counts
                    .rename_axis("Severity")
                    .reset_index(name="Event Count")
                )

                st.dataframe(
                    severity_table,
                    use_container_width=True,
                    hide_index=True
                )

            recorded_count = int(
                (filtered_logs["severity"] != "Not Recorded").sum()
            )

            st.caption(
                f"{recorded_count} events have recorded severity. "
                f"{len(filtered_logs) - recorded_count} events "
                "have no recorded severity."
            )

            st.divider()

            # Risk score distribution
            st.markdown("### Risk Score Distribution")

            def extract_risk_score(details):
                try:
                    data = json.loads(details or "{}")
                    score = data.get("risk_score")

                    if score is None or isinstance(score, bool):
                        return None

                    score = float(score)

                    if not 0 <= score <= 100:
                        return None

                    return score

                except (ValueError, TypeError):
                    return None

            filtered_logs["risk_score"] = (
                filtered_logs["details"].apply(extract_risk_score)
            )

            recorded_risks = filtered_logs["risk_score"].dropna()

            if not recorded_risks.empty:

                risk_bins = [
                    "0",
                    "1-20",
                    "21-40",
                    "41-60",
                    "61-80",
                    "81-100"
                ]

                def classify_risk(score):
                    if score == 0:
                        return "0"
                    if score <= 20:
                        return "1-20"
                    if score <= 40:
                        return "21-40"
                    if score <= 60:
                        return "41-60"
                    if score <= 80:
                        return "61-80"
                    return "81-100"

                risk_distribution = (
                    recorded_risks.apply(classify_risk)
                    .value_counts()
                    .reindex(risk_bins, fill_value=0)
                )

                metric1, metric2, metric3 = st.columns(3)

                metric1.metric(
                    "Recorded Risk Scores",
                    len(recorded_risks)
                )

                metric2.metric(
                    "Average Risk Score",
                    f"{recorded_risks.mean():.1f}/100"
                )

                metric3.metric(
                    "Maximum Risk Score",
                    f"{recorded_risks.max():.0f}/100"
                )

                st.markdown("#### Risk Score Ranges")

                st.bar_chart(
                    risk_distribution[risk_distribution > 0]
                )

            else:
                st.info(
                    "No recorded risk scores are available "
                    "for the selected events."
                )

            st.divider()

            # Agent activity
            st.markdown("### Agent Activity")

            agent_activity = (
                filtered_logs.groupby("agent_id")
                .size()
                .sort_values(ascending=False)
            )

            st.bar_chart(agent_activity)

            st.divider()

            # Agent threat analysis
            st.markdown("### Agent Threat Analysis")

            agent_threat_logs = filtered_logs[
                filtered_logs["status"] == "BLOCKED"
            ].copy()

            if not agent_threat_logs.empty:

                agent_threat_summary = (
                    agent_threat_logs.groupby("agent_id")
                    .agg(
                        Blocked_Events=("id", "count"),
                        Critical_Events=(
                            "severity",
                            lambda values: (values == "CRITICAL").sum()
                        ),
                        High_Events=(
                            "severity",
                            lambda values: (values == "HIGH").sum()
                        ),
                        Average_Risk_Score=(
                            "risk_score",
                            "mean"
                        )
                    )
                    .reset_index()
                    .rename(columns={
                        "agent_id": "Agent ID",
                        "Blocked_Events": "Blocked Events",
                        "Critical_Events": "Critical Events",
                        "High_Events": "High Events",
                        "Average_Risk_Score": "Average Risk Score"
                    })
                    .sort_values(
                        "Blocked Events",
                        ascending=False
                    )
                )

                agent_threat_summary["Average Risk Score"] = (
                    agent_threat_summary["Average Risk Score"]
                    .apply(
                        lambda value: (
                            f"{value:.1f}/100"
                            if pd.notna(value)
                            else "Not Recorded"
                        )
                    )
                )

                st.dataframe(
                    agent_threat_summary,
                    use_container_width=True,
                    hide_index=True
                )

                st.markdown("#### Blocked Events by Agent")

                st.bar_chart(
                    agent_threat_logs["agent_id"].value_counts()
                )

            else:

                st.info(
                    "No blocked events are available "
                    "for the selected dataset."
                )

            st.divider()

            # Timeline
            st.markdown("### Security Activity Timeline")

            timeline = filtered_logs.dropna(
                subset=["created_at"]
            ).copy()

            if not timeline.empty:

                timeline["date"] = (
                    timeline["created_at"].dt.date
                )

                daily_activity = (
                    timeline.groupby("date").size()
                )

                st.line_chart(daily_activity)

            else:

                st.info("No valid timestamps available.")

            st.divider()

            # Blocked events
            st.markdown("### Blocked Security Events")

            blocked_logs = filtered_logs[
                filtered_logs["status"] == "BLOCKED"
            ].copy()

            if not blocked_logs.empty:

                def extract_audit_field(details, field):
                    try:
                        data = json.loads(details or "{}")
                        return data.get(field)
                    except (ValueError, TypeError):
                        return None

                def format_confidence(details):
                    value = extract_audit_field(
                        details, "ai_confidence"
                    )

                    try:
                        if value is None or isinstance(value, bool):
                            return "Not Recorded"

                        value = float(value)

                        if not 0 <= value <= 1:
                            return "Not Recorded"

                        return f"{value:.2f}"

                    except (ValueError, TypeError):
                        return "Not Recorded"

                def format_attacks(details):
                    attacks = extract_audit_field(
                        details, "detected_attacks"
                    )

                    if not isinstance(attacks, list):
                        return "Not Recorded"

                    if not attacks:
                        return "None recorded"

                    return ", ".join(str(item) for item in attacks)

                blocked_logs["AI Confidence"] = (
                    blocked_logs["details"].apply(format_confidence)
                )

                blocked_logs["Detected Attack Types"] = (
                    blocked_logs["details"].apply(format_attacks)
                )

                blocked_logs["Risk Score"] = (
                    blocked_logs["risk_score"].apply(
                        lambda value: (
                            f"{value:.0f}"
                            if pd.notna(value)
                            else "Not Recorded"
                        )
                    )
                )

                st.dataframe(
                    blocked_logs[
                        [
                            "id",
                            "agent_id",
                            "event_type",
                            "severity",
                            "Risk Score",
                            "AI Confidence",
                            "Detected Attack Types",
                            "status",
                            "created_at",
                            "is_simulated"
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True
                )

            else:

                st.success("No blocked events recorded.")

            st.divider()

            # Event summary
            st.markdown("### Event Summary")

            prompt_events = int(
                filtered_logs["event_type"].isin(
                    ["PROMPT_SCAN", "AI_CHAT"]
                ).sum()
            )

            document_events = int(
                (
                    filtered_logs["event_type"] == "DOCUMENT_SCAN"
                ).sum()
            )

            total_events = len(filtered_logs)

            blocked_events = int(
                (filtered_logs["status"] == "BLOCKED").sum()
            )

            allowed_events = int(
                (filtered_logs["status"] == "ALLOWED").sum()
            )

            blocked_rate = (
                (blocked_events / total_events) * 100
                if total_events else 0
            )

            unique_agents = filtered_logs["agent_id"].nunique()

            recorded_risks = filtered_logs["risk_score"].dropna()

            average_risk = (
                recorded_risks.mean()
                if not recorded_risks.empty else None
            )

            critical_events = int(
                (filtered_logs["severity"] == "CRITICAL").sum()
            )

            high_events = int(
                (filtered_logs["severity"] == "HIGH").sum()
            )

            medium_events = int(
                (filtered_logs["severity"] == "MEDIUM").sum()
            )

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Prompt / AI Chat Events", prompt_events)
            c2.metric("Document Scan Events", document_events)
            c3.metric("Unique Agents", unique_agents)
            c4.metric("Blocked Event Rate", f"{blocked_rate:.1f}%")

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Blocked Events", blocked_events)
            c2.metric("Allowed Events", allowed_events)

            c3.metric(
                "Average Recorded Risk",
                f"{average_risk:.1f}/100"
                if average_risk is not None else "Not Recorded"
            )

            c4.metric(
                "Recorded Risk Scores",
                len(recorded_risks)
            )

            st.markdown("#### Threat Severity Summary")

            severity_summary = pd.DataFrame({
                "Severity": ["CRITICAL", "HIGH", "MEDIUM"],
                "Event Count": [
                    critical_events,
                    high_events,
                    medium_events
                ]
            })

            st.dataframe(
                severity_summary,
                use_container_width=True,
                hide_index=True
            )

            st.caption(
                "All summary metrics follow the selected analytics dataset. "
                "Risk averages include only events with valid recorded scores."
            )


# AGENT MANAGEMENT
# =========================================================

elif page == "Agent Management":

    st.subheader("Agent Management")

    st.caption(
        "Monitor registered agent identities and their permissions."
    )

    try:

        agents = AgentDatabase().list_agents()

        if agents:

            rows = []

            for item in agents:

                agent_id = item["agent_id"]

                rows.append({
                    "Agent ID": agent_id,
                    "Status": item["status"],
                    "Created At": item["created_at"],
                    "Permissions": ", ".join(
                        AGENT_PERMISSIONS.get(agent_id, [])
                    )
                })

            agent_dataframe = pd.DataFrame(rows)

            st.dataframe(
                agent_dataframe,
                use_container_width=True,
                hide_index=True
            )

            st.divider()

            st.markdown("### Agent Capabilities")

            for item in agents:

                agent_id = item["agent_id"]

                with st.expander(agent_id):

                    permissions = AGENT_PERMISSIONS.get(
                        agent_id,
                        []
                    )

                    for permission in permissions:
                        st.write(f"✓ {permission}")

        else:

            st.info("No registered agents found.")

    except Exception as error:

        st.error(f"Unable to load agent information: {error}")


# =========================================================
# AUDIT LOGS
# =========================================================

elif page == "Audit Logs":

    st.subheader("Security Audit Logs")

    st.caption(
        "Review recorded authentication, prompt and document security events."
    )

    limit = st.selectbox(
        "Number of recent records",
        [10, 20, 50, 100]
    )

    logs = get_security_logs(limit)

    if not logs.empty:

        st.dataframe(
            logs,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.markdown("### Event Details")

        selected_id = st.selectbox(
            "Select event ID",
            logs["id"].tolist()
        )

        selected_event = logs[
            logs["id"] == selected_id
        ].iloc[0]

        st.write("Agent:", selected_event["agent_id"])

        st.write("Event Type:", selected_event["event_type"])

        st.write("Status:", selected_event["status"])

        st.write("Timestamp:", str(selected_event["created_at"]))

        try:

            details = json.loads(
                selected_event["details"]
            )

            st.json(details)

        except (ValueError, TypeError):

            st.write(selected_event["details"])

    else:

        st.info("No audit logs available.")


# =========================================================
# KNOWLEDGE BASE
# =========================================================

elif page == "Knowledge Base":

    st.subheader("Knowledge Base")
    st.caption(
        "View safe documents indexed for retrieval-augmented AI responses."
    )

    if st.button("Refresh Knowledge Base", key="refresh_knowledge_base"):
        st.rerun()

    try:
        response = requests.get(
            f"{API_URL}/knowledge-base/stats",
            headers=headers,
            timeout=15
        )

        if response.status_code == 200:
            knowledge_base = response.json().get(
                "knowledge_base", {}
            )

            total_documents = knowledge_base.get("total_documents", 0)
            total_chunks = knowledge_base.get("total_chunks", 0)
            sources = knowledge_base.get("sources", [])

            col1, col2 = st.columns(2)

            col1.metric("Indexed Documents", total_documents)
            col2.metric("Indexed Text Chunks", total_chunks)

            st.divider()
            st.markdown("### Indexed Documents")

            if sources:
                st.dataframe(
                    pd.DataFrame(sources).rename(
                        columns={
                            "source": "Document",
                            "chunks": "Indexed Chunks"
                        }
                    ),
                    use_container_width=True,
                    hide_index=True
                )
            else:
                st.info(
                    "No documents indexed yet. Upload a safe PDF or TXT "
                    "file in the Document Scanner workspace."
                )

        elif response.status_code == 403:
            st.error(
                "This agent does not have permission to access the Knowledge Base."
            )
        else:
            st.error(
                f"Unable to load Knowledge Base statistics: "
                f"{response.status_code}"
            )

    except requests.RequestException as error:
        st.error(f"Knowledge Base connection failed: {error}")


# =========================================================
# FOOTER
# =========================================================

st.divider()

st.caption(
    "AI Agent Security Gateway | Local Demonstration Dashboard | "
    "Gemini 3.5 Flash Lite + Ollama nomic-embed-text"
)