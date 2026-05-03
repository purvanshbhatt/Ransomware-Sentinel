import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

import json
import requests
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st
from datetime import datetime

API_BASE = os.environ.get("API_BASE_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="Ransomware Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp { background-color: #0d1117; color: #e6edf3; }
    div[data-testid="stSidebar"] { background-color: #161b22; border-right: 1px solid #30363d; }
    h1, h2, h3, h4 { color: #e6edf3 !important; }
    .stMetric label { color: #8b949e !important; font-size: 12px; }
    .stMetric [data-testid="stMetricValue"] { color: #e6edf3 !important; }
    .stButton > button {
        background: linear-gradient(135deg, #238636, #2ea043);
        color: white; border: none; border-radius: 6px; font-weight: 600;
    }
    .stButton > button:hover { background: linear-gradient(135deg, #2ea043, #3fb950); }
    .stSelectbox > div > div, .stMultiSelect > div > div { background-color: #21262d; border-color: #30363d; }
    .status-ok { color: #3fb950; font-weight: bold; }
    .status-err { color: #f85149; font-weight: bold; }
    code { background: #21262d !important; color: #79c0ff !important; }
</style>
""", unsafe_allow_html=True)

SEVERITY_COLORS = {
    "critical": "#f85149", "Critical": "#f85149",
    "high": "#e3b341",    "High": "#e3b341",
    "medium": "#388bfd",  "Medium": "#388bfd",
    "low": "#3fb950",     "Low": "#3fb950",
}
TACTIC_COLORS = {
    "Initial Access": "#ff7b72", "Execution": "#ffa657", "Persistence": "#e3b341",
    "Privilege Escalation": "#d2a8ff", "Defense Evasion": "#79c0ff", "Credential Access": "#56d364",
    "Discovery": "#58a6ff", "Lateral Movement": "#ff6e96", "Command and Control": "#f0883e",
    "Exfiltration": "#bc8cff", "Impact": "#f85149",
}


def api_get(path, **kwargs):
    try:
        r = requests.get(f"{API_BASE}{path}", timeout=30, **kwargs)
        r.raise_for_status()
        return r.json(), None
    except Exception as e:
        return None, str(e)


def api_post(path, **kwargs):
    try:
        r = requests.post(f"{API_BASE}{path}", timeout=180, **kwargs)
        r.raise_for_status()
        return r.json(), None
    except Exception as e:
        return None, str(e)


def risk_color(level):
    return SEVERITY_COLORS.get(str(level), "#8b949e")


def risk_badge(level):
    c = risk_color(level)
    return f'<span style="background:{c}22;color:{c};border:1px solid {c};border-radius:4px;padding:2px 8px;font-size:11px;font-weight:700">{level}</span>'


def severity_badge(sev):
    c = SEVERITY_COLORS.get(str(sev).lower(), "#8b949e")
    return f'<span style="background:{c}22;color:{c};border:1px solid {c};border-radius:4px;padding:2px 8px;font-size:11px;font-weight:700">{sev.upper()}</span>'


# ── Sidebar ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ RansomDetect AI")
    st.markdown("<small style='color:#8b949e'>SOC Intelligence Platform v2.0</small>", unsafe_allow_html=True)
    st.markdown("---")
    health, err = api_get("/health")
    if health:
        trained = health.get("models_trained", False)
        st.markdown(f"**API:** <span class='status-ok'>● Online</span>", unsafe_allow_html=True)
        st.markdown(f"**Models:** <span class='{'status-ok' if trained else 'status-err'}'>{'● Ready' if trained else '○ Untrained'}</span>", unsafe_allow_html=True)
    else:
        st.markdown(f"**API:** <span class='status-err'>● Offline</span>", unsafe_allow_html=True)
    st.markdown("---")
    page = st.selectbox("Navigation", [
        "🏠 Overview",
        "📤 Analyze Logs",
        "🧠 Train Model",
        "⚔️ Attack Simulation",
        "🎯 MITRE ATT&CK",
        "🔗 Attack Chains",
        "📈 Risk Escalation",
        "🔔 Alerts",
        "📊 Evaluation",
        "🔍 DFIR",
        "📖 Documentation",
    ], label_visibility="collapsed")
    st.markdown("---")
    st.markdown("<small style='color:#8b949e'>Event IDs: 1 · 3 · 11 · 13</small>", unsafe_allow_html=True)


# ── Session state ─────────────────────────────────────────────────────────────
if "last_analysis" not in st.session_state:
    st.session_state.last_analysis = None
if "last_chains" not in st.session_state:
    st.session_state.last_chains = []
if "last_escalation" not in st.session_state:
    st.session_state.last_escalation = []
if "last_matrix" not in st.session_state:
    st.session_state.last_matrix = {}


def store_result(result):
    if result:
        st.session_state.last_analysis = result
        st.session_state.last_chains = result.get("chains_detected", [])
        st.session_state.last_escalation = result.get("escalation_timeline", [])
        st.session_state.last_matrix = result.get("attack_matrix", {})


# ═══════════════════════════════════════════════════════════════════════════════
# OVERVIEW
# ═══════════════════════════════════════════════════════════════════════════════
if page == "🏠 Overview":
    st.title("🛡️ Ransomware Detection System")
    st.markdown("<p style='color:#8b949e'>AI-powered SOC platform — Random Forest + Isolation Forest ensemble with MITRE ATT&CK correlation and multi-event chain detection</p>", unsafe_allow_html=True)

    health, _ = api_get("/health")
    alerts_data, _ = api_get("/alerts?limit=1000")
    sessions_data, _ = api_get("/dfir/sessions")
    chains_lib, _ = api_get("/chains/library")

    col1, col2, col3, col4, col5 = st.columns(5)
    trained = health.get("models_trained", False) if health else False
    alerts = alerts_data.get("alerts", []) if alerts_data else []
    sessions = sessions_data.get("sessions", []) if sessions_data else []
    chains = st.session_state.last_chains

    col1.metric("Model Status", "Trained ✓" if trained else "Not Trained")
    col2.metric("Total Alerts", len(alerts))
    col3.metric("Attack Chains", len(chains))
    col4.metric("DFIR Sessions", len(sessions))
    col5.metric("Critical Alerts", sum(1 for a in alerts if a.get("risk_level") == "Critical"))

    st.markdown("---")

    if alerts:
        df_a = pd.DataFrame(alerts)
        col1, col2, col3 = st.columns([3, 2, 2])

        with col1:
            st.markdown("### 📈 Alert Timeline")
            if "timestamp" in df_a.columns:
                df_a["timestamp"] = pd.to_datetime(df_a["timestamp"], errors="coerce")
                df_a = df_a.dropna(subset=["timestamp"])
                df_a["minute"] = df_a["timestamp"].dt.floor("1min")
                tl = df_a.groupby(["minute", "risk_level"]).size().reset_index(name="count")
                fig = px.area(tl, x="minute", y="count", color="risk_level",
                    color_discrete_map=SEVERITY_COLORS, template="plotly_dark")
                fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=260, margin=dict(l=0,r=0,t=10,b=0))
                st.plotly_chart(fig, use_container_width=True)

        with col2:
            st.markdown("### 🎯 Risk Distribution")
            rc = df_a["risk_level"].value_counts()
            fig2 = go.Figure(go.Pie(
                labels=rc.index.tolist(), values=rc.values.tolist(), hole=0.6,
                marker_colors=[risk_color(r) for r in rc.index],
            ))
            fig2.update_layout(paper_bgcolor="#161b22", height=260, margin=dict(l=0,r=0,t=0,b=0), legend=dict(font=dict(color="#e6edf3")))
            st.plotly_chart(fig2, use_container_width=True)

        with col3:
            st.markdown("### 🔗 Chain Status")
            if chains:
                for chain in chains[:4]:
                    c = SEVERITY_COLORS.get(chain["severity"], "#8b949e")
                    pct = int(chain["completeness"] * 100)
                    st.markdown(
                        f'<div style="background:{c}11;border-left:3px solid {c};border-radius:5px;padding:8px 12px;margin:4px 0">'
                        f'<div style="color:{c};font-size:11px;font-weight:700">{chain["chain_id"]} · {pct}% complete</div>'
                        f'<div style="color:#e6edf3;font-size:12px">{chain["chain_name"]}</div>'
                        f'</div>', unsafe_allow_html=True)
            else:
                st.info("Run a simulation to detect chains.")

    # Architecture strip
    st.markdown("---")
    st.markdown("### 🏗️ Detection Pipeline")
    cols = st.columns(6)
    stages = [
        ("📥", "Ingest", "JSON/CSV · EIDs 1,3,11,13"),
        ("⚙️", "Features", "Entropy · spikes · chains"),
        ("🧠", "ML Models", "RF + IF ensemble"),
        ("🎯", "MITRE", "ATT&CK technique mapping"),
        ("🔗", "Chains", "Multi-event correlation"),
        ("📈", "Escalation", "Temporal risk scoring"),
    ]
    for col, (icon, title, desc) in zip(cols, stages):
        with col:
            st.markdown(
                f'<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;text-align:center">'
                f'<div style="font-size:24px">{icon}</div>'
                f'<div style="font-weight:700;color:#e6edf3;font-size:13px;margin:6px 0">{title}</div>'
                f'<div style="font-size:11px;color:#8b949e">{desc}</div>'
                f'</div>', unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# ANALYZE LOGS
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "📤 Analyze Logs":
    st.title("📤 Analyze Sysmon Logs")
    st.markdown("<p style='color:#8b949e'>Upload logs for full-stack analysis: ML scoring → MITRE tagging → chain detection → risk escalation</p>", unsafe_allow_html=True)

    col1, col2 = st.columns([3, 1])
    with col1:
        uploaded_file = st.file_uploader("Upload Sysmon log file", type=["json", "csv"])
    with col2:
        fmt = st.selectbox("Format", ["json", "csv"])
        store_session = st.checkbox("Store for DFIR", value=True)

    if uploaded_file and st.button("🔍 Analyze Logs", type="primary"):
        with st.spinner("Full-stack analysis in progress..."):
            files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/octet-stream")}
            data = {"format": fmt, "store": str(store_session).lower()}
            result, err = api_post("/analyze_logs", files=files, data=data)

        if err:
            st.error(f"Error: {err}")
        elif result:
            store_result(result)
            risk = result.get("risk_summary", {})
            chains = result.get("chains_detected", [])
            esc = result.get("escalation_summary", {})
            matrix = result.get("attack_matrix", {})

            col1, col2, col3, col4, col5 = st.columns(5)
            col1.metric("Total Events", result["ingestion_summary"].get("total", 0))
            col2.metric("Alerts", risk.get("alerts_triggered", 0))
            col3.metric("Chains Detected", len(chains))
            col4.metric("MITRE Techniques", matrix.get("total_techniques", 0))
            col5.metric("Peak Risk Score", f"{esc.get('peak_score', 0):.3f}")

            if result.get("session_id"):
                st.success(f"Session stored: `{result['session_id']}`")

            st.info("Navigate to **🎯 MITRE ATT&CK**, **🔗 Attack Chains**, or **📈 Risk Escalation** to explore the full results.")

            events = result.get("events", [])
            if events:
                df = pd.DataFrame(events)
                df["timestamp"] = pd.to_datetime(df.get("timestamp"), errors="coerce")
                if "ensemble_score" in df.columns:
                    st.markdown("### 📊 Event Risk Scatter")
                    fig = px.scatter(df.dropna(subset=["timestamp"]), x="timestamp", y="ensemble_score",
                        color="risk_level", size="ensemble_score", hover_data=["event_name", "image"],
                        color_discrete_map=SEVERITY_COLORS, template="plotly_dark")
                    fig.add_hline(y=0.5, line_dash="dash", line_color="#8b949e", annotation_text="Alert Threshold")
                    fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=320)
                    st.plotly_chart(fig, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════════
# TRAIN MODEL
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "🧠 Train Model":
    st.title("🧠 Model Training")
    st.markdown("<p style='color:#8b949e'>Train Random Forest + Isolation Forest on synthetic Sysmon behavioral logs</p>", unsafe_allow_html=True)

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("""#### 🌲 Random Forest (Supervised)
- 200 estimators · balanced class weights
- Outputs probability per event
- Detects known ransomware patterns
- Supports feature importance ranking""")
    with col2:
        st.markdown("""#### 🧊 Isolation Forest (Anomaly)
- Unsupervised — no labels needed
- Isolates statistically anomalous events
- 15% contamination threshold
- Detects zero-day / novel variants""")

    gen_data = st.checkbox("Generate fresh synthetic dataset", value=True)
    if st.button("🚀 Train Models", type="primary"):
        with st.spinner("Generating dataset and training (30–60s)..."):
            result, err = api_post(f"/train_model?generate_data={str(gen_data).lower()}")
        if err:
            st.error(f"Training failed: {err}")
        elif result:
            st.success("✅ Models trained successfully!")
            res = result.get("results", {})
            samples = res.get("samples", {})
            rf = res.get("random_forest", {})
            ifo = res.get("isolation_forest", {})

            col1, col2, col3 = st.columns(3)
            col1.metric("Train Samples", samples.get("train", 0))
            col2.metric("Ransomware Events", samples.get("ransomware", 0))
            col3.metric("Benign Events", samples.get("benign", 0))

            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("#### 🌲 Random Forest")
                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Accuracy", f"{rf.get('accuracy',0):.3f}")
                c2.metric("Precision", f"{rf.get('precision',0):.3f}")
                c3.metric("Recall", f"{rf.get('recall',0):.3f}")
                c4.metric("F1", f"{rf.get('f1',0):.3f}")
                st.metric("ROC AUC", f"{rf.get('roc_auc',0):.4f}")
                if rf.get("feature_importance"):
                    fi = pd.DataFrame(list(rf["feature_importance"].items()), columns=["Feature","Importance"]).sort_values("Importance")
                    fig = px.bar(fi, x="Importance", y="Feature", orientation="h", template="plotly_dark", color="Importance", color_continuous_scale="Greens")
                    fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=340, showlegend=False)
                    st.plotly_chart(fig, use_container_width=True)
            with col2:
                st.markdown("#### 🧊 Isolation Forest")
                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Accuracy", f"{ifo.get('accuracy',0):.3f}")
                c2.metric("Precision", f"{ifo.get('precision',0):.3f}")
                c3.metric("Recall", f"{ifo.get('recall',0):.3f}")
                c4.metric("F1", f"{ifo.get('f1',0):.3f}")
                if rf.get("roc_curve"):
                    roc = rf["roc_curve"]
                    fig = go.Figure()
                    fig.add_trace(go.Scatter(x=roc["fpr"], y=roc["tpr"], fill="tozeroy", name=f"RF AUC={rf.get('roc_auc',0):.3f}", line_color="#3fb950"))
                    fig.add_trace(go.Scatter(x=[0,1], y=[0,1], mode="lines", line=dict(dash="dash", color="#8b949e"), name="Random"))
                    fig.update_layout(title="ROC Curve", paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=340)
                    st.plotly_chart(fig, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════════
# ATTACK SIMULATION
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "⚔️ Attack Simulation":
    st.title("⚔️ Attack Simulation")
    st.markdown("<p style='color:#8b949e'>Simulate ransomware patterns and watch the full detection pipeline respond in real time</p>", unsafe_allow_html=True)

    sim_options = {
        "encryption":  ("🔐 Rapid File Encryption",  "WannaCry-style: rapid file encryption, C2 beaconing, shadow copy deletion, BCDEdit recovery disable."),
        "shadow_copy": ("🗑️ Shadow Copy Deletion",   "VSS deletion via vssadmin + wmic + BCDEdit — classic pre-encryption step. Maps to T1490."),
        "combined":    ("💥 Full Attack Chain",       "Complete kill chain: execution → shadow deletion → encryption → C2 → persistence."),
        "benign":      ("✅ Benign Baseline",          "Normal system activity to verify low false-positive rate."),
    }
    sim_type = st.selectbox("Attack Scenario", list(sim_options.keys()), format_func=lambda k: sim_options[k][0])
    st.info(sim_options[sim_type][1])

    col1, col2 = st.columns([1, 3])
    with col1:
        analyze = st.checkbox("Run full analysis", value=True)
    if st.button("▶ Run Simulation", type="primary"):
        with st.spinner("Simulating and analyzing..."):
            result, err = api_post(f"/simulate_attack?sim_type={sim_type}&analyze={str(analyze).lower()}")
        if err:
            st.error(f"Simulation failed: {err}")
        elif result:
            store_result(result)
            sim = result.get("simulation", {})
            risk = result.get("risk_summary", {})
            chains = result.get("chains_detected", [])
            esc = result.get("escalation_summary", {})
            matrix = result.get("attack_matrix", {})

            col1, col2, col3, col4, col5 = st.columns(5)
            col1.metric("Events Generated", sim.get("total_events", 0))
            col2.metric("Alerts", risk.get("alerts_triggered", 0) if risk else "—")
            col3.metric("Chains Detected", len(chains))
            col4.metric("MITRE Techniques", matrix.get("total_techniques", 0))
            col5.metric("Peak Risk", f"{esc.get('peak_score',0):.3f}" if esc else "—")

            if result.get("session_id"):
                st.success(f"✅ Session stored: `{result['session_id']}`")

            if chains:
                st.markdown("### 🔗 Attack Chains Detected")
                for chain in chains:
                    c = SEVERITY_COLORS.get(chain["severity"], "#8b949e")
                    pct = int(chain["completeness"] * 100)
                    st.markdown(
                        f'<div style="background:{c}11;border-left:4px solid {c};border-radius:6px;padding:12px 16px;margin:6px 0">'
                        f'<div style="display:flex;justify-content:space-between">'
                        f'<span style="color:{c};font-weight:700">{chain["chain_id"]}: {chain["chain_name"]}</span>'
                        f'<span>{severity_badge(chain["severity"])}</span></div>'
                        f'<div style="color:#8b949e;font-size:12px;margin:4px 0">{chain["description"]}</div>'
                        f'<div style="color:#e6edf3;font-size:12px">Stages: {" → ".join(chain["stages_matched"])} &nbsp;|&nbsp; '
                        f'Completeness: <b style="color:{c}">{pct}%</b> &nbsp;|&nbsp; Score: <b>{chain["risk_score"]:.3f}</b></div>'
                        f'<div style="color:#79c0ff;font-size:11px;margin-top:4px">MITRE: {" · ".join(chain["mitre_techniques"])}</div>'
                        f'</div>', unsafe_allow_html=True)

            if matrix and matrix.get("tactic_coverage"):
                st.markdown("### 🎯 MITRE Tactics Hit")
                tac = matrix["tactic_coverage"]
                fig = go.Figure(go.Bar(
                    x=list(tac.keys()), y=list(tac.values()),
                    marker_color=[TACTIC_COLORS.get(t, "#8b949e") for t in tac.keys()],
                    text=list(tac.values()), textposition="auto",
                ))
                fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=280, xaxis_tickangle=-30, margin=dict(l=0,r=0,t=10,b=0))
                st.plotly_chart(fig, use_container_width=True)

            st.markdown("### 💡 SOC Assessment")
            if sim_type == "benign":
                st.success("Benign activity — low alert rate confirms false positive control is working.")
            elif risk and risk.get("alerts_triggered", 0) > 0:
                overall = esc.get("overall_risk", "Unknown") if esc else "Unknown"
                c = risk_color(overall)
                st.markdown(f'<div style="background:{c}11;border:2px solid {c};border-radius:8px;padding:16px;text-align:center"><span style="color:{c};font-size:18px;font-weight:900">🚨 RANSOMWARE DETECTED — {overall} Risk</span></div>', unsafe_allow_html=True)
            else:
                st.warning("Train the model first for full ML-based detection.")
            st.info("Navigate to **🎯 MITRE ATT&CK**, **🔗 Attack Chains**, and **📈 Risk Escalation** for detailed forensic views.")


# ═══════════════════════════════════════════════════════════════════════════════
# MITRE ATT&CK
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "🎯 MITRE ATT&CK":
    st.title("🎯 MITRE ATT&CK Mapping")
    st.markdown("<p style='color:#8b949e'>Technique coverage from the last analysis — mapped to the ATT&CK Enterprise framework</p>", unsafe_allow_html=True)

    matrix = st.session_state.last_matrix
    events = st.session_state.last_analysis.get("events", []) if st.session_state.last_analysis else []

    if not matrix:
        st.info("Run a simulation or analyze logs first. Results will appear here.")
    else:
        tactic_detail = matrix.get("tactic_detail", {})
        tactic_coverage = matrix.get("tactic_coverage", {})

        col1, col2, col3 = st.columns(3)
        col1.metric("Tactics Hit", matrix.get("total_tactics", 0))
        col2.metric("Unique Techniques", matrix.get("total_techniques", 0))
        col3.metric("Technique Hits", sum(matrix.get("techniques_hit", {}).values()))

        # Heatmap-style tactic bar
        st.markdown("### 🗺️ ATT&CK Tactic Coverage")
        TACTIC_ORDER = [
            "Initial Access","Execution","Persistence","Privilege Escalation",
            "Defense Evasion","Credential Access","Discovery","Lateral Movement",
            "Command and Control","Exfiltration","Impact"
        ]
        tac_counts = [tactic_coverage.get(t, 0) for t in TACTIC_ORDER]
        tac_colors = [TACTIC_COLORS.get(t, "#30363d") if tactic_coverage.get(t, 0) > 0 else "#21262d" for t in TACTIC_ORDER]
        fig = go.Figure(go.Bar(
            x=TACTIC_ORDER, y=tac_counts,
            marker_color=tac_colors, text=tac_counts, textposition="auto",
        ))
        fig.update_layout(
            paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark",
            height=300, xaxis_tickangle=-30, xaxis_title="Tactic", yaxis_title="Techniques",
            margin=dict(l=0,r=0,t=10,b=0),
        )
        st.plotly_chart(fig, use_container_width=True)

        # Technique cards grouped by tactic
        st.markdown("### 📋 Technique Detail")
        for tactic in TACTIC_ORDER:
            techniques = tactic_detail.get(tactic, [])
            if not techniques:
                continue
            tac_color = TACTIC_COLORS.get(tactic, "#8b949e")
            with st.expander(f"**{tactic}** — {len(techniques)} technique(s)", expanded=tactic in ("Impact","Execution","Defense Evasion")):
                for tech in sorted(techniques, key=lambda x: -x["count"]):
                    sev = tech.get("severity", "low")
                    c = SEVERITY_COLORS.get(sev, "#8b949e")
                    st.markdown(
                        f'<div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:10px 14px;margin:4px 0;display:flex;justify-content:space-between;align-items:center">'
                        f'<div>'
                        f'<span style="color:#79c0ff;font-weight:700;font-size:13px">{tech["id"]}</span>&nbsp;&nbsp;'
                        f'<span style="color:#e6edf3;font-size:13px">{tech["name"]}</span>&nbsp;&nbsp;'
                        f'<span style="background:{c}22;color:{c};border:1px solid {c};border-radius:3px;padding:1px 6px;font-size:10px;font-weight:700">{sev.upper()}</span>'
                        f'</div>'
                        f'<span style="color:#8b949e;font-size:12px">× {tech["count"]} events</span>'
                        f'</div>', unsafe_allow_html=True)

        # Treemap of techniques by frequency
        if matrix.get("techniques_hit"):
            st.markdown("### 📊 Technique Frequency Treemap")
            th = matrix["techniques_hit"]
            tech_data = []
            for tid, count in th.items():
                from mitre import TECHNIQUES as TECH_DB
                info = TECH_DB.get(tid, {})
                tech_data.append({"Technique": f"{tid}\n{info.get('name', tid)}", "Count": count, "Tactic": info.get("tactic", "Unknown"), "Severity": info.get("severity","low").title()})
            df_tech = pd.DataFrame(tech_data)
            fig2 = px.treemap(df_tech, path=["Tactic","Technique"], values="Count",
                color="Severity", color_discrete_map={k.title(): v for k, v in SEVERITY_COLORS.items()},
                template="plotly_dark")
            fig2.update_layout(paper_bgcolor="#161b22", height=380, margin=dict(l=0,r=0,t=10,b=0))
            st.plotly_chart(fig2, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════════
# ATTACK CHAINS
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "🔗 Attack Chains":
    st.title("🔗 Attack Chain Detection")
    st.markdown("<p style='color:#8b949e'>Multi-event correlation — detects sequential attack patterns across a sliding time window</p>", unsafe_allow_html=True)

    tab1, tab2 = st.tabs(["📋 Detected Chains", "📚 Chain Library"])

    with tab1:
        chains = st.session_state.last_chains
        if not chains:
            st.info("No chains detected yet. Run an attack simulation or analyze logs.")
        else:
            critical = [c for c in chains if c["severity"] == "critical"]
            high = [c for c in chains if c["severity"] == "high"]

            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Chains", len(chains))
            col2.metric("Critical", len(critical))
            col3.metric("High", len(high))
            col4.metric("Avg Completeness", f"{np.mean([c['completeness'] for c in chains]):.0%}")

            # Completeness gauge-style bars
            st.markdown("### 🎯 Chain Completeness")
            for chain in sorted(chains, key=lambda c: -c["risk_score"]):
                c_color = SEVERITY_COLORS.get(chain["severity"], "#8b949e")
                pct = int(chain["completeness"] * 100)
                stages_total = chain["stages_total"]
                stages_matched = len(chain["stages_matched"])

                st.markdown(
                    f'<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px 18px;margin:8px 0">'
                    f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">'
                    f'<div><span style="color:{c_color};font-weight:700;font-size:14px">{chain["chain_id"]}: {chain["chain_name"]}</span>'
                    f'&nbsp;&nbsp;{severity_badge(chain["severity"])}</div>'
                    f'<span style="color:#8b949e;font-size:12px">Risk Score: <b style="color:{c_color}">{chain["risk_score"]:.3f}</b></span>'
                    f'</div>'
                    f'<div style="color:#8b949e;font-size:12px;margin-bottom:8px">{chain["description"]}</div>'
                    f'<div style="background:#21262d;border-radius:4px;height:8px;margin-bottom:8px">'
                    f'<div style="background:{c_color};border-radius:4px;height:8px;width:{pct}%"></div></div>'
                    f'<div style="display:flex;gap:8px;flex-wrap:wrap">', unsafe_allow_html=True)

                # Stage pills
                html_stages = ""
                for i, sname in enumerate(chain.get("stages_matched", [])):
                    html_stages += f'<span style="background:{c_color}22;color:{c_color};border:1px solid {c_color};border-radius:12px;padding:2px 10px;font-size:11px">✓ {sname}</span>'
                missing = stages_total - stages_matched
                for _ in range(missing):
                    html_stages += f'<span style="background:#21262d;color:#8b949e;border:1px solid #30363d;border-radius:12px;padding:2px 10px;font-size:11px">○ —</span>'

                st.markdown(html_stages + f'</div>'
                    f'<div style="color:#79c0ff;font-size:11px;margin-top:6px">MITRE: {" · ".join(chain["mitre_techniques"])}</div>'
                    f'<div style="color:#8b949e;font-size:11px;margin-top:2px">'
                    f'{chain["first_event_time"][:19]} → {chain["last_event_time"][:19]} ({chain["duration_seconds"]:.1f}s)</div>'
                    f'</div>', unsafe_allow_html=True)

            # Chain timeline Gantt
            if len(chains) > 0:
                st.markdown("### 📅 Chain Timeline")
                gantt_data = []
                for chain in chains:
                    if chain["first_event_time"] and chain["last_event_time"]:
                        gantt_data.append({
                            "Chain": f'{chain["chain_id"]}',
                            "Start": chain["first_event_time"],
                            "End": chain["last_event_time"],
                            "Severity": chain["severity"].title(),
                            "Score": chain["risk_score"],
                        })
                if gantt_data:
                    df_g = pd.DataFrame(gantt_data)
                    df_g["Start"] = pd.to_datetime(df_g["Start"], errors="coerce")
                    df_g["End"] = pd.to_datetime(df_g["End"], errors="coerce")
                    df_g = df_g.dropna(subset=["Start","End"])
                    if not df_g.empty:
                        fig = px.timeline(df_g, x_start="Start", x_end="End", y="Chain",
                            color="Severity", color_discrete_map={k.title(): v for k,v in SEVERITY_COLORS.items()},
                            template="plotly_dark", hover_data=["Score"])
                        fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=max(200, len(gantt_data)*60+80))
                        st.plotly_chart(fig, use_container_width=True)

    with tab2:
        lib_data, err = api_get("/chains/library")
        if err:
            st.error(f"Could not load chain library: {err}")
        elif lib_data:
            st.markdown("**Defined correlation rules — evaluated against every event log**")
            for chain in lib_data.get("chains", []):
                c = SEVERITY_COLORS.get(chain["severity"], "#8b949e")
                with st.expander(f'**{chain["id"]}** — {chain["name"]}'):
                    col1, col2, col3 = st.columns(3)
                    col1.metric("Severity", chain["severity"].upper())
                    col2.metric("Stages", chain["stages"])
                    col3.metric("Window", f'{chain["window_seconds"]}s')
                    st.markdown(f"**Tactic Phase:** {chain['tactic_phase']}")
                    st.markdown(f"**Description:** {chain['description']}")
                    st.markdown("**Stages:**")
                    for i, s in enumerate(chain.get("stage_names", []), 1):
                        st.markdown(f"&nbsp;&nbsp;`{i}.` {s}", unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# RISK ESCALATION
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "📈 Risk Escalation":
    st.title("📈 Risk Escalation Timeline")
    st.markdown("<p style='color:#8b949e'>Temporal risk scoring — how threat severity evolves across the attack timeline with decay and chain bonuses</p>", unsafe_allow_html=True)

    timeline = st.session_state.last_escalation
    analysis = st.session_state.last_analysis

    if not timeline:
        st.info("Run a simulation or analyze logs first to generate the escalation timeline.")
    else:
        df_t = pd.DataFrame(timeline)
        df_t["timestamp"] = pd.to_datetime(df_t["timestamp"], errors="coerce")
        esc_summary_data = escalation_summary_from_timeline(timeline) if False else {}

        # Compute summary inline
        if timeline:
            scores = [t["escalated_score"] for t in timeline]
            peak_idx = int(np.argmax(scores))
            peak = timeline[peak_idx]
            esc_summary_data = {
                "peak_score": peak["escalated_score"],
                "peak_time": peak["timestamp"],
                "peak_triggers": peak["triggers"],
                "sustained_critical_minutes": sum(1 for t in timeline if t["risk_level"] == "Critical"),
                "overall_risk": peak["risk_level"],
                "score_trajectory": "Escalating" if scores[-1] > scores[0] else "Declining" if scores[-1] < scores[0] else "Stable",
                "mean_score": float(np.mean(scores)),
            }

        col1, col2, col3, col4, col5 = st.columns(5)
        col1.metric("Peak Risk Score", f"{esc_summary_data.get('peak_score',0):.3f}")
        col2.metric("Overall Risk", esc_summary_data.get("overall_risk", "—"))
        col3.metric("Critical Minutes", esc_summary_data.get("sustained_critical_minutes", 0))
        col4.metric("Trajectory", esc_summary_data.get("score_trajectory", "—"))
        col5.metric("Mean Score", f"{esc_summary_data.get('mean_score',0):.3f}")

        # Main escalation chart
        st.markdown("### 📉 Escalated Risk Score Over Time")
        fig = go.Figure()

        # Background colored zones
        for threshold, label, color in [(0.75, "Critical Zone", "#f8514922"), (0.5, "High Zone", "#e3b34122"), (0.25, "Medium Zone", "#388bfd22")]:
            fig.add_hrect(y0=threshold, y1=1.01, fillcolor=color, line_width=0, annotation_text=label if threshold == 0.75 else "", annotation_font_color=SEVERITY_COLORS.get(label.split()[0], "#8b949e"), annotation_font_size=10)

        fig.add_trace(go.Scatter(
            x=df_t["timestamp"], y=df_t["base_score"],
            name="Base ML Score", line=dict(color="#8b949e", width=1, dash="dot"), opacity=0.7,
        ))
        fig.add_trace(go.Scatter(
            x=df_t["timestamp"], y=df_t["escalated_score"],
            name="Escalated Score", line=dict(color="#f85149", width=2.5),
            fill="tozeroy", fillcolor="#f8514911",
        ))

        # Mark peak
        peak_row = df_t.loc[df_t["escalated_score"].idxmax()]
        fig.add_trace(go.Scatter(
            x=[peak_row["timestamp"]], y=[peak_row["escalated_score"]],
            mode="markers+text", name="Peak",
            marker=dict(color="#f85149", size=12, symbol="star"),
            text=[f"PEAK {peak_row['escalated_score']:.3f}"],
            textposition="top center", textfont=dict(color="#f85149", size=11),
        ))

        fig.update_layout(
            paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark",
            height=360, xaxis_title="Time", yaxis_title="Risk Score (0–1)",
            yaxis=dict(range=[0, 1.05]), legend=dict(font=dict(color="#e6edf3")),
            margin=dict(l=0,r=0,t=10,b=0),
        )
        st.plotly_chart(fig, use_container_width=True)

        # Alert count bars overlaid
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("### 🔔 Alert Count per Minute")
            if "alert_count" in df_t.columns:
                fig2 = go.Figure(go.Bar(
                    x=df_t["timestamp"], y=df_t["alert_count"],
                    marker_color=[risk_color(r) for r in df_t["risk_level"]],
                ))
                fig2.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=240, margin=dict(l=0,r=0,t=0,b=0))
                st.plotly_chart(fig2, use_container_width=True)

        with col2:
            st.markdown("### 📐 Score Delta (Rate of Escalation)")
            if "delta" in df_t.columns:
                delta_colors = ["#f85149" if d > 0 else "#3fb950" for d in df_t["delta"]]
                fig3 = go.Figure(go.Bar(x=df_t["timestamp"], y=df_t["delta"], marker_color=delta_colors))
                fig3.add_hline(y=0, line_color="#8b949e", line_width=1)
                fig3.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=240, margin=dict(l=0,r=0,t=0,b=0))
                st.plotly_chart(fig3, use_container_width=True)

        # Trigger log
        st.markdown("### 💥 Escalation Triggers Log")
        for row in timeline:
            if not row["triggers"]:
                continue
            level = row["risk_level"]
            c = risk_color(level)
            ts = str(row["timestamp"])[:16]
            triggers_html = "".join(f'<span style="background:#21262d;color:#e6edf3;border-radius:4px;padding:2px 8px;font-size:11px;margin:2px">{t}</span>' for t in row["triggers"])
            st.markdown(
                f'<div style="background:#161b22;border-left:3px solid {c};border-radius:5px;padding:8px 14px;margin:4px 0">'
                f'<div style="display:flex;justify-content:space-between;align-items:center">'
                f'<span style="color:#8b949e;font-size:12px">{ts}</span>'
                f'<span>{risk_badge(level)} &nbsp; score: <b style="color:{c}">{row["escalated_score"]:.3f}</b> &nbsp; Δ {row["delta"]:+.3f}</span>'
                f'</div><div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:4px">{triggers_html}</div>'
                f'</div>', unsafe_allow_html=True)

        # Peak triggers
        if esc_summary_data.get("peak_triggers"):
            st.markdown("### ⚡ Peak Escalation Triggers")
            for t in esc_summary_data["peak_triggers"]:
                st.markdown(f"- {t}")


# ═══════════════════════════════════════════════════════════════════════════════
# ALERTS
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "🔔 Alerts":
    st.title("🔔 Alert Center")
    st.markdown("<p style='color:#8b949e'>Live alert feed from the detection engine</p>", unsafe_allow_html=True)

    col1, _ = st.columns([1, 6])
    with col1:
        if st.button("🗑️ Clear All"):
            requests.delete(f"{API_BASE}/alerts")
            st.rerun()

    alerts_data, err = api_get("/alerts?limit=500")
    if err:
        st.error(f"Could not fetch alerts: {err}")
    else:
        alerts = alerts_data.get("alerts", [])
        if not alerts:
            st.info("No alerts yet. Run an attack simulation or analyze logs.")
        else:
            df_a = pd.DataFrame(alerts)
            risk_filter = st.multiselect("Filter by Risk Level", ["Critical","High","Medium","Low"], default=["Critical","High"])
            if risk_filter:
                df_a = df_a[df_a["risk_level"].isin(risk_filter)]
            for _, row in df_a.iloc[::-1].iterrows():
                level = str(row.get("risk_level", "Low"))
                c = risk_color(level)
                proc = str(row.get("image","")).split("\\")[-1] or "unknown"
                detail = str(row.get("command_line",""))[:80] or str(row.get("target_filename",""))[:60] or str(row.get("destination_ip","")) or "—"
                ts = str(row.get("timestamp",""))[:19]
                score = float(row.get("ensemble_score", 0))
                st.markdown(
                    f'<div style="background:{c}0d;border-left:4px solid {c};border-radius:6px;padding:10px 16px;margin:5px 0">'
                    f'<div style="display:flex;justify-content:space-between"><span style="color:{c};font-weight:700">⚡ {level}</span>'
                    f'<span style="color:#8b949e;font-size:12px">{ts}</span></div>'
                    f'<div style="color:#e6edf3;font-weight:600;margin:3px 0"><code>{proc}</code> · <span style="color:#8b949e;font-size:12px">{row.get("event_name","")}</span></div>'
                    f'<div style="color:#8b949e;font-size:12px">Score: <b style="color:{c}">{score:.4f}</b> · {detail}</div>'
                    f'</div>', unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# EVALUATION
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "📊 Evaluation":
    st.title("📊 Model Evaluation")
    st.markdown("<p style='color:#8b949e'>Performance metrics, ROC curves, confusion matrices, and false positive analysis</p>", unsafe_allow_html=True)

    if st.button("📊 Run Evaluation", type="primary"):
        with st.spinner("Evaluating..."):
            result, err = api_post("/evaluate?generate_data=false")
        if err:
            st.error(f"Evaluation failed: {err}. Train the model first.")
        elif result:
            ev = result.get("evaluation", {})
            rf = ev.get("random_forest", {})
            ifo = ev.get("isolation_forest", {})
            cmp = ev.get("comparison", {})
            fp_analysis = ev.get("false_positive_analysis", {})
            ds = ev.get("dataset_stats", {})
            latency = result.get("latency", {})

            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Samples", ds.get("total",0))
            col2.metric("Ransomware", ds.get("ransomware",0))
            col3.metric("Benign", ds.get("benign",0))
            col4.metric("Class Balance", f"{ds.get('class_balance',0):.1%}")

            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("#### 🌲 Random Forest")
                c1,c2,c3,c4 = st.columns(4)
                c1.metric("Accuracy", f"{rf.get('accuracy',0):.3f}")
                c2.metric("Precision", f"{rf.get('precision',0):.3f}")
                c3.metric("Recall", f"{rf.get('recall',0):.3f}")
                c4.metric("F1", f"{rf.get('f1',0):.3f}")
                if rf.get("roc_curve"):
                    roc = rf["roc_curve"]
                    fig = go.Figure()
                    fig.add_trace(go.Scatter(x=roc["fpr"], y=roc["tpr"], fill="tozeroy", name=f"RF AUC={rf.get('roc_auc',0):.3f}", line_color="#3fb950"))
                    fig.add_trace(go.Scatter(x=[0,1],y=[0,1],mode="lines",line=dict(dash="dash",color="#8b949e"),name="Random"))
                    fig.update_layout(paper_bgcolor="#161b22",plot_bgcolor="#0d1117",template="plotly_dark",height=280,margin=dict(l=0,r=0,t=20,b=0))
                    st.plotly_chart(fig, use_container_width=True)
            with col2:
                st.markdown("#### 🧊 Isolation Forest")
                c1,c2,c3,c4 = st.columns(4)
                c1.metric("Accuracy", f"{ifo.get('accuracy',0):.3f}")
                c2.metric("Precision", f"{ifo.get('precision',0):.3f}")
                c3.metric("Recall", f"{ifo.get('recall',0):.3f}")
                c4.metric("F1", f"{ifo.get('f1',0):.3f}")
                if ifo.get("confusion_matrix"):
                    cm_data = np.array(ifo["confusion_matrix"])
                    labels = ["Benign","Ransomware"]
                    fig = px.imshow(cm_data, text_auto=True, x=labels, y=labels, color_continuous_scale="Reds")
                    fig.update_layout(paper_bgcolor="#161b22",height=280,margin=dict(l=0,r=0,t=20,b=0))
                    st.plotly_chart(fig, use_container_width=True)

            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("### ⚖️ Model Comparison")
                metrics_df = pd.DataFrame({
                    "Metric":["Accuracy","Precision","Recall","F1"],
                    "Random Forest":[rf.get("accuracy",0),rf.get("precision",0),rf.get("recall",0),rf.get("f1",0)],
                    "Isolation Forest":[ifo.get("accuracy",0),ifo.get("precision",0),ifo.get("recall",0),ifo.get("f1",0)],
                })
                fig = go.Figure()
                fig.add_trace(go.Bar(name="Random Forest",x=metrics_df["Metric"],y=metrics_df["Random Forest"],marker_color="#3fb950"))
                fig.add_trace(go.Bar(name="Isolation Forest",x=metrics_df["Metric"],y=metrics_df["Isolation Forest"],marker_color="#388bfd"))
                fig.update_layout(barmode="group",paper_bgcolor="#161b22",plot_bgcolor="#0d1117",template="plotly_dark",height=280)
                st.plotly_chart(fig, use_container_width=True)
                st.markdown(f"**🏆 Winner: {cmp.get('winner','—')}** — {cmp.get('note','')}")
            with col2:
                st.markdown("### ⚠️ False Positive Analysis")
                st.metric("FP Rate", f"{fp_analysis.get('rate',0):.2%}")
                st.metric("Total FPs", fp_analysis.get("count",0))
                if latency.get("detection_latency_seconds") is not None:
                    st.metric("Detection Latency", f"{latency['detection_latency_seconds']:.3f}s")


# ═══════════════════════════════════════════════════════════════════════════════
# DFIR
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "🔍 DFIR":
    st.title("🔍 Digital Forensics & Incident Response")
    sessions_data, err = api_get("/dfir/sessions")
    if err:
        st.error(f"Error: {err}")
    else:
        sessions = sessions_data.get("sessions", [])
        if not sessions:
            st.info("No sessions yet. Analyze logs with DFIR enabled or run a simulation.")
        else:
            st.markdown(f"**{len(sessions)} sessions stored**")
            df_s = pd.DataFrame(sessions)
            st.dataframe(df_s[["session_id","timestamp","event_count"]].sort_values("timestamp",ascending=False), use_container_width=True, hide_index=True)
            st.markdown("---")
            selected_id = st.selectbox("Select session", [s["session_id"] for s in sessions])
            col1, col2 = st.columns(2)
            with col1:
                if st.button("🔍 Investigate"):
                    summary, err = api_get(f"/dfir/sessions/{selected_id}")
                    if err:
                        st.error(err)
                    else:
                        verdict = summary.get("verdict","UNKNOWN")
                        c = "#f85149" if "RANSOMWARE" in verdict else "#3fb950"
                        st.markdown(f'<div style="background:{c}11;border:2px solid {c};border-radius:8px;padding:16px;text-align:center"><span style="color:{c};font-size:18px;font-weight:900">{verdict}</span></div>', unsafe_allow_html=True)
                        ca,cb,cc = st.columns(3)
                        ca.metric("Total Events", summary.get("total_events",0))
                        cb.metric("Suspicious", summary.get("suspicious_events",0))
                        cc.metric("Unique Procs", len(summary.get("unique_processes",[])))
                        st.json(summary.get("event_breakdown",{}))
            with col2:
                fmt = st.selectbox("Export format", ["json","csv"])
                if st.button("📥 Export Report"):
                    exp, err = api_get(f"/dfir/sessions/{selected_id}/export?fmt={fmt}")
                    if err:
                        st.error(err)
                    else:
                        st.success(f"Exported to: `{exp.get('path','')}`")


# ═══════════════════════════════════════════════════════════════════════════════
# DOCUMENTATION
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "📖 Documentation":
    st.title("📖 Documentation")
    tab1, tab2, tab3, tab4, tab5 = st.tabs(["Architecture", "Sysmon & DFIR", "ML Models", "MITRE & Chains", "API Reference"])

    with tab1:
        st.markdown("""
## Detection Pipeline

```
Sysmon Logs (JSON / CSV)
        │
        ▼
┌─────────────────┐
│   Log Ingestion │  Event IDs 1, 3, 11, 13 → normalized schema
└────────┬────────┘
         ▼
┌──────────────────────┐
│  Feature Engineering │  14 features: entropy, spikes, parent-child chains
└──────────┬───────────┘
           ▼
┌──────────────────────────────────────────┐
│         ML Detection Engine              │
│  Random Forest (supervised, 200 trees)   │
│  Isolation Forest (anomaly, unsupervised)│
│  Ensemble: 0.6×RF + 0.4×IF              │
└──────┬──────────────────────────────────┘
       ├──────────────────────────────────► MITRE ATT&CK Enrichment
       │                                    Map events → techniques → tactics
       ├──────────────────────────────────► Attack Chain Detector
       │                                    Correlate events across 5-min window
       └──────────────────────────────────► Risk Escalation Engine
                                            Temporal decay + chain bonuses
```
        """)

    with tab2:
        st.markdown("""
## Sysmon Event IDs

| ID | Name | Ransomware Relevance |
|----|------|---------------------|
| **1** | ProcessCreate | Detect attack process chains |
| **3** | NetworkConnect | Identify C2 beaconing |
| **11** | FileCreate | Detect file encryption bursts |
| **13** | RegistrySetValue | Detect persistence mechanisms |
        """)

    with tab3:
        st.markdown("""
## ML Models

**Ensemble Score = 0.6 × RF_probability + 0.4 × IF_score**

| Risk Level | Score Range |
|------------|-------------|
| 🔴 Critical | > 0.80 |
| 🟠 High | 0.60 – 0.80 |
| 🔵 Medium | 0.30 – 0.60 |
| 🟢 Low | < 0.30 |
        """)

    with tab4:
        st.markdown("""
## MITRE ATT&CK Mapping

Events are tagged against 14 ATT&CK techniques across 8 tactics. Key ransomware techniques:

| Technique | ID | Tactic | Trigger |
|-----------|-----|--------|---------|
| Data Encrypted for Impact | T1486 | Impact | `.wncry`, `.encrypted`, `.locked` file extensions |
| Inhibit System Recovery | T1490 | Impact | `vssadmin delete shadows`, `bcdedit` |
| PowerShell | T1059.001 | Execution | `powershell.exe`, `-EncodedCommand` |
| Registry Run Keys | T1547.001 | Persistence | `HKLM\\...\\Run` writes |
| Web Protocols (C2) | T1071.001 | C&C | External IP on ports 4444, 8443, 9000 |

## Attack Chain Detection

5 chain definitions detect multi-event correlated attack sequences:

| Chain | Stages | Severity | Window |
|-------|--------|----------|--------|
| Pre-Encryption Kill Chain | 2 | Critical | 5 min |
| Full Ransomware Kill Chain | 4 | Critical | 10 min |
| LOLBin Execution | 3 | High | 2 min |
| Persistence via Registry | 2 | High | 3 min |
| Obfuscated Command Execution | 2 | High | 2 min |

## Risk Escalation

Score accumulates based on triggers with exponential decay (½-life = 2 min):
- Chain completion: +0.35–0.50
- Critical alert: +0.40
- New MITRE tactic: +0.15 per tactic
- File spike: +0.20
- External IP contact: +0.15
        """)

    with tab5:
        st.markdown("""
## API Reference v2.0

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Service + model status |
| POST | `/train_model` | Train RF + IF on synthetic data |
| POST | `/analyze_logs` | Full pipeline: ML + MITRE + chains + escalation |
| POST | `/simulate_attack?sim_type=X` | Simulate ransomware pattern |
| GET | `/alerts` | Detection alert feed |
| GET | `/mitre/techniques` | ATT&CK technique library |
| POST | `/mitre/matrix` | Build attack matrix from events |
| GET | `/chains/library` | Chain definition catalog |
| POST | `/chains/detect` | Run chain detection on events |
| POST | `/escalation` | Compute risk escalation timeline |
| POST | `/evaluate` | Full model evaluation report |
| GET | `/dfir/sessions` | List DFIR sessions |
| GET | `/dfir/sessions/{id}/export` | Export forensic report |
        """)
