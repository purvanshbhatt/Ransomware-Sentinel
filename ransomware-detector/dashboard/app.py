import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

import json
import time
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
    .main { background-color: #0d1117; }
    .stApp { background-color: #0d1117; color: #e6edf3; }
    .metric-card {
        background: linear-gradient(135deg, #161b22, #21262d);
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 16px 20px;
        margin: 6px 0;
    }
    .alert-critical {
        background: linear-gradient(90deg, #3d1a1a, #21262d);
        border-left: 4px solid #f85149;
        border-radius: 6px;
        padding: 10px 16px;
        margin: 4px 0;
        color: #f85149;
    }
    .alert-high {
        background: linear-gradient(90deg, #2d1f0e, #21262d);
        border-left: 4px solid #e3b341;
        border-radius: 6px;
        padding: 10px 16px;
        margin: 4px 0;
        color: #e3b341;
    }
    .alert-medium {
        background: linear-gradient(90deg, #1a2332, #21262d);
        border-left: 4px solid #388bfd;
        border-radius: 6px;
        padding: 10px 16px;
        margin: 4px 0;
        color: #388bfd;
    }
    .stButton > button {
        background: linear-gradient(135deg, #238636, #2ea043);
        color: white;
        border: none;
        border-radius: 6px;
        font-weight: 600;
    }
    .stButton > button:hover {
        background: linear-gradient(135deg, #2ea043, #3fb950);
        transform: translateY(-1px);
    }
    div[data-testid="stSidebar"] {
        background-color: #161b22;
        border-right: 1px solid #30363d;
    }
    .stSelectbox > div > div { background-color: #21262d; border-color: #30363d; }
    .stTextInput > div > div > input { background-color: #21262d; border-color: #30363d; color: #e6edf3; }
    h1, h2, h3 { color: #e6edf3 !important; }
    .stMetric label { color: #8b949e !important; font-size: 12px; }
    .stMetric [data-testid="stMetricValue"] { color: #e6edf3 !important; }
    .status-ok { color: #3fb950; font-weight: bold; }
    .status-err { color: #f85149; font-weight: bold; }
</style>
""", unsafe_allow_html=True)


def api_get(path: str, **kwargs):
    try:
        r = requests.get(f"{API_BASE}{path}", timeout=30, **kwargs)
        r.raise_for_status()
        return r.json(), None
    except Exception as e:
        return None, str(e)


def api_post(path: str, **kwargs):
    try:
        r = requests.post(f"{API_BASE}{path}", timeout=120, **kwargs)
        r.raise_for_status()
        return r.json(), None
    except Exception as e:
        return None, str(e)


def risk_color(level: str) -> str:
    return {"Critical": "#f85149", "High": "#e3b341", "Medium": "#388bfd", "Low": "#3fb950"}.get(str(level), "#8b949e")


def risk_badge(level: str) -> str:
    color = risk_color(level)
    return f'<span style="background:{color}22;color:{color};border:1px solid {color};border-radius:4px;padding:2px 8px;font-size:12px;font-weight:700">{level}</span>'


with st.sidebar:
    st.markdown("## 🛡️ Ransomware Detector")
    st.markdown("<small style='color:#8b949e'>AI-powered SOC Platform</small>", unsafe_allow_html=True)
    st.markdown("---")

    health, err = api_get("/health")
    if health:
        trained = health.get("models_trained", False)
        st.markdown(f"**API Status:** <span class='status-ok'>● Online</span>", unsafe_allow_html=True)
        st.markdown(f"**Models:** <span class='{'status-ok' if trained else 'status-err'}'>{'● Trained' if trained else '○ Not Trained'}</span>", unsafe_allow_html=True)
    else:
        st.markdown(f"**API Status:** <span class='status-err'>● Offline</span>", unsafe_allow_html=True)

    st.markdown("---")
    page = st.selectbox(
        "Navigation",
        ["🏠 Overview", "📤 Analyze Logs", "🧠 Train Model", "⚔️ Attack Simulation", "🔔 Alerts", "📊 Evaluation", "🔍 DFIR", "📖 Documentation"],
        label_visibility="collapsed"
    )
    st.markdown("---")
    st.markdown("<small style='color:#8b949e'>Sysmon Event IDs: 1, 3, 11, 13</small>", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# OVERVIEW
# ─────────────────────────────────────────────────────────────────────────────
if page == "🏠 Overview":
    st.title("🛡️ Ransomware Detection System")
    st.markdown("<p style='color:#8b949e'>AI-powered threat detection using Sysmon telemetry — Random Forest + Isolation Forest ensemble</p>", unsafe_allow_html=True)

    health, _ = api_get("/health")
    alerts_data, _ = api_get("/alerts?limit=1000")
    sessions_data, _ = api_get("/dfir/sessions")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        trained = health.get("models_trained", False) if health else False
        st.metric("Model Status", "Trained ✓" if trained else "Not Trained", delta=None)
    with col2:
        total_alerts = len(alerts_data.get("alerts", [])) if alerts_data else 0
        st.metric("Total Alerts", total_alerts)
    with col3:
        sessions = sessions_data.get("sessions", []) if sessions_data else []
        st.metric("DFIR Sessions", len(sessions))
    with col4:
        critical = sum(1 for a in (alerts_data.get("alerts", []) if alerts_data else []) if a.get("risk_level") == "Critical")
        st.metric("Critical Alerts", critical, delta=f"⚠️ {critical}" if critical > 0 else None, delta_color="inverse")

    st.markdown("---")

    if alerts_data and alerts_data.get("alerts"):
        alerts = alerts_data["alerts"]
        df_alerts = pd.DataFrame(alerts)

        col1, col2 = st.columns([3, 2])

        with col1:
            st.markdown("### 📈 Alert Timeline")
            if "timestamp" in df_alerts.columns:
                df_alerts["timestamp"] = pd.to_datetime(df_alerts["timestamp"], errors="coerce")
                df_alerts = df_alerts.dropna(subset=["timestamp"])
                df_alerts["minute"] = df_alerts["timestamp"].dt.floor("1min")
                timeline = df_alerts.groupby(["minute", "risk_level"]).size().reset_index(name="count")
                fig = px.area(
                    timeline, x="minute", y="count", color="risk_level",
                    color_discrete_map={"Critical": "#f85149", "High": "#e3b341", "Medium": "#388bfd", "Low": "#3fb950"},
                    template="plotly_dark",
                )
                fig.update_layout(
                    paper_bgcolor="#161b22", plot_bgcolor="#0d1117",
                    legend_title="Risk Level", height=300,
                    margin=dict(l=0, r=0, t=10, b=0),
                )
                st.plotly_chart(fig, use_container_width=True)

        with col2:
            st.markdown("### 🎯 Risk Distribution")
            risk_counts = df_alerts["risk_level"].value_counts()
            fig2 = go.Figure(go.Pie(
                labels=risk_counts.index.tolist(),
                values=risk_counts.values.tolist(),
                hole=0.6,
                marker_colors=[risk_color(r) for r in risk_counts.index],
            ))
            fig2.update_layout(
                paper_bgcolor="#161b22", plot_bgcolor="#161b22",
                height=300, margin=dict(l=0, r=0, t=0, b=0),
                showlegend=True,
                legend=dict(font=dict(color="#e6edf3"))
            )
            st.plotly_chart(fig2, use_container_width=True)

        st.markdown("### 🔥 Recent Critical Alerts")
        critical_alerts = [a for a in alerts if a.get("risk_level") in ("Critical", "High")][-5:]
        for a in reversed(critical_alerts):
            color = risk_color(a.get("risk_level", "Low"))
            st.markdown(
                f'<div style="background:{color}11;border-left:3px solid {color};border-radius:6px;padding:10px 14px;margin:4px 0">'
                f'<b style="color:{color}">[{a.get("risk_level")}]</b> &nbsp;'
                f'<code style="color:#e6edf3">{a.get("image","").split(chr(92))[-1]}</code> &nbsp;'
                f'<small style="color:#8b949e">{a.get("event_name","")} · score: {a.get("ensemble_score","")}</small>'
                f'</div>',
                unsafe_allow_html=True
            )
    else:
        st.info("No alerts yet. Train the model and analyze logs or run a simulation.")

    st.markdown("---")
    st.markdown("### 🏗️ System Architecture")
    arch_cols = st.columns(5)
    stages = [
        ("📥", "Ingest", "Parse Sysmon logs\nJSON / CSV\nEvent IDs 1,3,11,13"),
        ("⚙️", "Features", "Process freq\nFile entropy\nParent-child chains"),
        ("🧠", "Detect", "Random Forest\nIsolation Forest\nEnsemble scoring"),
        ("🔔", "Alert", "Risk scoring\nAlert chains\nReal-time flags"),
        ("🔍", "DFIR", "Store sessions\nExport reports\nForensic analysis"),
    ]
    for col, (icon, title, desc) in zip(arch_cols, stages):
        with col:
            st.markdown(
                f'<div style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;text-align:center">'
                f'<div style="font-size:28px">{icon}</div>'
                f'<div style="font-weight:700;color:#e6edf3;margin:8px 0">{title}</div>'
                f'<div style="font-size:12px;color:#8b949e;white-space:pre-line">{desc}</div>'
                f'</div>',
                unsafe_allow_html=True
            )


# ─────────────────────────────────────────────────────────────────────────────
# ANALYZE LOGS
# ─────────────────────────────────────────────────────────────────────────────
elif page == "📤 Analyze Logs":
    st.title("📤 Analyze Sysmon Logs")
    st.markdown("<p style='color:#8b949e'>Upload Sysmon event logs for real-time AI analysis</p>", unsafe_allow_html=True)

    col1, col2 = st.columns([3, 1])
    with col1:
        uploaded_file = st.file_uploader(
            "Upload Sysmon log file",
            type=["json", "csv"],
            help="JSON (array or newline-delimited) or CSV with Sysmon event fields",
        )
    with col2:
        fmt = st.selectbox("Format", ["json", "csv"])
        store_session = st.checkbox("Store for DFIR", value=True)

    if uploaded_file:
        if st.button("🔍 Analyze Logs", type="primary"):
            with st.spinner("Analyzing logs..."):
                files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/octet-stream")}
                data = {"format": fmt, "store": str(store_session).lower()}
                result, err = api_post("/analyze_logs", files=files, data=data)

            if err:
                st.error(f"Error: {err}")
            elif result:
                ing = result.get("ingestion_summary", {})
                risk = result.get("risk_summary", {})
                session_id = result.get("session_id")

                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    st.metric("Total Events", ing.get("total", 0))
                with col2:
                    st.metric("Alerts Triggered", risk.get("alerts_triggered", 0))
                with col3:
                    st.metric("Alert Rate", f"{risk.get('alert_rate', 0):.1%}")
                with col4:
                    st.metric("Max Score", risk.get("max_ensemble_score", 0))

                if session_id:
                    st.success(f"Session stored: `{session_id}`")

                events = result.get("events", [])
                if events:
                    df = pd.DataFrame(events)
                    df["timestamp"] = pd.to_datetime(df.get("timestamp"), errors="coerce")

                    st.markdown("### 📊 Event Timeline")
                    if "ensemble_score" in df.columns and "timestamp" in df.columns:
                        fig = px.scatter(
                            df.dropna(subset=["timestamp"]),
                            x="timestamp", y="ensemble_score",
                            color="risk_level",
                            size="ensemble_score",
                            hover_data=["event_name", "image", "rf_probability"],
                            color_discrete_map={"Critical": "#f85149", "High": "#e3b341", "Medium": "#388bfd", "Low": "#3fb950"},
                            template="plotly_dark",
                            title="Event Risk Scores Over Time",
                        )
                        fig.add_hline(y=0.5, line_dash="dash", line_color="#8b949e", annotation_text="Alert Threshold")
                        fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=350)
                        st.plotly_chart(fig, use_container_width=True)

                    st.markdown("### 🗃️ Analyzed Events")
                    display_cols = ["timestamp", "event_name", "image", "ensemble_score", "risk_level", "rf_probability", "if_anomaly", "alert"]
                    show_cols = [c for c in display_cols if c in df.columns]
                    st.dataframe(df[show_cols].sort_values("ensemble_score", ascending=False), use_container_width=True)


# ─────────────────────────────────────────────────────────────────────────────
# TRAIN MODEL
# ─────────────────────────────────────────────────────────────────────────────
elif page == "🧠 Train Model":
    st.title("🧠 Model Training")
    st.markdown("<p style='color:#8b949e'>Train Random Forest and Isolation Forest on synthetic Sysmon behavioral data</p>", unsafe_allow_html=True)

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("""
        #### Random Forest (Supervised)
        - Trains on labeled ransomware + benign samples
        - 200 estimators, balanced class weights
        - Outputs probability scores per event
        - Best for known ransomware patterns
        """)
    with col2:
        st.markdown("""
        #### Isolation Forest (Anomaly Detection)
        - Unsupervised: no labels required
        - Isolates anomalous behavior patterns
        - 15% contamination threshold
        - Best for zero-day / novel variants
        """)

    gen_data = st.checkbox("Generate fresh synthetic dataset", value=True)

    if st.button("🚀 Train Models", type="primary"):
        with st.spinner("Generating data and training models... (this may take 30-60 seconds)"):
            result, err = api_post(f"/train_model?generate_data={str(gen_data).lower()}")

        if err:
            st.error(f"Training failed: {err}")
        elif result:
            st.success("✅ Models trained successfully!")
            res = result.get("results", {})
            samples = res.get("samples", {})

            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Training Samples", samples.get("train", 0))
            with col2:
                st.metric("Ransomware Events", samples.get("ransomware", 0))
            with col3:
                st.metric("Benign Events", samples.get("benign", 0))

            st.markdown("---")
            col1, col2 = st.columns(2)

            rf = res.get("random_forest", {})
            ifo = res.get("isolation_forest", {})

            with col1:
                st.markdown("#### 🌲 Random Forest")
                mc1, mc2, mc3, mc4 = st.columns(4)
                mc1.metric("Accuracy", f"{rf.get('accuracy',0):.3f}")
                mc2.metric("Precision", f"{rf.get('precision',0):.3f}")
                mc3.metric("Recall", f"{rf.get('recall',0):.3f}")
                mc4.metric("F1 Score", f"{rf.get('f1',0):.3f}")
                st.metric("ROC AUC", f"{rf.get('roc_auc',0):.4f}")

                if rf.get("feature_importance"):
                    fi = pd.DataFrame(list(rf["feature_importance"].items()), columns=["Feature", "Importance"])
                    fi = fi.sort_values("Importance", ascending=True)
                    fig = px.bar(fi, x="Importance", y="Feature", orientation="h", template="plotly_dark", color="Importance", color_continuous_scale="Reds")
                    fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", height=350, showlegend=False)
                    st.plotly_chart(fig, use_container_width=True)

            with col2:
                st.markdown("#### 🌲 Isolation Forest")
                mc1, mc2, mc3, mc4 = st.columns(4)
                mc1.metric("Accuracy", f"{ifo.get('accuracy',0):.3f}")
                mc2.metric("Precision", f"{ifo.get('precision',0):.3f}")
                mc3.metric("Recall", f"{ifo.get('recall',0):.3f}")
                mc4.metric("F1 Score", f"{ifo.get('f1',0):.3f}")

                if rf.get("roc_curve"):
                    roc = rf["roc_curve"]
                    fig = go.Figure()
                    fig.add_trace(go.Scatter(x=roc["fpr"], y=roc["tpr"], fill="tozeroy", name=f"RF AUC={rf.get('roc_auc',0):.3f}", line_color="#3fb950"))
                    fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", line=dict(dash="dash", color="#8b949e"), name="Random"))
                    fig.update_layout(
                        title="ROC Curve", xaxis_title="FPR", yaxis_title="TPR",
                        paper_bgcolor="#161b22", plot_bgcolor="#0d1117",
                        template="plotly_dark", height=320,
                    )
                    st.plotly_chart(fig, use_container_width=True)


# ─────────────────────────────────────────────────────────────────────────────
# ATTACK SIMULATION
# ─────────────────────────────────────────────────────────────────────────────
elif page == "⚔️ Attack Simulation":
    st.title("⚔️ Attack Simulation")
    st.markdown("<p style='color:#8b949e'>Simulate ransomware patterns and observe how the detection system responds</p>", unsafe_allow_html=True)

    sim_options = {
        "encryption": ("🔐 Rapid File Encryption", "Simulates rapid file renaming/encryption (WannaCry-style) with C2 beaconing, shadow copy deletion, and BCDEdit recovery disabling."),
        "shadow_copy": ("🗑️ Shadow Copy Deletion", "Simulates VSS deletion via vssadmin, wmic, and BCDEdit — common ransomware pre-encryption step."),
        "combined": ("💥 Combined Attack Chain", "Full attack chain: encryption + shadow deletion + persistence — highest severity scenario."),
        "benign": ("✅ Benign Baseline", "Simulate normal system activity to verify low false-positive rate."),
    }

    sim_type = st.selectbox(
        "Attack Scenario",
        list(sim_options.keys()),
        format_func=lambda k: sim_options[k][0]
    )

    st.info(sim_options[sim_type][1])
    analyze = st.checkbox("Analyze simulated logs immediately", value=True)

    if st.button("▶ Run Simulation", type="primary"):
        with st.spinner(f"Running {sim_options[sim_type][0]}..."):
            result, err = api_post(f"/simulate_attack?sim_type={sim_type}&analyze={str(analyze).lower()}")

        if err:
            st.error(f"Simulation failed: {err}")
        elif result:
            sim = result.get("simulation", {})
            risk = result.get("risk_summary", {})
            session_id = result.get("session_id")

            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Events Generated", sim.get("total_events", 0))
            with col2:
                alerts_n = risk.get("alerts_triggered", 0) if risk else "N/A"
                st.metric("Alerts Triggered", alerts_n)
            with col3:
                score = risk.get("max_ensemble_score", 0) if risk else 0
                st.metric("Max Threat Score", f"{score:.4f}" if isinstance(score, float) else score)

            st.success(f"✅ Session saved: `{session_id}`")

            if risk:
                st.markdown("### 🎯 Risk Summary")
                dist = risk.get("risk_distribution", {})
                if dist:
                    colors = [risk_color(k) for k in dist.keys()]
                    fig = go.Figure(go.Bar(
                        x=list(dist.keys()), y=list(dist.values()),
                        marker_color=colors, text=list(dist.values()),
                        textposition="auto",
                    ))
                    fig.update_layout(
                        paper_bgcolor="#161b22", plot_bgcolor="#0d1117",
                        template="plotly_dark", height=300,
                        xaxis_title="Risk Level", yaxis_title="Event Count",
                    )
                    st.plotly_chart(fig, use_container_width=True)

            st.markdown("### 💡 Detection Insight")
            if sim_type == "benign":
                st.success("Benign activity detected as expected. Low alert rate validates false positive control.")
            else:
                if risk and risk.get("alerts_triggered", 0) > 0:
                    st.error(f"🚨 **Ransomware DETECTED** — {risk.get('alerts_triggered')} events flagged with avg score {risk.get('avg_ensemble_score', 0):.3f}")
                elif risk:
                    st.warning("Simulation ran but models may not be trained. Train the model first for full analysis.")


# ─────────────────────────────────────────────────────────────────────────────
# ALERTS
# ─────────────────────────────────────────────────────────────────────────────
elif page == "🔔 Alerts":
    st.title("🔔 Alert Center")
    st.markdown("<p style='color:#8b949e'>Live alert feed from the detection engine</p>", unsafe_allow_html=True)

    col1, col2 = st.columns([1, 6])
    with col1:
        if st.button("🗑️ Clear All"):
            api_post("/alerts", json={})
            requests.delete(f"{API_BASE}/alerts")
            st.rerun()

    alerts_data, err = api_get("/alerts?limit=500")
    if err:
        st.error(f"Could not fetch alerts: {err}")
    else:
        alerts = alerts_data.get("alerts", [])
        total = alerts_data.get("total", 0)
        st.markdown(f"**{total} total alerts**")

        if not alerts:
            st.info("No alerts. Run an attack simulation or analyze suspicious logs.")
        else:
            df_a = pd.DataFrame(alerts)
            risk_filter = st.multiselect("Filter by Risk Level", ["Critical", "High", "Medium", "Low"], default=["Critical", "High"])
            if risk_filter:
                df_a = df_a[df_a["risk_level"].isin(risk_filter)]

            for _, row in df_a.iloc[::-1].iterrows():
                level = str(row.get("risk_level", "Low"))
                color = risk_color(level)
                score = float(row.get("ensemble_score", 0))
                proc = str(row.get("image", "")).split("\\")[-1] or "unknown"
                cmd = str(row.get("command_line", ""))[:80]
                target = str(row.get("target_filename", ""))[:60]
                dest_ip = str(row.get("destination_ip", ""))
                ts = str(row.get("timestamp", ""))[:19]

                detail = cmd or target or dest_ip or "—"
                st.markdown(
                    f'<div style="background:{color}0d;border-left:4px solid {color};border-radius:6px;padding:12px 16px;margin:6px 0">'
                    f'<div style="display:flex;justify-content:space-between;align-items:center">'
                    f'<span style="color:{color};font-weight:700;font-size:13px">⚡ {level}</span>'
                    f'<span style="color:#8b949e;font-size:12px">{ts}</span>'
                    f'</div>'
                    f'<div style="color:#e6edf3;font-weight:600;margin:4px 0"><code>{proc}</code> &nbsp; '
                    f'<span style="color:#8b949e;font-size:12px">{row.get("event_name","")}</span></div>'
                    f'<div style="color:#8b949e;font-size:12px">Score: <b style="color:{color}">{score:.4f}</b> &nbsp;|&nbsp; {detail}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )


# ─────────────────────────────────────────────────────────────────────────────
# EVALUATION
# ─────────────────────────────────────────────────────────────────────────────
elif page == "📊 Evaluation":
    st.title("📊 Model Evaluation")
    st.markdown("<p style='color:#8b949e'>Performance metrics, ROC analysis, and false positive breakdown</p>", unsafe_allow_html=True)

    if st.button("📊 Run Evaluation", type="primary"):
        with st.spinner("Running evaluation on test data..."):
            result, err = api_post("/evaluate?generate_data=false")

        if err:
            st.error(f"Evaluation failed: {err}. Make sure the model is trained first.")
        elif result:
            ev = result.get("evaluation", {})
            rf = ev.get("random_forest", {})
            ifo = ev.get("isolation_forest", {})
            cmp = ev.get("comparison", {})
            fp_analysis = ev.get("false_positive_analysis", {})
            ds = ev.get("dataset_stats", {})
            latency = result.get("latency", {})

            st.markdown("### 📋 Dataset Statistics")
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Samples", ds.get("total", 0))
            col2.metric("Ransomware", ds.get("ransomware", 0))
            col3.metric("Benign", ds.get("benign", 0))
            col4.metric("Class Balance", f"{ds.get('class_balance',0):.1%}")

            st.markdown("---")
            col1, col2 = st.columns(2)

            with col1:
                st.markdown("#### 🌲 Random Forest")
                r1, r2, r3, r4 = st.columns(4)
                r1.metric("Accuracy", f"{rf.get('accuracy',0):.3f}")
                r2.metric("Precision", f"{rf.get('precision',0):.3f}")
                r3.metric("Recall", f"{rf.get('recall',0):.3f}")
                r4.metric("F1", f"{rf.get('f1',0):.3f}")
                st.markdown(f"**ROC AUC:** `{rf.get('roc_auc',0):.4f}` &nbsp;|&nbsp; **FP:** `{rf.get('false_positives',0)}` &nbsp;|&nbsp; **FN:** `{rf.get('false_negatives',0)}`", unsafe_allow_html=True)

                if rf.get("roc_curve"):
                    roc = rf["roc_curve"]
                    fig = go.Figure()
                    fig.add_trace(go.Scatter(x=roc["fpr"], y=roc["tpr"], fill="tozeroy", name=f"RF AUC={rf.get('roc_auc',0):.3f}", line_color="#3fb950"))
                    fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", line=dict(dash="dash", color="#8b949e"), name="Random"))
                    fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=300, margin=dict(l=0, r=0, t=30, b=0))
                    st.plotly_chart(fig, use_container_width=True)

            with col2:
                st.markdown("#### 🧊 Isolation Forest")
                r1, r2, r3, r4 = st.columns(4)
                r1.metric("Accuracy", f"{ifo.get('accuracy',0):.3f}")
                r2.metric("Precision", f"{ifo.get('precision',0):.3f}")
                r3.metric("Recall", f"{ifo.get('recall',0):.3f}")
                r4.metric("F1", f"{ifo.get('f1',0):.3f}")
                st.markdown(f"<small style='color:#8b949e'>Unsupervised anomaly detection — no labels at training time. Lower F1 expected vs supervised RF.</small>", unsafe_allow_html=True)

                if ifo.get("confusion_matrix"):
                    cm_data = np.array(ifo["confusion_matrix"])
                    labels = ["Benign (0)", "Ransomware (1)"]
                    fig = px.imshow(cm_data, text_auto=True, x=labels, y=labels, color_continuous_scale="Reds", title="IF Confusion Matrix")
                    fig.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=300, margin=dict(l=0, r=0, t=40, b=0))
                    st.plotly_chart(fig, use_container_width=True)

            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("### ⚖️ Model Comparison")
                metrics_df = pd.DataFrame({
                    "Metric": ["Accuracy", "Precision", "Recall", "F1"],
                    "Random Forest": [rf.get("accuracy",0), rf.get("precision",0), rf.get("recall",0), rf.get("f1",0)],
                    "Isolation Forest": [ifo.get("accuracy",0), ifo.get("precision",0), ifo.get("recall",0), ifo.get("f1",0)],
                })
                fig = go.Figure()
                fig.add_trace(go.Bar(name="Random Forest", x=metrics_df["Metric"], y=metrics_df["Random Forest"], marker_color="#3fb950"))
                fig.add_trace(go.Bar(name="Isolation Forest", x=metrics_df["Metric"], y=metrics_df["Isolation Forest"], marker_color="#388bfd"))
                fig.update_layout(barmode="group", paper_bgcolor="#161b22", plot_bgcolor="#0d1117", template="plotly_dark", height=300)
                st.plotly_chart(fig, use_container_width=True)
                winner = cmp.get("winner", "—")
                st.markdown(f"**🏆 Winner: {winner}** — {cmp.get('note','')}")

            with col2:
                st.markdown("### ⚠️ False Positive Analysis")
                st.metric("False Positive Rate", f"{fp_analysis.get('rate',0):.2%}")
                st.metric("Total False Positives", fp_analysis.get("count", 0))
                if latency.get("detection_latency_seconds") is not None:
                    st.metric("Detection Latency", f"{latency['detection_latency_seconds']:.3f}s")
                    st.markdown(f"<small style='color:#8b949e'>{latency.get('note','')}</small>", unsafe_allow_html=True)
                fp_events = fp_analysis.get("sample_fp_events", [])
                if fp_events:
                    st.markdown("**Sample false positive events:**")
                    st.dataframe(pd.DataFrame(fp_events), use_container_width=True, hide_index=True)


# ─────────────────────────────────────────────────────────────────────────────
# DFIR
# ─────────────────────────────────────────────────────────────────────────────
elif page == "🔍 DFIR":
    st.title("🔍 Digital Forensics & Incident Response")
    st.markdown("<p style='color:#8b949e'>Stored investigation sessions, forensic summaries, and report export</p>", unsafe_allow_html=True)

    sessions_data, err = api_get("/dfir/sessions")
    if err:
        st.error(f"Error: {err}")
    else:
        sessions = sessions_data.get("sessions", [])
        if not sessions:
            st.info("No sessions stored yet. Analyze logs with 'Store for DFIR' enabled or run an attack simulation.")
        else:
            st.markdown(f"**{len(sessions)} investigation sessions stored**")
            df_s = pd.DataFrame(sessions)
            st.dataframe(df_s[["session_id", "timestamp", "event_count"]].sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)

            st.markdown("---")
            selected_id = st.selectbox("Select session to investigate", [s["session_id"] for s in sessions])

            if selected_id:
                col1, col2 = st.columns(2)
                with col1:
                    if st.button("🔍 Investigate Session"):
                        summary, err = api_get(f"/dfir/sessions/{selected_id}")
                        if err:
                            st.error(err)
                        else:
                            verdict = summary.get("verdict", "UNKNOWN")
                            color = "#f85149" if "RANSOMWARE" in verdict else "#3fb950"
                            st.markdown(f'<div style="background:{color}11;border:2px solid {color};border-radius:8px;padding:16px;text-align:center"><span style="color:{color};font-size:20px;font-weight:900">{verdict}</span></div>', unsafe_allow_html=True)

                            col_a, col_b, col_c = st.columns(3)
                            col_a.metric("Total Events", summary.get("total_events", 0))
                            col_b.metric("Suspicious Events", summary.get("suspicious_events", 0))
                            col_c.metric("Unique Processes", len(summary.get("unique_processes", [])))

                            st.markdown("**Event Breakdown:**")
                            st.json(summary.get("event_breakdown", {}))
                            if summary.get("unique_ips"):
                                st.markdown("**External IPs contacted:**")
                                for ip in summary["unique_ips"]:
                                    st.code(ip)
                with col2:
                    export_fmt = st.selectbox("Export format", ["json", "csv"])
                    if st.button("📥 Export Report"):
                        exp_data, err = api_get(f"/dfir/sessions/{selected_id}/export?fmt={export_fmt}")
                        if err:
                            st.error(err)
                        else:
                            st.success(f"Report exported to: `{exp_data.get('path','')}`")


# ─────────────────────────────────────────────────────────────────────────────
# DOCUMENTATION
# ─────────────────────────────────────────────────────────────────────────────
elif page == "📖 Documentation":
    st.title("📖 Documentation")

    tab1, tab2, tab3, tab4 = st.tabs(["Architecture", "Sysmon & DFIR", "ML Models", "API Reference"])

    with tab1:
        st.markdown("""
## System Architecture

The ransomware detection system follows a modular pipeline:

```
Sysmon Logs (JSON/CSV)
        │
        ▼
┌─────────────────┐
│  Log Ingestion  │  ← Parse Event IDs 1,3,11,13 → Normalize schema
└────────┬────────┘
         │
         ▼
┌──────────────────────┐
│  Feature Engineering │  ← Process freq, entropy, parent-child, ext IPs
└──────────┬───────────┘
           │
           ▼
┌─────────────────────────────────────────────┐
│          Detection Engine                   │
│  ┌──────────────────┐ ┌──────────────────┐  │
│  │  Random Forest   │ │ Isolation Forest │  │
│  │  (Supervised)    │ │  (Anomaly)       │  │
│  └────────┬─────────┘ └────────┬─────────┘  │
│           └──────────┬──────────┘            │
│                      ▼                       │
│            Ensemble Score (0–1)              │
└───────────────────┬──────────────────────────┘
                    │
           ┌────────┴──────────┐
           ▼                   ▼
    Alert Generation      DFIR Storage
    (Risk Scoring)        (Session Logs)
           │                   │
           ▼                   ▼
    Streamlit Dashboard   Report Export
```

### Modules

| Module | File | Responsibility |
|--------|------|----------------|
| Ingestion | `ingestion.py` | Parse & normalize Sysmon logs |
| Features | `features.py` | Extract behavioral features |
| Models | `models.py` | RF + IF training & prediction |
| Detection | `detection.py` | Scoring, alerting, risk summary |
| Simulation | `simulation.py` | Synthetic ransomware generation |
| DFIR | `dfir.py` | Session storage & forensic export |
| Evaluation | `evaluation.py` | Metrics, ROC, false positives |
| API | `main.py` | FastAPI REST backend |
| Dashboard | `app.py` | Streamlit SOC interface |
        """)

    with tab2:
        st.markdown("""
## Sysmon in DFIR

**System Monitor (Sysmon)** is a Windows system service and device driver that logs detailed system activity to the Windows event log, providing rich telemetry for threat hunting and incident response.

### Relevant Event IDs

| Event ID | Name | DFIR Relevance |
|----------|------|----------------|
| **1** | ProcessCreate | Detect malicious process spawn chains (e.g., Word→cmd→PowerShell) |
| **3** | NetworkConnect | Identify C2 beaconing, lateral movement, data exfiltration |
| **11** | FileCreate | Detect rapid file renaming/encryption, dropped payloads |
| **13** | RegistrySetValue | Detect persistence mechanisms, ransomware registry marks |

### Key Ransomware Indicators

**Process-based:**
- `vssadmin.exe` deleting shadow copies
- `bcdedit.exe` disabling recovery
- `cmd.exe` / `powershell.exe` with encoded commands
- Unusual parent-child chains (explorer → cmd → powershell)

**File-based:**
- Rapid creation of files with `.encrypted`, `.wncry`, `.locked` extensions
- High-entropy filenames (encrypted content)
- Mass file modification in user directories

**Network-based:**
- Connections to external IPs on non-standard ports
- C2 beaconing (periodic connections to same IP)

**Registry-based:**
- Run keys for persistence
- VSS service disabling
        """)

    with tab3:
        st.markdown("""
## ML Detection Models

### Random Forest (Supervised)

**Training:** Requires labeled dataset (ransomware=1, benign=0)

**Feature importance ranking (typical):**
1. `is_suspicious_cmdline` — Highest signal (vssadmin, bcdedit, -enc)
2. `is_suspicious_process` — Known attack tools
3. `file_spike` — Rapid file creation burst
4. `suspicious_parent_child` — Attack chains
5. `file_entropy` — Encrypted file names
6. `is_external_ip` — C2 communication

**Strengths:** High precision, interpretable, fast inference

**Limitations:** Requires labeled training data; may miss novel variants

### Isolation Forest (Anomaly Detection)

**Training:** Unsupervised — learns "normal" behavior, flags deviations

**Mechanism:** Randomly partitions feature space; anomalies require fewer splits

**Strengths:** Detects zero-day ransomware, no labels required

**Limitations:** Higher false positive rate; threshold tuning required

### Ensemble Scoring

```
ensemble_score = 0.6 × RF_probability + 0.4 × IF_anomaly_score
alert = ensemble_score > 0.5
```

**Risk Levels:**
- 🔴 Critical: score > 0.80
- 🟠 High: score 0.60–0.80
- 🔵 Medium: score 0.30–0.60
- 🟢 Low: score < 0.30
        """)

    with tab4:
        st.markdown("""
## REST API Reference

Base URL: `http://localhost:8000`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | API and model status |
| POST | `/train_model?generate_data=true` | Train RF + IF models |
| POST | `/analyze_logs` | Upload & analyze log file |
| POST | `/analyze_logs/json` | Analyze events as JSON body |
| POST | `/simulate_attack?sim_type=encryption` | Run attack simulation |
| GET | `/alerts?limit=100` | Get detection alerts |
| DELETE | `/alerts` | Clear all alerts |
| POST | `/evaluate` | Evaluate model performance |
| GET | `/dfir/sessions` | List DFIR sessions |
| GET | `/dfir/sessions/{id}` | Session investigation summary |
| GET | `/dfir/sessions/{id}/export?fmt=json` | Export forensic report |

### Simulation Types
- `encryption` — Rapid file encryption pattern (WannaCry-style)
- `shadow_copy` — VSS deletion chain
- `combined` — Full attack chain
- `benign` — Normal system activity baseline
        """)
