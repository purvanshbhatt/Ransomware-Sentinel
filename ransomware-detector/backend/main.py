import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import json
from typing import Optional
import pandas as pd
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from ingestion import ingest_logs, get_summary
from features import extract_features
from models import get_detector
from detection import analyze_logs, get_alerts, clear_alerts, get_risk_summary
from simulation import run_simulation
from dfir import store_logs, list_sessions, load_session, export_report, get_investigation_summary
from evaluation import evaluate_predictions, detection_latency_report
from data_generator import generate_dataset
from mitre import enrich_events, build_attack_matrix, map_event_to_mitre, TECHNIQUES, TACTIC_ORDER
from chain_detector import detect_chains, CHAIN_LIBRARY
from risk_escalation import compute_escalation_timeline, escalation_summary

app = FastAPI(
    title="Ransomware Detection API",
    description="AI-powered Ransomware Detection using Sysmon logs — with MITRE ATT&CK, chain detection, risk escalation",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class EventPayload(BaseModel):
    events: list
    format: str = "json"


@app.get("/")
def root():
    return {
        "service": "Ransomware Detection API",
        "version": "2.0.0",
        "endpoints": [
            "/analyze_logs", "/train_model", "/simulate_attack",
            "/alerts", "/dfir/sessions", "/evaluate", "/health",
            "/mitre/matrix", "/mitre/techniques",
            "/chains/library", "/chains/detect",
            "/escalation",
        ],
    }


@app.get("/health")
def health():
    detector = get_detector()
    return {"status": "ok", "models_trained": detector.is_trained, "version": "2.0.0"}


# ─── Core Analysis ────────────────────────────────────────────────────────────

def _enrich_only(events_raw: list, store: bool = False) -> dict:
    """MITRE + chain detection without ML — works even before model is trained.
    Always normalizes field names through the ingestion pipeline first so that
    MITRE rules and chain conditions (which use lowercase snake_case) match correctly."""
    # Normalize through ingestion — converts Image→image, CommandLine→command_line, etc.
    content = json.dumps(events_raw)
    df_norm = ingest_logs(content, fmt="json")
    if not df_norm.empty:
        normalized = json.loads(df_norm.to_json(orient="records", date_format="iso"))
    else:
        normalized = events_raw  # fallback — rules may partially match

    enriched = enrich_events(normalized)
    attack_matrix = build_attack_matrix(enriched)
    chains = detect_chains(enriched)

    df_stub = pd.DataFrame(enriched)
    if "timestamp" in df_stub.columns:
        df_stub["timestamp"] = pd.to_datetime(df_stub["timestamp"], errors="coerce")
    if "ensemble_score" not in df_stub.columns:
        raw = df_stub.get("risk_score_raw", pd.Series(0.0, index=df_stub.index))
        df_stub["ensemble_score"] = (raw.clip(upper=15.0) / 15.0).fillna(0.0)
    if "alert" not in df_stub.columns:
        df_stub["alert"] = (df_stub["ensemble_score"] > 0.4).astype(int)
    if "risk_level" not in df_stub.columns:
        df_stub["risk_level"] = pd.cut(df_stub["ensemble_score"],
            bins=[0, 0.3, 0.6, 0.8, 1.01], labels=["Low", "Medium", "High", "Critical"])

    timeline = compute_escalation_timeline(df_stub, chains, enriched)
    esc_sum = escalation_summary(timeline)

    session_id = None
    if store:
        session_id = store_logs(enriched)

    return {
        "attack_matrix": attack_matrix,
        "chains_detected": chains,
        "escalation_timeline": timeline,
        "escalation_summary": esc_sum,
        "session_id": session_id,
        "events": enriched,
    }


def _full_analysis(events_raw: list, detector, store: bool = False):
    """Shared logic: ingest → features → ML → MITRE → chains → escalation."""
    content = json.dumps(events_raw)
    df = ingest_logs(content, fmt="json")
    if df.empty:
        return None, "No valid Sysmon events found (Event IDs: 1, 3, 11, 13)"

    summary_before = get_summary(df)
    df_features = extract_features(df)
    df_scored = analyze_logs(df_features, detector)
    risk_sum = get_risk_summary(df_scored)

    # MITRE enrichment
    records = json.loads(df_scored.to_json(orient="records", date_format="iso"))
    enriched = enrich_events(records)
    attack_matrix = build_attack_matrix(enriched)

    # Attack chain detection
    chains = detect_chains(enriched)

    # Risk escalation timeline
    timeline = compute_escalation_timeline(df_scored, chains, enriched)
    esc_sum = escalation_summary(timeline)

    session_id = None
    if store:
        session_id = store_logs(enriched)

    return {
        "ingestion_summary": summary_before,
        "risk_summary": risk_sum,
        "attack_matrix": attack_matrix,
        "chains_detected": chains,
        "escalation_timeline": timeline,
        "escalation_summary": esc_sum,
        "session_id": session_id,
        "events": enriched,
    }, None


@app.post("/analyze_logs")
async def analyze_logs_endpoint(
    file: Optional[UploadFile] = File(None),
    format: str = Form("json"),
    store: bool = Form(False),
):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained. Call POST /train_model first.")
    if file is None:
        raise HTTPException(status_code=400, detail="No file uploaded.")

    content = await file.read()
    df = ingest_logs(content, fmt=format)
    if df.empty:
        raise HTTPException(status_code=422, detail="No valid Sysmon events found.")

    events_raw = json.loads(df.to_json(orient="records", date_format="iso"))
    result, err = _full_analysis(events_raw, detector, store=store)
    if err:
        raise HTTPException(status_code=422, detail=err)
    return result


@app.post("/analyze_logs/json")
async def analyze_logs_json(payload: EventPayload):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained.")
    result, err = _full_analysis(payload.events, detector)
    if err:
        raise HTTPException(status_code=422, detail=err)
    return result


@app.post("/train_model")
def train_model(generate_data: bool = True):
    detector = get_detector()
    data_path = os.path.join(os.path.dirname(__file__), "..", "data", "synthetic", "synthetic_logs.json")
    if generate_data or not os.path.exists(data_path):
        data_path = generate_dataset()
    with open(data_path) as f:
        raw = json.load(f)
    content = json.dumps(raw)
    df = ingest_logs(content, fmt="json")
    if df.empty:
        raise HTTPException(status_code=500, detail="Failed to load synthetic data.")
    df_features = extract_features(df)
    results = detector.train(df_features)
    return {"status": "trained", "data_path": data_path, "results": results}


@app.post("/simulate_attack")
def simulate_attack(sim_type: str = "encryption", analyze: bool = True):
    result = run_simulation(sim_type=sim_type)
    raw_events = result["events"]

    detector = get_detector()
    if analyze and detector.is_trained:
        # Full pipeline: ML + MITRE + chains + escalation
        content = json.dumps(raw_events)
        df = ingest_logs(content, fmt="json")
        events_for_enrich = json.loads(df.to_json(orient="records", date_format="iso")) if not df.empty else raw_events
        full, err = _full_analysis(events_for_enrich, detector, store=True)
        if full:
            return {
                "simulation": {"type": sim_type, "total_events": result["total_events"], "timestamp": result["timestamp"]},
                "session_id": full["session_id"],
                "risk_summary": full["risk_summary"],
                "chains_detected": full["chains_detected"],
                "escalation_timeline": full.get("escalation_timeline", []),
                "escalation_summary": full["escalation_summary"],
                "attack_matrix": full["attack_matrix"],
                "events": full["events"],
            }

    # MITRE + chain detection always runs — no ML required
    enriched_result = _enrich_only(raw_events, store=True)
    return {
        "simulation": {"type": sim_type, "total_events": result["total_events"], "timestamp": result["timestamp"]},
        "session_id": enriched_result["session_id"],
        "risk_summary": None,
        "chains_detected": enriched_result["chains_detected"],
        "escalation_timeline": enriched_result.get("escalation_timeline", []),
        "escalation_summary": enriched_result["escalation_summary"],
        "attack_matrix": enriched_result["attack_matrix"],
        "events": enriched_result["events"],
    }


@app.get("/alerts")
def alerts_endpoint(limit: int = 100):
    return {"alerts": get_alerts(limit=limit), "total": len(get_alerts(limit=10000))}


@app.delete("/alerts")
def clear_alerts_endpoint():
    clear_alerts()
    return {"status": "cleared"}


# ─── MITRE ATT&CK ─────────────────────────────────────────────────────────────

@app.get("/mitre/techniques")
def mitre_techniques():
    return {
        "techniques": list(TECHNIQUES.values()),
        "total": len(TECHNIQUES),
        "tactic_order": TACTIC_ORDER,
    }


@app.post("/mitre/matrix")
async def mitre_matrix(payload: EventPayload):
    enriched = enrich_events(payload.events)
    matrix = build_attack_matrix(enriched)
    return {"attack_matrix": matrix, "enriched_events": enriched}


@app.post("/mitre/enrich")
async def mitre_enrich(payload: EventPayload):
    enriched = enrich_events(payload.events)
    return {"events": enriched}


# ─── Attack Chain Detection ────────────────────────────────────────────────────

@app.get("/chains/library")
def chains_library():
    return {
        "chains": [
            {
                "id": c.id,
                "name": c.name,
                "description": c.description,
                "severity": c.severity,
                "tactic_phase": c.tactic_phase,
                "stages": len(c.stages),
                "window_seconds": c.window_seconds,
                "stage_names": [s.name for s in c.stages],
            }
            for c in CHAIN_LIBRARY
        ]
    }


@app.post("/chains/detect")
async def chains_detect(payload: EventPayload):
    enriched = enrich_events(payload.events)
    chains = detect_chains(enriched)
    return {
        "chains_detected": chains,
        "total_chains": len(chains),
        "critical_chains": sum(1 for c in chains if c["severity"] == "critical"),
    }


# ─── Risk Escalation ──────────────────────────────────────────────────────────

@app.post("/escalation")
async def escalation_endpoint(payload: EventPayload):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained.")

    content = json.dumps(payload.events)
    df = ingest_logs(content, fmt="json")
    if df.empty:
        raise HTTPException(status_code=422, detail="No valid events.")

    df_features = extract_features(df)
    df_scored = detector.predict(df_features)
    records = json.loads(df_scored.to_json(orient="records", date_format="iso"))
    enriched = enrich_events(records)
    chains = detect_chains(enriched)
    timeline = compute_escalation_timeline(df_scored, chains, enriched)
    esc_sum = escalation_summary(timeline)
    return {"timeline": timeline, "summary": esc_sum}


# ─── DFIR ────────────────────────────────────────────────────────────────────

@app.get("/dfir/sessions")
def dfir_sessions():
    return {"sessions": list_sessions()}


@app.get("/dfir/sessions/{session_id}")
def dfir_session_detail(session_id: str):
    try:
        return get_investigation_summary(session_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


@app.get("/dfir/sessions/{session_id}/export")
def dfir_export(session_id: str, fmt: str = "json"):
    try:
        path = export_report(session_id, fmt=fmt)
        return {"status": "exported", "path": path}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


# ─── Evaluation ───────────────────────────────────────────────────────────────

@app.post("/evaluate")
def evaluate(generate_data: bool = False):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained.")
    data_path = os.path.join(os.path.dirname(__file__), "..", "data", "synthetic", "synthetic_logs.json")
    if generate_data or not os.path.exists(data_path):
        data_path = generate_dataset()
    with open(data_path) as f:
        raw = json.load(f)
    content = json.dumps(raw)
    df = ingest_logs(content, fmt="json")
    df_features = extract_features(df)
    df_scored = detector.predict(df_features)
    eval_result = evaluate_predictions(df_scored)
    latency = detection_latency_report(df_scored)
    return {"evaluation": eval_result, "latency": latency}


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
