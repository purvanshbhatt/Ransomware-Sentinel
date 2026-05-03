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

app = FastAPI(
    title="Ransomware Detection API",
    description="AI-powered Ransomware Detection using Sysmon logs",
    version="1.0.0",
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
        "version": "1.0.0",
        "endpoints": [
            "/analyze_logs",
            "/train_model",
            "/simulate_attack",
            "/alerts",
            "/dfir/sessions",
            "/evaluate",
            "/health",
        ],
    }


@app.get("/health")
def health():
    detector = get_detector()
    return {
        "status": "ok",
        "models_trained": detector.is_trained,
    }


@app.post("/analyze_logs")
async def analyze_logs_endpoint(
    file: Optional[UploadFile] = File(None),
    format: str = Form("json"),
    store: bool = Form(False),
):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(
            status_code=400,
            detail="Models not trained. Call POST /train_model first (optionally with generate_data=true).",
        )

    if file is None:
        raise HTTPException(status_code=400, detail="No file uploaded.")

    content = await file.read()
    df = ingest_logs(content, fmt=format)
    if df.empty:
        raise HTTPException(status_code=422, detail="No valid Sysmon events found (supported Event IDs: 1,3,11,13).")

    summary_before = get_summary(df)
    df_scored = analyze_logs(df, detector)
    risk_summary = get_risk_summary(df_scored)

    session_id = None
    if store:
        events = json.loads(df_scored.to_json(orient="records", date_format="iso"))
        session_id = store_logs(events)

    return {
        "ingestion_summary": summary_before,
        "risk_summary": risk_summary,
        "session_id": session_id,
        "events": json.loads(df_scored.to_json(orient="records", date_format="iso")),
    }


@app.post("/analyze_logs/json")
async def analyze_logs_json(payload: EventPayload):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained. Call POST /train_model first.")

    content = json.dumps(payload.events)
    df = ingest_logs(content, fmt="json")
    if df.empty:
        raise HTTPException(status_code=422, detail="No valid events found.")

    df_scored = analyze_logs(df, detector)
    return {
        "risk_summary": get_risk_summary(df_scored),
        "events": json.loads(df_scored.to_json(orient="records", date_format="iso")),
    }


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
    return {
        "status": "trained",
        "data_path": data_path,
        "results": results,
    }


@app.post("/simulate_attack")
def simulate_attack(sim_type: str = "encryption", analyze: bool = True):
    result = run_simulation(sim_type=sim_type)
    events = result["events"]
    session_id = store_logs(events)

    analysis = None
    if analyze:
        detector = get_detector()
        if detector.is_trained:
            content = json.dumps(events)
            df = ingest_logs(content, fmt="json")
            if not df.empty:
                df_scored = analyze_logs(df, detector)
                analysis = get_risk_summary(df_scored)

    return {
        "simulation": {
            "type": sim_type,
            "total_events": result["total_events"],
            "timestamp": result["timestamp"],
        },
        "session_id": session_id,
        "risk_summary": analysis,
    }


@app.get("/alerts")
def alerts_endpoint(limit: int = 100):
    return {"alerts": get_alerts(limit=limit), "total": len(get_alerts(limit=10000))}


@app.delete("/alerts")
def clear_alerts_endpoint():
    clear_alerts()
    return {"status": "cleared"}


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


@app.post("/evaluate")
def evaluate(generate_data: bool = False):
    detector = get_detector()
    if not detector.is_trained:
        raise HTTPException(status_code=400, detail="Models not trained. Call POST /train_model first.")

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
