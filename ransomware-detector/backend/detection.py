import uuid
import pandas as pd
from datetime import datetime
from typing import List, Dict, Any
from features import extract_features

ALERT_STORE: List[Dict[str, Any]] = []


def analyze_logs(df: pd.DataFrame, detector) -> pd.DataFrame:
    df_features = extract_features(df)
    if df_features.empty:
        return df_features
    df_scored = detector.predict(df_features)
    _generate_alerts(df_scored)
    return df_scored


def _generate_alerts(df: pd.DataFrame):
    alerted = df[df["alert"] == 1]
    for _, row in alerted.iterrows():
        alert = {
            "id": str(uuid.uuid4())[:8],
            "timestamp": str(row.get("timestamp", datetime.utcnow())),
            "event_id": int(row.get("event_id", 0)),
            "event_name": str(row.get("event_name", "")),
            "image": str(row.get("image", "")),
            "risk_level": str(row.get("risk_level", "Unknown")),
            "ensemble_score": round(float(row.get("ensemble_score", 0)), 4),
            "rf_probability": round(float(row.get("rf_probability", 0)), 4),
            "if_anomaly": bool(row.get("if_anomaly", False)),
            "command_line": str(row.get("command_line", "")),
            "target_filename": str(row.get("target_filename", "")),
            "destination_ip": str(row.get("destination_ip", "")),
            "is_suspicious_process": bool(row.get("is_suspicious_process", False)),
            "is_suspicious_cmdline": bool(row.get("is_suspicious_cmdline", False)),
        }
        ALERT_STORE.append(alert)


def get_alerts(limit: int = 100) -> List[Dict[str, Any]]:
    return ALERT_STORE[-limit:]


def clear_alerts():
    ALERT_STORE.clear()


def score_event(event: dict, detector) -> dict:
    df = pd.DataFrame([event])
    df_features = extract_features(df)
    result = detector.predict_single(df_features.iloc[0].to_dict() if not df_features.empty else {})
    return result


def get_risk_summary(df: pd.DataFrame) -> dict:
    if df.empty or "risk_level" not in df.columns:
        return {}
    counts = df["risk_level"].value_counts().to_dict()
    total = len(df)
    alerted = int(df["alert"].sum()) if "alert" in df.columns else 0
    return {
        "total_events": total,
        "alerts_triggered": alerted,
        "alert_rate": round(alerted / total, 4) if total else 0,
        "risk_distribution": {str(k): int(v) for k, v in counts.items()},
        "avg_ensemble_score": round(float(df["ensemble_score"].mean()), 4) if "ensemble_score" in df.columns else 0,
        "max_ensemble_score": round(float(df["ensemble_score"].max()), 4) if "ensemble_score" in df.columns else 0,
    }
