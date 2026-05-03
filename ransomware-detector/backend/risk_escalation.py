from __future__ import annotations
import pandas as pd
import numpy as np
from datetime import timedelta
from typing import List, Dict, Any


DECAY_HALF_LIFE_SECONDS = 120.0   # risk score halves every 2 minutes without new events
ESCALATION_WINDOW_SECONDS = 300   # 5-minute window for escalation analysis
MAX_ESCALATED_SCORE = 1.0

# Score contributions per trigger
ESCALATION_WEIGHTS = {
    "alert_triggered": 0.25,
    "critical_alert": 0.40,
    "chain_partial": 0.20,
    "chain_complete_high": 0.35,
    "chain_complete_critical": 0.50,
    "new_mitre_tactic": 0.15,
    "external_ip_contact": 0.15,
    "file_spike": 0.20,
    "process_spike": 0.15,
    "registry_modification": 0.10,
    "suspicious_cmdline": 0.20,
}


def compute_escalation_timeline(
    df: pd.DataFrame,
    chain_matches: List[Dict],
    mitre_events: List[Dict],
) -> List[Dict[str, Any]]:
    """
    Produce a per-minute risk escalation timeline.
    Each entry carries:
      - timestamp (minute bucket)
      - base_score       (from ML ensemble)
      - escalated_score  (adds chain + MITRE + temporal context)
      - delta            (change from previous bucket)
      - triggers         (what caused the escalation)
      - alert_count      (events flagged in this minute)
      - mitre_techniques (new techniques seen this minute)
      - risk_level       (Critical/High/Medium/Low)
    """
    if df.empty:
        return []

    df = df.copy()
    # Normalize timestamp — raw events use UtcTime, ingested events use timestamp
    if "timestamp" not in df.columns:
        if "UtcTime" in df.columns:
            df["timestamp"] = df["UtcTime"]
        else:
            return []
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp")

    # Build per-minute buckets
    df["minute"] = df["timestamp"].dt.floor("1min")
    minutes = sorted(df["minute"].unique())

    # Pre-index chain start times
    chain_start_minutes = {}
    for chain in chain_matches:
        try:
            t = pd.Timestamp(chain["first_event_time"]).floor("1min")
            key = chain["chain_id"]
            chain_start_minutes.setdefault(t, []).append(chain)
        except Exception:
            pass

    # Pre-index MITRE events
    mitre_ev_by_minute: Dict = {}
    for ev in mitre_events:
        try:
            t = pd.Timestamp(ev.get("timestamp", "")).floor("1min")
            mitre_ev_by_minute.setdefault(t, []).extend(ev.get("mitre_techniques", []))
        except Exception:
            pass

    timeline: List[Dict] = []
    running_score = 0.0
    seen_tactics: set = set()
    prev_score = 0.0
    decay_lambda = np.log(2) / DECAY_HALF_LIFE_SECONDS

    for minute in minutes:
        minute_df = df[df["minute"] == minute]
        triggers = []
        boost = 0.0

        # Base score: max ensemble score in this minute
        base_score = 0.0
        if "ensemble_score" in minute_df.columns:
            base_score = float(minute_df["ensemble_score"].max())

        # Alerts
        alert_count = int(minute_df["alert"].sum()) if "alert" in minute_df.columns else 0
        if alert_count > 0:
            boost += ESCALATION_WEIGHTS["alert_triggered"] * min(alert_count, 5)
            triggers.append(f"{alert_count} alert(s) triggered")

        critical_count = int((minute_df["risk_level"] == "Critical").sum()) if "risk_level" in minute_df.columns else 0
        if critical_count > 0:
            boost += ESCALATION_WEIGHTS["critical_alert"]
            triggers.append(f"{critical_count} critical event(s)")

        # Chains starting this minute
        for chain in chain_start_minutes.get(minute, []):
            sev = chain.get("severity", "medium")
            completeness = chain.get("completeness", 0)
            if completeness >= 1.0:
                w = ESCALATION_WEIGHTS["chain_complete_critical"] if sev == "critical" else ESCALATION_WEIGHTS["chain_complete_high"]
                triggers.append(f"Complete chain: {chain['chain_name']}")
            else:
                w = ESCALATION_WEIGHTS["chain_partial"] * completeness
                triggers.append(f"Partial chain ({completeness:.0%}): {chain['chain_name']}")
            boost += w

        # New MITRE tactics seen this minute
        minute_techniques = mitre_ev_by_minute.get(minute, [])
        minute_techniques = list(set(minute_techniques))
        new_techniques = [t for t in minute_techniques if t not in seen_tactics]
        if new_techniques:
            boost += ESCALATION_WEIGHTS["new_mitre_tactic"] * len(new_techniques)
            seen_tactics.update(new_techniques)
            triggers.append(f"New MITRE techniques: {', '.join(new_techniques[:3])}")

        # Spike indicators
        if "file_spike" in minute_df.columns and minute_df["file_spike"].max() == 1:
            boost += ESCALATION_WEIGHTS["file_spike"]
            triggers.append("File modification spike")
        if "process_spike" in minute_df.columns and minute_df["process_spike"].max() == 1:
            boost += ESCALATION_WEIGHTS["process_spike"]
            triggers.append("Process creation spike")
        if "registry_modification_count" in minute_df.columns and minute_df["registry_modification_count"].max() > 2:
            boost += ESCALATION_WEIGHTS["registry_modification"]
            triggers.append("Registry modifications")
        if "is_suspicious_cmdline" in minute_df.columns and minute_df["is_suspicious_cmdline"].max() == 1:
            boost += ESCALATION_WEIGHTS["suspicious_cmdline"]
            triggers.append("Suspicious command line")
        if "is_external_ip" in minute_df.columns and minute_df["is_external_ip"].max() == 1:
            boost += ESCALATION_WEIGHTS["external_ip_contact"]
            triggers.append("External IP contact")

        # Temporal decay: running score decays since last minute
        elapsed = 60.0  # 1 minute between buckets
        running_score = running_score * np.exp(-decay_lambda * elapsed)

        # Apply boost and base score
        running_score = min(MAX_ESCALATED_SCORE, running_score + boost + base_score * 0.3)
        delta = running_score - prev_score

        risk_level = (
            "Critical" if running_score > 0.75 else
            "High" if running_score > 0.50 else
            "Medium" if running_score > 0.25 else
            "Low"
        )

        timeline.append({
            "timestamp": str(minute),
            "base_score": round(base_score, 4),
            "escalated_score": round(running_score, 4),
            "delta": round(delta, 4),
            "triggers": triggers,
            "alert_count": alert_count,
            "new_mitre_techniques": new_techniques,
            "risk_level": risk_level,
            "event_count": len(minute_df),
        })

        prev_score = running_score

    return timeline


def escalation_summary(timeline: List[Dict]) -> Dict[str, Any]:
    if not timeline:
        return {}

    scores = [t["escalated_score"] for t in timeline]
    peak_idx = int(np.argmax(scores))
    peak = timeline[peak_idx]

    sustained_critical = sum(1 for t in timeline if t["risk_level"] == "Critical")
    escalations = [t for t in timeline if t["delta"] > 0.1]

    return {
        "peak_score": round(peak["escalated_score"], 4),
        "peak_time": peak["timestamp"],
        "peak_triggers": peak["triggers"],
        "sustained_critical_minutes": sustained_critical,
        "total_escalation_events": len(escalations),
        "overall_risk": peak["risk_level"],
        "score_trajectory": "Escalating" if scores[-1] > scores[0] else "Declining" if scores[-1] < scores[0] else "Stable",
        "mean_score": round(float(np.mean(scores)), 4),
    }
