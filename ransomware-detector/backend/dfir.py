import os
import json
import csv
import uuid
from datetime import datetime
from typing import List, Dict, Any

DFIR_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "saved")
os.makedirs(DFIR_DIR, exist_ok=True)


def store_logs(events: List[Dict[str, Any]], session_id: str = None) -> str:
    if not session_id:
        session_id = datetime.utcnow().strftime("%Y%m%d_%H%M%S") + "_" + str(uuid.uuid4())[:6]
    path = os.path.join(DFIR_DIR, f"session_{session_id}.json")
    with open(path, "w") as f:
        json.dump({"session_id": session_id, "timestamp": datetime.utcnow().isoformat(), "events": events}, f, indent=2, default=str)
    return session_id


def list_sessions() -> List[Dict[str, Any]]:
    sessions = []
    for fname in sorted(os.listdir(DFIR_DIR)):
        if fname.endswith(".json") and fname.startswith("session_"):
            path = os.path.join(DFIR_DIR, fname)
            try:
                with open(path) as f:
                    data = json.load(f)
                sessions.append({
                    "session_id": data.get("session_id", fname),
                    "timestamp": data.get("timestamp", ""),
                    "event_count": len(data.get("events", [])),
                    "filename": fname,
                })
            except Exception:
                pass
    return sessions


def load_session(session_id: str) -> Dict[str, Any]:
    for fname in os.listdir(DFIR_DIR):
        if session_id in fname and fname.endswith(".json"):
            with open(os.path.join(DFIR_DIR, fname)) as f:
                return json.load(f)
    raise FileNotFoundError(f"Session {session_id} not found")


def export_report(session_id: str, fmt: str = "json") -> str:
    data = load_session(session_id)
    events = data.get("events", [])
    out_path = os.path.join(DFIR_DIR, f"report_{session_id}.{fmt}")

    if fmt == "json":
        report = {
            "report_generated": datetime.utcnow().isoformat(),
            "session_id": session_id,
            "original_timestamp": data.get("timestamp", ""),
            "total_events": len(events),
            "event_breakdown": _event_breakdown(events),
            "suspicious_events": [e for e in events if e.get("label", 0) == 1],
            "all_events": events,
        }
        with open(out_path, "w") as f:
            json.dump(report, f, indent=2, default=str)

    elif fmt == "csv":
        if not events:
            open(out_path, "w").close()
        else:
            keys = list(events[0].keys())
            with open(out_path, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(events)

    return out_path


def _event_breakdown(events: List[Dict]) -> Dict[str, int]:
    breakdown = {}
    for e in events:
        eid = str(e.get("EventID", e.get("event_id", "unknown")))
        breakdown[eid] = breakdown.get(eid, 0) + 1
    return breakdown


def get_investigation_summary(session_id: str) -> Dict[str, Any]:
    data = load_session(session_id)
    events = data.get("events", [])
    suspicious = [e for e in events if e.get("label", 0) == 1]
    unique_ips = list({e.get("DestinationIp", e.get("destination_ip", "")) for e in events if e.get("DestinationIp") or e.get("destination_ip")})
    unique_procs = list({e.get("Image", e.get("image", "")) for e in events if e.get("Image") or e.get("image")})
    return {
        "session_id": session_id,
        "timestamp": data.get("timestamp"),
        "total_events": len(events),
        "suspicious_events": len(suspicious),
        "unique_processes": unique_procs,
        "unique_ips": [ip for ip in unique_ips if ip],
        "event_breakdown": _event_breakdown(events),
        "verdict": "RANSOMWARE DETECTED" if suspicious else "BENIGN",
    }
