import json
import csv
import io
import pandas as pd
from datetime import datetime
from typing import Union

SUPPORTED_EVENT_IDS = {1, 3, 11, 13}

EVENT_ID_NAMES = {
    1: "ProcessCreate",
    3: "NetworkConnect",
    11: "FileCreate",
    13: "RegistrySetValue",
}

REQUIRED_FIELDS = {
    1: ["EventID", "UtcTime", "ProcessGuid", "ProcessId", "Image", "CommandLine", "ParentProcessId", "ParentImage"],
    3: ["EventID", "UtcTime", "ProcessId", "Image", "DestinationIp", "DestinationPort", "Protocol"],
    11: ["EventID", "UtcTime", "ProcessId", "Image", "TargetFilename"],
    13: ["EventID", "UtcTime", "ProcessId", "Image", "TargetObject", "Details"],
}


def _normalize_record(record: dict) -> dict:
    normalized = {}
    normalized["event_id"] = int(record.get("EventID", record.get("event_id", 0)))
    normalized["event_name"] = EVENT_ID_NAMES.get(normalized["event_id"], "Unknown")
    normalized["timestamp"] = record.get("UtcTime", record.get("timestamp", datetime.utcnow().isoformat()))
    normalized["process_id"] = int(record.get("ProcessId", record.get("process_id", 0)) or 0)
    normalized["process_guid"] = record.get("ProcessGuid", record.get("process_guid", ""))
    normalized["image"] = record.get("Image", record.get("image", ""))
    normalized["command_line"] = record.get("CommandLine", record.get("command_line", ""))
    normalized["parent_process_id"] = int(record.get("ParentProcessId", record.get("parent_process_id", 0)) or 0)
    normalized["parent_image"] = record.get("ParentImage", record.get("parent_image", ""))
    normalized["destination_ip"] = record.get("DestinationIp", record.get("destination_ip", ""))
    normalized["destination_port"] = int(record.get("DestinationPort", record.get("destination_port", 0)) or 0)
    normalized["protocol"] = record.get("Protocol", record.get("protocol", ""))
    normalized["target_filename"] = record.get("TargetFilename", record.get("target_filename", ""))
    normalized["target_object"] = record.get("TargetObject", record.get("target_object", ""))
    normalized["registry_details"] = record.get("Details", record.get("registry_details", ""))
    normalized["label"] = record.get("label", 0)
    return normalized


def parse_json_logs(content: Union[str, bytes]) -> pd.DataFrame:
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    try:
        data = json.loads(content)
        if isinstance(data, dict):
            data = [data]
    except json.JSONDecodeError:
        lines = content.strip().splitlines()
        data = [json.loads(line) for line in lines if line.strip()]

    records = []
    for item in data:
        eid = int(item.get("EventID", item.get("event_id", 0)))
        if eid in SUPPORTED_EVENT_IDS:
            records.append(_normalize_record(item))
    return pd.DataFrame(records) if records else pd.DataFrame()


def parse_csv_logs(content: Union[str, bytes]) -> pd.DataFrame:
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    reader = csv.DictReader(io.StringIO(content))
    records = []
    for row in reader:
        eid = int(row.get("EventID", row.get("event_id", 0)) or 0)
        if eid in SUPPORTED_EVENT_IDS:
            records.append(_normalize_record(row))
    return pd.DataFrame(records) if records else pd.DataFrame()


def ingest_logs(content: Union[str, bytes], fmt: str = "json") -> pd.DataFrame:
    fmt = fmt.lower().strip()
    if fmt == "json":
        df = parse_json_logs(content)
    elif fmt == "csv":
        df = parse_csv_logs(content)
    else:
        raise ValueError(f"Unsupported format: {fmt}. Use 'json' or 'csv'.")

    if df.empty:
        return df

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df


def get_summary(df: pd.DataFrame) -> dict:
    if df.empty:
        return {"total": 0, "events": {}}
    summary = {
        "total": len(df),
        "events": df["event_name"].value_counts().to_dict(),
        "time_range": {
            "start": str(df["timestamp"].min()),
            "end": str(df["timestamp"].max()),
        },
        "unique_processes": int(df["image"].nunique()),
        "unique_ips": int(df[df["destination_ip"] != ""]["destination_ip"].nunique()),
    }
    return summary
