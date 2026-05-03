from __future__ import annotations
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import pandas as pd


# ─── Attack Chain Definitions ────────────────────────────────────────────────
# Each chain has ordered stages; an event satisfies a stage if any condition matches.
# Stages must be satisfied in sequence within the time window.

@dataclass
class ChainStage:
    name: str
    description: str
    conditions: List[Dict]   # list of {field, op, value}
    mitre_techniques: List[str] = field(default_factory=list)


@dataclass
class ChainDefinition:
    id: str
    name: str
    description: str
    severity: str               # critical / high / medium
    tactic_phase: str
    stages: List[ChainStage]
    window_seconds: int = 300   # 5-minute default correlation window


CHAIN_LIBRARY: List[ChainDefinition] = [
    ChainDefinition(
        id="CHAIN-001",
        name="Pre-Encryption Kill Chain",
        description="Shadow copy deletion followed by rapid file encryption — classic ransomware preparation.",
        severity="critical",
        tactic_phase="Impact",
        window_seconds=300,
        stages=[
            ChainStage(
                name="Shadow Copy Deletion",
                description="vssadmin/wmic used to delete backups",
                conditions=[
                    {"field": "image", "op": "contains", "value": "vssadmin.exe"},
                    {"field": "image", "op": "contains", "value": "wmic.exe"},
                    {"field": "command_line", "op": "contains", "value": "delete shadows"},
                    {"field": "command_line", "op": "contains", "value": "shadow copy"},
                ],
                mitre_techniques=["T1490"],
            ),
            ChainStage(
                name="Rapid File Encryption",
                description="Mass file creation with encrypted extensions",
                conditions=[
                    {"field": "event_id", "op": "equals", "value": 11},
                    {"field": "target_filename", "op": "contains", "value": ".wncry"},
                    {"field": "target_filename", "op": "contains", "value": ".encrypted"},
                    {"field": "target_filename", "op": "contains", "value": ".locked"},
                    {"field": "target_filename", "op": "contains", "value": ".crypt"},
                    {"field": "is_suspicious_extension", "op": "equals", "value": 1},
                ],
                mitre_techniques=["T1486"],
            ),
        ],
    ),
    ChainDefinition(
        id="CHAIN-002",
        name="Ransomware Full Attack Chain",
        description="Complete ransomware kill chain: execution → recovery inhibit → file encryption → C2 beaconing.",
        severity="critical",
        tactic_phase="Full Campaign",
        window_seconds=600,
        stages=[
            ChainStage(
                name="Malicious Process Execution",
                description="Suspicious process spawned",
                conditions=[
                    {"field": "is_suspicious_process", "op": "equals", "value": 1},
                    {"field": "is_suspicious_cmdline", "op": "equals", "value": 1},
                ],
                mitre_techniques=["T1059.003"],
            ),
            ChainStage(
                name="Inhibit System Recovery",
                description="Shadow copies / BCDEdit tampered",
                conditions=[
                    {"field": "image", "op": "contains", "value": "vssadmin.exe"},
                    {"field": "image", "op": "contains", "value": "bcdedit.exe"},
                    {"field": "command_line", "op": "contains", "value": "recoveryenabled no"},
                    {"field": "command_line", "op": "contains", "value": "delete shadows"},
                ],
                mitre_techniques=["T1490", "T1562.001"],
            ),
            ChainStage(
                name="File Encryption Activity",
                description="Encrypted file extensions written",
                conditions=[
                    {"field": "event_id", "op": "equals", "value": 11},
                    {"field": "is_suspicious_extension", "op": "equals", "value": 1},
                    {"field": "target_filename", "op": "contains", "value": ".wncry"},
                    {"field": "target_filename", "op": "contains", "value": ".encrypted"},
                ],
                mitre_techniques=["T1486"],
            ),
            ChainStage(
                name="C2 Communication",
                description="Outbound connection to external IP",
                conditions=[
                    {"field": "event_id", "op": "equals", "value": 3},
                    {"field": "is_external_ip", "op": "equals", "value": 1},
                ],
                mitre_techniques=["T1071.001"],
            ),
        ],
    ),
    ChainDefinition(
        id="CHAIN-003",
        name="Living-Off-the-Land (LOLBin) Execution",
        description="Abuse of legitimate Windows tools (LOLBins) for malicious purposes.",
        severity="high",
        tactic_phase="Execution / Defense Evasion",
        window_seconds=120,
        stages=[
            ChainStage(
                name="Script Host Execution",
                description="wscript/cscript/mshta used",
                conditions=[
                    {"field": "image", "op": "contains", "value": "wscript.exe"},
                    {"field": "image", "op": "contains", "value": "cscript.exe"},
                    {"field": "image", "op": "contains", "value": "mshta.exe"},
                ],
                mitre_techniques=["T1059.003", "T1204.002"],
            ),
            ChainStage(
                name="Shell Spawned",
                description="cmd or PowerShell spawned as child",
                conditions=[
                    {"field": "image", "op": "contains", "value": "cmd.exe"},
                    {"field": "image", "op": "contains", "value": "powershell.exe"},
                ],
                mitre_techniques=["T1059.001", "T1059.003"],
            ),
            ChainStage(
                name="Payload Dropped / Network Activity",
                description="File written or network connection made",
                conditions=[
                    {"field": "event_id", "op": "equals", "value": 11},
                    {"field": "event_id", "op": "equals", "value": 3},
                ],
                mitre_techniques=["T1105"],
            ),
        ],
    ),
    ChainDefinition(
        id="CHAIN-004",
        name="Persistence via Registry",
        description="Process creates registry run key for boot persistence.",
        severity="high",
        tactic_phase="Persistence",
        window_seconds=180,
        stages=[
            ChainStage(
                name="Suspicious Process Active",
                description="Unusual executable running",
                conditions=[
                    {"field": "is_suspicious_process", "op": "equals", "value": 1},
                    {"field": "image", "op": "contains", "value": "\\temp\\"},
                    {"field": "image", "op": "contains", "value": "\\appdata\\"},
                ],
                mitre_techniques=["T1059.003"],
            ),
            ChainStage(
                name="Registry Run Key Written",
                description="Autostart registry key modified",
                conditions=[
                    {"field": "target_object", "op": "contains", "value": "currentversion\\run"},
                    {"field": "event_id", "op": "equals", "value": 13},
                ],
                mitre_techniques=["T1547.001"],
            ),
        ],
    ),
    ChainDefinition(
        id="CHAIN-005",
        name="Obfuscated Command Execution",
        description="Encoded/obfuscated PowerShell followed by network download or file creation.",
        severity="high",
        tactic_phase="Execution / Defense Evasion",
        window_seconds=120,
        stages=[
            ChainStage(
                name="Encoded Command",
                description="PowerShell with -EncodedCommand or IEX",
                conditions=[
                    {"field": "command_line", "op": "contains", "value": "-encodedcommand"},
                    {"field": "command_line", "op": "contains", "value": "-enc "},
                    {"field": "command_line", "op": "contains", "value": "invoke-expression"},
                    {"field": "command_line", "op": "contains", "value": "iex("},
                ],
                mitre_techniques=["T1059.001", "T1027"],
            ),
            ChainStage(
                name="Download or Drop",
                description="Tool transfer or file written",
                conditions=[
                    {"field": "command_line", "op": "contains", "value": "downloadstring"},
                    {"field": "command_line", "op": "contains", "value": "webclient"},
                    {"field": "event_id", "op": "equals", "value": 11},
                    {"field": "event_id", "op": "equals", "value": 3},
                ],
                mitre_techniques=["T1105", "T1059.001"],
            ),
        ],
    ),
]


# ─── Matcher ─────────────────────────────────────────────────────────────────

def _event_matches_stage(event: Dict, stage: ChainStage) -> bool:
    for cond in stage.conditions:
        field = cond["field"]
        op = cond["op"]
        val = cond["value"]
        ev_val = event.get(field, "")

        if op == "contains":
            if isinstance(ev_val, str) and val.lower() in ev_val.lower():
                return True
        elif op == "equals":
            try:
                if int(ev_val) == int(val):
                    return True
            except Exception:
                if str(ev_val) == str(val):
                    return True
    return False


# ─── Chain Detector ──────────────────────────────────────────────────────────

@dataclass
class ChainMatch:
    chain_id: str
    chain_name: str
    severity: str
    tactic_phase: str
    description: str
    stages_matched: List[str]
    stages_total: int
    completeness: float          # 0.0–1.0
    first_event_time: str
    last_event_time: str
    duration_seconds: float
    matched_events: List[Dict]
    mitre_techniques: List[str]
    risk_score: float

    def to_dict(self) -> Dict:
        return {
            "chain_id": self.chain_id,
            "chain_name": self.chain_name,
            "severity": self.severity,
            "tactic_phase": self.tactic_phase,
            "description": self.description,
            "stages_matched": self.stages_matched,
            "stages_total": self.stages_total,
            "completeness": round(self.completeness, 3),
            "first_event_time": self.first_event_time,
            "last_event_time": self.last_event_time,
            "duration_seconds": round(self.duration_seconds, 2),
            "matched_events": self.matched_events,
            "mitre_techniques": self.mitre_techniques,
            "risk_score": round(self.risk_score, 4),
        }


def detect_chains(events: List[Dict]) -> List[Dict]:
    if not events:
        return []

    # Sort by timestamp
    def _ts(ev: Dict):
        raw = ev.get("timestamp", ev.get("UtcTime", ""))
        try:
            return pd.Timestamp(raw)
        except Exception:
            return pd.Timestamp("1970-01-01")

    sorted_events = sorted(events, key=_ts)
    matches: List[ChainMatch] = []

    for chain in CHAIN_LIBRARY:
        chain_matches = _scan_chain(sorted_events, chain, _ts)
        matches.extend(chain_matches)

    # Deduplicate overlapping matches (keep highest completeness per chain)
    seen: Dict[str, ChainMatch] = {}
    for m in matches:
        key = m.chain_id
        if key not in seen or m.completeness > seen[key].completeness:
            seen[key] = m

    return [m.to_dict() for m in seen.values()]


def _scan_chain(events: List[Dict], chain: ChainDefinition, _ts) -> List[ChainMatch]:
    results: List[ChainMatch] = []
    n = len(events)
    stages = chain.stages
    window = timedelta(seconds=chain.window_seconds)

    # Sliding window: for each event as anchor, try to match chain stages in order
    for anchor_idx, anchor in enumerate(events):
        anchor_time = _ts(anchor)
        stage_idx = 0
        matched_evs = []
        matched_stage_names = []

        for ev in events[anchor_idx:]:
            ev_time = _ts(ev)
            if ev_time - anchor_time > window:
                break
            if stage_idx >= len(stages):
                break
            stage = stages[stage_idx]
            if _event_matches_stage(ev, stage):
                matched_evs.append(ev)
                matched_stage_names.append(stage.name)
                stage_idx += 1

        if stage_idx == 0:
            continue

        completeness = stage_idx / len(stages)

        # Collect mitre techniques from matched stages
        all_techniques = []
        for i in range(stage_idx):
            all_techniques.extend(stages[i].mitre_techniques)
        all_techniques = sorted(set(all_techniques))

        # Risk score: completeness × severity weight × stage progression bonus
        severity_weight = {"critical": 1.0, "high": 0.8, "medium": 0.5}.get(chain.severity, 0.3)
        stage_bonus = 0.2 if stage_idx == len(stages) else 0.0
        risk_score = min(1.0, completeness * severity_weight + stage_bonus)

        first_t = str(_ts(matched_evs[0]))[:19] if matched_evs else ""
        last_t = str(_ts(matched_evs[-1]))[:19] if matched_evs else ""
        try:
            duration = (_ts(matched_evs[-1]) - _ts(matched_evs[0])).total_seconds()
        except Exception:
            duration = 0.0

        results.append(ChainMatch(
            chain_id=chain.id,
            chain_name=chain.name,
            severity=chain.severity,
            tactic_phase=chain.tactic_phase,
            description=chain.description,
            stages_matched=matched_stage_names,
            stages_total=len(stages),
            completeness=completeness,
            first_event_time=first_t,
            last_event_time=last_t,
            duration_seconds=duration,
            matched_events=[
                {k: str(v) for k, v in ev.items() if k in ("timestamp", "event_id", "event_name", "image", "command_line", "target_filename", "destination_ip")}
                for ev in matched_evs
            ],
            mitre_techniques=all_techniques,
            risk_score=risk_score,
        ))

    # Return only matches with at least 1 stage
    return results
