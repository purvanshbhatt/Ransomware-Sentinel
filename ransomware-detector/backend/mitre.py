from typing import List, Dict, Any

# MITRE ATT&CK Technique definitions relevant to ransomware
TECHNIQUES: Dict[str, Dict] = {
    "T1059.001": {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries abuse PowerShell to execute commands and scripts.",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "severity": "high",
    },
    "T1059.003": {
        "id": "T1059.003",
        "name": "Windows Command Shell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries abuse cmd.exe to execute commands.",
        "url": "https://attack.mitre.org/techniques/T1059/003/",
        "severity": "medium",
    },
    "T1490": {
        "id": "T1490",
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "description": "Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system (VSS, BCDEdit).",
        "url": "https://attack.mitre.org/techniques/T1490/",
        "severity": "critical",
    },
    "T1486": {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "description": "Adversaries may encrypt data on target systems to interrupt availability (ransomware).",
        "url": "https://attack.mitre.org/techniques/T1486/",
        "severity": "critical",
    },
    "T1071.001": {
        "id": "T1071.001",
        "name": "Web Protocols (C2)",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate using application layer protocols to avoid detection.",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
        "severity": "high",
    },
    "T1547.001": {
        "id": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Adversaries may achieve persistence by adding a program to a startup folder or registry key.",
        "url": "https://attack.mitre.org/techniques/T1547/001/",
        "severity": "high",
    },
    "T1055": {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may inject code into processes to evade defenses or elevate privileges.",
        "url": "https://attack.mitre.org/techniques/T1055/",
        "severity": "high",
    },
    "T1027": {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may attempt to make an executable or file difficult to discover via encoding (Base64 -enc).",
        "url": "https://attack.mitre.org/techniques/T1027/",
        "severity": "medium",
    },
    "T1562.001": {
        "id": "T1562.001",
        "name": "Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may modify and/or disable security tools to avoid detection (bcdedit /set recoveryenabled no).",
        "url": "https://attack.mitre.org/techniques/T1562/001/",
        "severity": "critical",
    },
    "T1204.002": {
        "id": "T1204.002",
        "name": "Malicious File",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may rely upon a user opening a malicious file in order to gain execution.",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "severity": "medium",
    },
    "T1036": {
        "id": "T1036",
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate.",
        "url": "https://attack.mitre.org/techniques/T1036/",
        "severity": "medium",
    },
    "T1003": {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may attempt to dump credentials to obtain account login information.",
        "url": "https://attack.mitre.org/techniques/T1003/",
        "severity": "critical",
    },
    "T1105": {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may transfer tools or files from external systems (certutil, bitsadmin).",
        "url": "https://attack.mitre.org/techniques/T1105/",
        "severity": "high",
    },
    "T1083": {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Adversaries may enumerate files and directories. Ransomware uses this to find files to encrypt.",
        "url": "https://attack.mitre.org/techniques/T1083/",
        "severity": "medium",
    },
}

# Tactic ordering for kill chain visualization
TACTIC_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


# Mapping rules: (event_id, match_type, match_value) → [technique_ids]
_RULES: List[Dict] = [
    # PowerShell execution
    {"event_id": 1, "field": "image", "contains": "powershell.exe", "techniques": ["T1059.001"]},
    {"event_id": 1, "field": "command_line", "contains": "-encodedcommand", "techniques": ["T1059.001", "T1027"]},
    {"event_id": 1, "field": "command_line", "contains": "-enc ", "techniques": ["T1059.001", "T1027"]},
    {"event_id": 1, "field": "command_line", "contains": "invoke-expression", "techniques": ["T1059.001"]},
    {"event_id": 1, "field": "command_line", "contains": "downloadstring", "techniques": ["T1059.001", "T1105"]},
    {"event_id": 1, "field": "command_line", "contains": "webclient", "techniques": ["T1105"]},
    # CMD execution
    {"event_id": 1, "field": "image", "contains": "cmd.exe", "techniques": ["T1059.003"]},
    # VSS / inhibit recovery
    {"event_id": 1, "field": "image", "contains": "vssadmin.exe", "techniques": ["T1490"]},
    {"event_id": 1, "field": "image", "contains": "wmic.exe", "techniques": ["T1490"]},
    {"event_id": 1, "field": "command_line", "contains": "delete shadows", "techniques": ["T1490"]},
    {"event_id": 1, "field": "command_line", "contains": "shadow copy", "techniques": ["T1490"]},
    {"event_id": 1, "field": "command_line", "contains": "wbadmin delete", "techniques": ["T1490"]},
    # BCDEdit - recovery disable
    {"event_id": 1, "field": "image", "contains": "bcdedit.exe", "techniques": ["T1490", "T1562.001"]},
    {"event_id": 1, "field": "command_line", "contains": "recoveryenabled no", "techniques": ["T1562.001"]},
    # Tool transfer
    {"event_id": 1, "field": "image", "contains": "certutil.exe", "techniques": ["T1105"]},
    {"event_id": 1, "field": "image", "contains": "bitsadmin.exe", "techniques": ["T1105"]},
    # Script execution
    {"event_id": 1, "field": "image", "contains": "wscript.exe", "techniques": ["T1059.003", "T1204.002"]},
    {"event_id": 1, "field": "image", "contains": "cscript.exe", "techniques": ["T1059.003", "T1204.002"]},
    {"event_id": 1, "field": "image", "contains": "mshta.exe", "techniques": ["T1059.003"]},
    {"event_id": 1, "field": "image", "contains": "rundll32.exe", "techniques": ["T1055"]},
    {"event_id": 1, "field": "image", "contains": "regsvr32.exe", "techniques": ["T1055"]},
    # Credential dumping
    {"event_id": 1, "field": "command_line", "contains": "lsass", "techniques": ["T1003"]},
    # File encryption indicators (Event ID 11)
    {"event_id": 11, "field": "target_filename", "contains": ".wncry", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".encrypted", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".locked", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".crypt", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".enc", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".cerber", "techniques": ["T1486"]},
    {"event_id": 11, "field": "target_filename", "contains": ".locky", "techniques": ["T1486"]},
    # Network C2 (external IPs on non-standard ports handled elsewhere)
    {"event_id": 3, "field": "destination_port", "equals": 4444, "techniques": ["T1071.001"]},
    {"event_id": 3, "field": "destination_port", "equals": 9000, "techniques": ["T1071.001"]},
    {"event_id": 3, "field": "destination_port", "equals": 8443, "techniques": ["T1071.001"]},
    # Registry persistence
    {"event_id": 13, "field": "target_object", "contains": "currentversion\\run", "techniques": ["T1547.001"]},
    {"event_id": 13, "field": "target_object", "contains": "currentversion\\runonce", "techniques": ["T1547.001"]},
    {"event_id": 13, "field": "target_object", "contains": "\\services\\vss", "techniques": ["T1490"]},
    # Discovery
    {"event_id": 1, "field": "command_line", "contains": "dir ", "techniques": ["T1083"]},
    {"event_id": 1, "field": "command_line", "contains": "tree ", "techniques": ["T1083"]},
]


def _match_rule(event: Dict, rule: Dict) -> bool:
    eid = int(event.get("event_id", event.get("EventID", 0)))
    if eid != rule["event_id"]:
        return False
    field = rule["field"]
    value = str(event.get(field, "")).lower()
    if not value:
        return False
    if "contains" in rule:
        return rule["contains"].lower() in value
    if "equals" in rule:
        try:
            return int(event.get(field, -1)) == rule["equals"]
        except Exception:
            return False
    return False


def map_event_to_mitre(event: Dict) -> List[str]:
    matched = set()
    for rule in _RULES:
        if _match_rule(event, rule):
            matched.update(rule["techniques"])
    return sorted(matched)


def enrich_events(events: List[Dict]) -> List[Dict]:
    enriched = []
    for ev in events:
        techniques = map_event_to_mitre(ev)
        ev = dict(ev)
        ev["mitre_techniques"] = techniques
        ev["mitre_tactics"] = sorted({TECHNIQUES[t]["tactic"] for t in techniques if t in TECHNIQUES})
        ev["mitre_severity"] = _max_severity(techniques)
        enriched.append(ev)
    return enriched


def _max_severity(techniques: List[str]) -> str:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "": 0}
    best = ""
    for t in techniques:
        sev = TECHNIQUES.get(t, {}).get("severity", "")
        if order.get(sev, 0) > order.get(best, 0):
            best = sev
    return best


def get_technique_detail(technique_id: str) -> Dict:
    return TECHNIQUES.get(technique_id, {"id": technique_id, "name": "Unknown", "tactic": "Unknown"})


def build_attack_matrix(events: List[Dict]) -> Dict[str, Any]:
    tactic_map: Dict[str, List[Dict]] = {t: [] for t in TACTIC_ORDER}
    all_techniques: Dict[str, int] = {}

    for ev in events:
        for tid in ev.get("mitre_techniques", []):
            all_techniques[tid] = all_techniques.get(tid, 0) + 1
            tech = TECHNIQUES.get(tid, {})
            tactic = tech.get("tactic", "Unknown")
            if tactic not in tactic_map:
                tactic_map[tactic] = []
            existing = next((x for x in tactic_map[tactic] if x["id"] == tid), None)
            if existing:
                existing["count"] += 1
            else:
                tactic_map[tactic].append({
                    "id": tid,
                    "name": tech.get("name", tid),
                    "count": 1,
                    "severity": tech.get("severity", "low"),
                    "url": tech.get("url", ""),
                })

    return {
        "tactic_coverage": {t: len(v) for t, v in tactic_map.items() if v},
        "techniques_hit": all_techniques,
        "tactic_detail": {t: v for t, v in tactic_map.items() if v},
        "total_techniques": len(all_techniques),
        "total_tactics": sum(1 for v in tactic_map.values() if v),
    }
