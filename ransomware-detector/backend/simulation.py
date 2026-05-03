import random
import uuid
import numpy as np
from datetime import datetime, timedelta
from typing import List, Dict, Any


def _ts(base: datetime, offset_seconds: float) -> str:
    return (base + timedelta(seconds=offset_seconds)).isoformat()


def _random_pid() -> int:
    return random.randint(1000, 65535)


def _random_guid() -> str:
    return "{" + str(uuid.uuid4()).upper() + "}"


def _random_external_ip() -> str:
    return f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"


def simulate_rapid_encryption(n_files: int = 50, base_time: datetime = None) -> List[Dict[str, Any]]:
    base = base_time or datetime.utcnow()
    pid = _random_pid()
    guid = _random_guid()
    events = []
    extensions_before = [".docx", ".xlsx", ".pdf", ".jpg", ".png", ".txt", ".pptx"]
    crypt_ext = ".wncry"

    # Ransomware process spawned by cmd.exe
    events.append({
        "EventID": 1, "UtcTime": _ts(base, 0),
        "ProcessGuid": guid, "ProcessId": pid,
        "Image": "C:\\Windows\\Temp\\ransomware.exe",
        "CommandLine": "ransomware.exe --encrypt --key=xK9mZ3 --target=C:\\Users",
        "ParentProcessId": _random_pid(),
        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
        "label": 1,
    })

    # Shadow copy deletion
    events.append({
        "EventID": 1, "UtcTime": _ts(base, 1),
        "ProcessGuid": _random_guid(), "ProcessId": _random_pid(),
        "Image": "C:\\Windows\\System32\\vssadmin.exe",
        "CommandLine": "vssadmin.exe delete shadows /all /quiet",
        "ParentProcessId": pid,
        "ParentImage": "C:\\Windows\\Temp\\ransomware.exe",
        "label": 1,
    })

    # BCDEdit to disable recovery
    events.append({
        "EventID": 1, "UtcTime": _ts(base, 2),
        "ProcessGuid": _random_guid(), "ProcessId": _random_pid(),
        "Image": "C:\\Windows\\System32\\bcdedit.exe",
        "CommandLine": "bcdedit.exe /set {default} recoveryenabled no",
        "ParentProcessId": pid,
        "ParentImage": "C:\\Windows\\Temp\\ransomware.exe",
        "label": 1,
    })

    # Rapid file creation (encrypted files)
    for i in range(n_files):
        orig_ext = random.choice(extensions_before)
        filename = f"C:\\Users\\User\\Documents\\file_{i:04d}{orig_ext}{crypt_ext}"
        events.append({
            "EventID": 11, "UtcTime": _ts(base, 3 + i * 0.3),
            "ProcessGuid": guid, "ProcessId": pid,
            "Image": "C:\\Windows\\Temp\\ransomware.exe",
            "TargetFilename": filename,
            "label": 1,
        })

    # Network C2 connection
    events.append({
        "EventID": 3, "UtcTime": _ts(base, 5),
        "ProcessId": pid,
        "Image": "C:\\Windows\\Temp\\ransomware.exe",
        "DestinationIp": _random_external_ip(),
        "DestinationPort": random.choice([443, 8443, 9000, 4444]),
        "Protocol": "tcp",
        "label": 1,
    })

    # Registry modification (persistence)
    events.append({
        "EventID": 13, "UtcTime": _ts(base, 6),
        "ProcessId": pid,
        "Image": "C:\\Windows\\Temp\\ransomware.exe",
        "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\SysHelper",
        "Details": "C:\\Windows\\Temp\\ransomware.exe --persist",
        "label": 1,
    })

    return events


def simulate_shadow_copy_deletion(base_time: datetime = None) -> List[Dict[str, Any]]:
    base = base_time or datetime.utcnow()
    pid = _random_pid()
    guid = _random_guid()
    events = []

    events.append({
        "EventID": 1, "UtcTime": _ts(base, 0),
        "ProcessGuid": guid, "ProcessId": pid,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c vssadmin delete shadows /all /quiet & wbadmin delete catalog -quiet",
        "ParentProcessId": _random_pid(),
        "ParentImage": "C:\\Windows\\System32\\wscript.exe",
        "label": 1,
    })

    events.append({
        "EventID": 1, "UtcTime": _ts(base, 1),
        "ProcessGuid": _random_guid(), "ProcessId": _random_pid(),
        "Image": "C:\\Windows\\System32\\vssadmin.exe",
        "CommandLine": "vssadmin delete shadows /all /quiet",
        "ParentProcessId": pid,
        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
        "label": 1,
    })

    events.append({
        "EventID": 1, "UtcTime": _ts(base, 2),
        "ProcessGuid": _random_guid(), "ProcessId": _random_pid(),
        "Image": "C:\\Windows\\System32\\wmic.exe",
        "CommandLine": 'wmic.exe shadowcopy delete',
        "ParentProcessId": pid,
        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
        "label": 1,
    })

    events.append({
        "EventID": 13, "UtcTime": _ts(base, 3),
        "ProcessId": pid,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "TargetObject": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\VSS",
        "Details": "DWORD (0x00000004)",
        "label": 1,
    })

    return events


def simulate_benign_activity(n_events: int = 100, base_time: datetime = None) -> List[Dict[str, Any]]:
    base = base_time or datetime.utcnow()
    events = []
    benign_processes = [
        ("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs"),
        ("C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "WINWORD.EXE /n"),
        ("C:\\Windows\\explorer.exe", "explorer.exe"),
        ("C:\\Program Files\\Google\\Chrome\\chrome.exe", "chrome.exe --new-window"),
        ("C:\\Windows\\System32\\notepad.exe", "notepad.exe"),
    ]
    benign_files = [
        "C:\\Users\\User\\Documents\\report.docx",
        "C:\\Users\\User\\Downloads\\installer.exe",
        "C:\\Windows\\Temp\\update_cache.tmp",
        "C:\\Users\\User\\Pictures\\photo.jpg",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
    ]
    private_ips = ["192.168.1.1", "10.0.0.1", "172.16.0.1", "192.168.0.1"]

    for i in range(n_events):
        event_type = random.choices([1, 3, 11, 13], weights=[0.4, 0.25, 0.25, 0.1])[0]
        proc, cmd = random.choice(benign_processes)
        t = _ts(base, i * random.uniform(0.5, 5))

        if event_type == 1:
            events.append({
                "EventID": 1, "UtcTime": t,
                "ProcessGuid": _random_guid(), "ProcessId": _random_pid(),
                "Image": proc, "CommandLine": cmd,
                "ParentProcessId": _random_pid(), "ParentImage": "C:\\Windows\\explorer.exe",
                "label": 0,
            })
        elif event_type == 3:
            events.append({
                "EventID": 3, "UtcTime": t,
                "ProcessId": _random_pid(), "Image": proc,
                "DestinationIp": random.choice(private_ips),
                "DestinationPort": random.choice([80, 443, 8080, 53, 445]),
                "Protocol": "tcp", "label": 0,
            })
        elif event_type == 11:
            events.append({
                "EventID": 11, "UtcTime": t,
                "ProcessId": _random_pid(), "Image": proc,
                "TargetFilename": random.choice(benign_files),
                "label": 0,
            })
        else:
            events.append({
                "EventID": 13, "UtcTime": t,
                "ProcessId": _random_pid(), "Image": proc,
                "TargetObject": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
                "Details": "Binary Data",
                "label": 0,
            })

    return events


def run_simulation(sim_type: str = "encryption") -> Dict[str, Any]:
    base = datetime.utcnow()
    if sim_type == "encryption":
        events = simulate_rapid_encryption(n_files=30, base_time=base)
    elif sim_type == "shadow_copy":
        events = simulate_shadow_copy_deletion(base_time=base)
    elif sim_type == "combined":
        events = simulate_rapid_encryption(n_files=20, base_time=base)
        events += simulate_shadow_copy_deletion(base_time=base + timedelta(seconds=60))
    else:
        events = simulate_benign_activity(n_events=50, base_time=base)

    return {
        "simulation_type": sim_type,
        "total_events": len(events),
        "events": events,
        "timestamp": base.isoformat(),
    }
