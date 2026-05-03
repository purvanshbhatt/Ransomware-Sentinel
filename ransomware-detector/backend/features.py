import pandas as pd
import numpy as np
from scipy.stats import entropy as scipy_entropy


SUSPICIOUS_EXTENSIONS = {
    ".encrypted", ".enc", ".locked", ".crypto", ".vault", ".wncry",
    ".wncry", ".crypt", ".crypz", ".cerber", ".locky", ".zepto",
    ".thor", ".aaa", ".abc", ".xyz", ".zzz", ".micro", ".ttt",
}

SUSPICIOUS_PROCESSES = {
    "vssadmin.exe", "wmic.exe", "bcdedit.exe", "cipher.exe", "schtasks.exe",
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
}

SUSPICIOUS_CMDLINE_KEYWORDS = [
    "delete shadows", "shadow copy", "vssadmin delete", "wbadmin delete",
    "bcdedit /set", "recoveryenabled no", "cipher /w", "-enc ", "-encodedcommand",
    "invoke-expression", "iex(", "downloadstring", "webclient",
]

PRIVATE_IP_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                        "172.30.", "172.31.", "192.168.", "127.", "169.254.")


def _is_external_ip(ip: str) -> bool:
    if not ip:
        return False
    return not any(ip.startswith(prefix) for prefix in PRIVATE_IP_PREFIXES)


def _file_entropy(filename: str) -> float:
    if not filename:
        return 0.0
    name = filename.replace("\\", "/").split("/")[-1]
    chars = [ord(c) for c in name]
    if len(chars) < 2:
        return 0.0
    counts = np.bincount(chars, minlength=256).astype(float)
    counts = counts[counts > 0]
    probs = counts / counts.sum()
    return float(scipy_entropy(probs, base=2))


def _suspicious_extension(filename: str) -> int:
    if not filename:
        return 0
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return int(ext in SUSPICIOUS_EXTENSIONS)


def _suspicious_process(image: str) -> int:
    if not image:
        return 0
    name = image.replace("\\", "/").split("/")[-1].lower()
    return int(name in SUSPICIOUS_PROCESSES)


def _suspicious_cmdline(cmdline: str) -> int:
    if not cmdline:
        return 0
    lower = cmdline.lower()
    return int(any(kw in lower for kw in SUSPICIOUS_CMDLINE_KEYWORDS))


def extract_features(df: pd.DataFrame, window_seconds: int = 60) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()

    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)

    df["ts_unix"] = df["timestamp"].astype(np.int64) // 10**9

    # Event-level features
    df["is_suspicious_process"] = df["image"].apply(_suspicious_process)
    df["is_suspicious_cmdline"] = df["command_line"].apply(_suspicious_cmdline)
    df["is_suspicious_extension"] = df["target_filename"].apply(_suspicious_extension)
    df["file_entropy"] = df["target_filename"].apply(_file_entropy)
    df["is_external_ip"] = df["destination_ip"].apply(_is_external_ip).astype(int)

    # Parent-child suspicion: suspicious parent spawning child
    df["suspicious_parent_child"] = (
        (df["parent_image"].apply(_suspicious_process) == 1) &
        (df["is_suspicious_process"] == 1)
    ).astype(int)

    # Rolling window features grouped by process
    df = df.sort_values("ts_unix").reset_index(drop=True)

    df["process_creation_count"] = 0
    df["file_modification_count"] = 0
    df["network_connection_count"] = 0
    df["registry_modification_count"] = 0

    for i, row in df.iterrows():
        t = row["ts_unix"]
        window_mask = (df["ts_unix"] >= t - window_seconds) & (df["ts_unix"] <= t)
        window_df = df[window_mask]
        df.at[i, "process_creation_count"] = int((window_df["event_id"] == 1).sum())
        df.at[i, "file_modification_count"] = int((window_df["event_id"] == 11).sum())
        df.at[i, "network_connection_count"] = int((window_df["event_id"] == 3).sum())
        df.at[i, "registry_modification_count"] = int((window_df["event_id"] == 13).sum())

    # Spike indicators (threshold-based)
    df["file_spike"] = (df["file_modification_count"] > 10).astype(int)
    df["process_spike"] = (df["process_creation_count"] > 5).astype(int)
    df["network_spike"] = (df["network_connection_count"] > 8).astype(int)

    # Aggregate risk indicator
    df["risk_score_raw"] = (
        df["is_suspicious_process"] * 2 +
        df["is_suspicious_cmdline"] * 3 +
        df["is_suspicious_extension"] * 2 +
        df["file_entropy"] * 0.5 +
        df["is_external_ip"] * 1.5 +
        df["suspicious_parent_child"] * 2 +
        df["file_spike"] * 2 +
        df["process_spike"] * 1.5 +
        df["network_spike"] * 1.5
    )

    return df


FEATURE_COLUMNS = [
    "is_suspicious_process",
    "is_suspicious_cmdline",
    "is_suspicious_extension",
    "file_entropy",
    "is_external_ip",
    "suspicious_parent_child",
    "process_creation_count",
    "file_modification_count",
    "network_connection_count",
    "registry_modification_count",
    "file_spike",
    "process_spike",
    "network_spike",
    "risk_score_raw",
]


def get_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    available = [c for c in FEATURE_COLUMNS if c in df.columns]
    return df[available].fillna(0)
