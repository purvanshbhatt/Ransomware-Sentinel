import os
import json
import random
import numpy as np
from datetime import datetime, timedelta
from simulation import simulate_rapid_encryption, simulate_shadow_copy_deletion, simulate_benign_activity

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "synthetic")
os.makedirs(DATA_DIR, exist_ok=True)


def generate_dataset(n_benign: int = 500, n_ransomware_events: int = 200) -> str:
    base = datetime(2024, 1, 15, 8, 0, 0)
    all_events = []

    # Benign activity across multiple time windows
    for i in range(5):
        chunk_time = base + timedelta(hours=i * 2)
        events = simulate_benign_activity(n_events=n_benign // 5, base_time=chunk_time)
        all_events.extend(events)

    # Ransomware attacks at different time slots
    attack_time_1 = base + timedelta(hours=3, minutes=22)
    all_events.extend(simulate_rapid_encryption(n_files=30, base_time=attack_time_1))

    attack_time_2 = base + timedelta(hours=7, minutes=5)
    all_events.extend(simulate_shadow_copy_deletion(base_time=attack_time_2))

    attack_time_3 = base + timedelta(hours=9, minutes=44)
    all_events.extend(simulate_rapid_encryption(n_files=20, base_time=attack_time_3))
    all_events.extend(simulate_shadow_copy_deletion(base_time=attack_time_3 + timedelta(seconds=60)))

    random.shuffle(all_events)

    out_path = os.path.join(DATA_DIR, "synthetic_logs.json")
    with open(out_path, "w") as f:
        json.dump(all_events, f, indent=2, default=str)

    label_counts = {
        "total": len(all_events),
        "ransomware": sum(1 for e in all_events if e.get("label", 0) == 1),
        "benign": sum(1 for e in all_events if e.get("label", 0) == 0),
    }
    print(f"Generated {label_counts['total']} events: {label_counts['ransomware']} ransomware, {label_counts['benign']} benign")
    print(f"Saved to: {out_path}")
    return out_path


if __name__ == "__main__":
    generate_dataset()
