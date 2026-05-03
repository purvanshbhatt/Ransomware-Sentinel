import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, roc_curve, classification_report
)
from typing import Dict, Any


def evaluate_predictions(df: pd.DataFrame) -> Dict[str, Any]:
    if "label" not in df.columns or "rf_prediction" not in df.columns:
        return {"error": "Missing label or prediction columns"}

    y_true = df["label"].values
    rf_pred = df["rf_prediction"].values
    rf_proba = df["rf_probability"].values if "rf_probability" in df.columns else rf_pred

    if_pred = df["if_anomaly"].values if "if_anomaly" in df.columns else rf_pred

    def metrics(y_true, y_pred, y_proba=None):
        cm = confusion_matrix(y_true, y_pred)
        fp = int(cm[0][1]) if cm.shape == (2, 2) else 0
        fn = int(cm[1][0]) if cm.shape == (2, 2) else 0
        tp = int(cm[1][1]) if cm.shape == (2, 2) else 0
        tn = int(cm[0][0]) if cm.shape == (2, 2) else 0
        result = {
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "false_positives": fp,
            "false_negatives": fn,
            "true_positives": tp,
            "true_negatives": tn,
            "fpr": round(fp / (fp + tn + 1e-9), 4),
            "confusion_matrix": cm.tolist(),
        }
        if y_proba is not None:
            try:
                fpr, tpr, thresholds = roc_curve(y_true, y_proba)
                result["roc_auc"] = round(float(roc_auc_score(y_true, y_proba)), 4)
                result["roc_curve"] = {
                    "fpr": fpr.tolist(),
                    "tpr": tpr.tolist(),
                    "thresholds": thresholds.tolist(),
                }
            except Exception:
                pass
        return result

    rf_metrics = metrics(y_true, rf_pred, rf_proba)
    if_metrics = metrics(y_true, if_pred)

    # False positive analysis
    fp_mask = (y_true == 0) & (rf_pred == 1)
    fp_events = df[fp_mask][["event_name", "image", "rf_probability"]].to_dict(orient="records") if fp_mask.any() else []

    return {
        "random_forest": rf_metrics,
        "isolation_forest": if_metrics,
        "comparison": {
            "rf_f1": rf_metrics["f1"],
            "if_f1": if_metrics["f1"],
            "rf_recall": rf_metrics["recall"],
            "if_recall": if_metrics["recall"],
            "winner": "Random Forest" if rf_metrics["f1"] >= if_metrics["f1"] else "Isolation Forest",
            "note": "RF uses labeled training data (supervised); IF is unsupervised anomaly detection.",
        },
        "false_positive_analysis": {
            "count": int(fp_mask.sum()),
            "rate": round(float(fp_mask.sum() / (y_true == 0).sum()), 4) if (y_true == 0).sum() > 0 else 0,
            "sample_fp_events": fp_events[:10],
        },
        "dataset_stats": {
            "total": len(y_true),
            "ransomware": int(y_true.sum()),
            "benign": int((y_true == 0).sum()),
            "class_balance": round(float(y_true.sum() / len(y_true)), 4),
        },
    }


def detection_latency_report(df: pd.DataFrame) -> Dict[str, Any]:
    if "timestamp" not in df.columns or "alert" not in df.columns:
        return {}
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    alert_times = df[df["alert"] == 1]["timestamp"].dropna()
    first_attack = df[df.get("label", pd.Series(0, index=df.index)) == 1]["timestamp"].dropna().min() if "label" in df.columns else None
    first_alert = alert_times.min() if len(alert_times) > 0 else None

    latency = None
    if first_attack and first_alert:
        latency = round((first_alert - first_attack).total_seconds(), 3)

    return {
        "first_attack_event": str(first_attack) if first_attack else None,
        "first_alert_time": str(first_alert) if first_alert else None,
        "detection_latency_seconds": latency,
        "total_alerts": int(alert_times.count()),
        "note": "Latency measures time from first malicious event to first alert.",
    }
