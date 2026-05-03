import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, roc_curve
)
from features import FEATURE_COLUMNS, get_feature_matrix

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "models")
os.makedirs(MODEL_DIR, exist_ok=True)

RF_PATH = os.path.join(MODEL_DIR, "random_forest.joblib")
IF_PATH = os.path.join(MODEL_DIR, "isolation_forest.joblib")
SCALER_PATH = os.path.join(MODEL_DIR, "scaler.joblib")


class RansomwareDetector:
    def __init__(self):
        self.rf_model = None
        self.if_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self._try_load()

    def _try_load(self):
        try:
            if os.path.exists(RF_PATH):
                self.rf_model = joblib.load(RF_PATH)
            if os.path.exists(IF_PATH):
                self.if_model = joblib.load(IF_PATH)
            if os.path.exists(SCALER_PATH):
                self.scaler = joblib.load(SCALER_PATH)
            if self.rf_model is not None and self.if_model is not None:
                self.is_trained = True
        except Exception:
            pass

    def train(self, df: pd.DataFrame) -> dict:
        X = get_feature_matrix(df)
        y = df["label"].values if "label" in df.columns else np.zeros(len(df))

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )

        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # Random Forest
        self.rf_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_split=4,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        self.rf_model.fit(X_train_scaled, y_train)

        # Isolation Forest (unsupervised — trains on all data)
        self.if_model = IsolationForest(
            n_estimators=200,
            contamination=0.15,
            random_state=42,
            n_jobs=-1,
        )
        self.if_model.fit(X_train_scaled)

        self.is_trained = True
        joblib.dump(self.rf_model, RF_PATH)
        joblib.dump(self.if_model, IF_PATH)
        joblib.dump(self.scaler, SCALER_PATH)

        # Evaluation
        rf_pred = self.rf_model.predict(X_test_scaled)
        rf_proba = self.rf_model.predict_proba(X_test_scaled)[:, 1]

        if_raw = self.if_model.predict(X_test_scaled)
        if_pred = np.where(if_raw == -1, 1, 0)

        fpr, tpr, _ = roc_curve(y_test, rf_proba)
        cm = confusion_matrix(y_test, rf_pred)
        fp = int(cm[0][1]) if cm.shape == (2, 2) else 0
        fn = int(cm[1][0]) if cm.shape == (2, 2) else 0

        return {
            "random_forest": {
                "accuracy": float(accuracy_score(y_test, rf_pred)),
                "precision": float(precision_score(y_test, rf_pred, zero_division=0)),
                "recall": float(recall_score(y_test, rf_pred, zero_division=0)),
                "f1": float(f1_score(y_test, rf_pred, zero_division=0)),
                "roc_auc": float(roc_auc_score(y_test, rf_proba)),
                "false_positives": fp,
                "false_negatives": fn,
                "confusion_matrix": cm.tolist(),
                "roc_curve": {"fpr": fpr.tolist(), "tpr": tpr.tolist()},
                "feature_importance": dict(
                    zip(X.columns.tolist(), self.rf_model.feature_importances_.tolist())
                ),
            },
            "isolation_forest": {
                "accuracy": float(accuracy_score(y_test, if_pred)),
                "precision": float(precision_score(y_test, if_pred, zero_division=0)),
                "recall": float(recall_score(y_test, if_pred, zero_division=0)),
                "f1": float(f1_score(y_test, if_pred, zero_division=0)),
                "confusion_matrix": confusion_matrix(y_test, if_pred).tolist(),
            },
            "samples": {
                "train": len(X_train),
                "test": len(X_test),
                "ransomware": int(y.sum()),
                "benign": int((y == 0).sum()),
            },
        }

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        if not self.is_trained:
            raise RuntimeError("Models not trained. Call /train_model first.")

        X = get_feature_matrix(df)
        Xs = self.scaler.transform(X)

        rf_proba = self.rf_model.predict_proba(Xs)[:, 1]
        rf_pred = self.rf_model.predict(Xs)

        if_raw = self.if_model.predict(Xs)
        if_anomaly = np.where(if_raw == -1, 1, 0)
        if_score = -self.if_model.score_samples(Xs)
        if_score_norm = (if_score - if_score.min()) / (if_score.max() - if_score.min() + 1e-9)

        df = df.copy()
        df["rf_probability"] = rf_proba
        df["rf_prediction"] = rf_pred
        df["if_anomaly"] = if_anomaly
        df["if_score"] = if_score_norm
        df["ensemble_score"] = 0.6 * rf_proba + 0.4 * if_score_norm
        df["alert"] = (df["ensemble_score"] > 0.5).astype(int)
        df["risk_level"] = pd.cut(
            df["ensemble_score"],
            bins=[0, 0.3, 0.6, 0.8, 1.01],
            labels=["Low", "Medium", "High", "Critical"],
        )
        return df

    def predict_single(self, feature_dict: dict) -> dict:
        row = pd.DataFrame([feature_dict])
        for col in FEATURE_COLUMNS:
            if col not in row.columns:
                row[col] = 0
        Xs = self.scaler.transform(row[FEATURE_COLUMNS].fillna(0))
        rf_proba = float(self.rf_model.predict_proba(Xs)[0][1])
        if_raw = self.if_model.predict(Xs)[0]
        if_anomaly = int(if_raw == -1)
        if_score_raw = float(-self.if_model.score_samples(Xs)[0])
        ensemble = 0.6 * rf_proba + 0.4 * min(if_score_raw, 1.0)
        risk = "Low"
        if ensemble > 0.8:
            risk = "Critical"
        elif ensemble > 0.6:
            risk = "High"
        elif ensemble > 0.3:
            risk = "Medium"
        return {
            "rf_probability": round(rf_proba, 4),
            "if_anomaly": if_anomaly,
            "ensemble_score": round(ensemble, 4),
            "risk_level": risk,
            "alert": ensemble > 0.5,
        }


_detector_instance = None


def get_detector() -> RansomwareDetector:
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = RansomwareDetector()
    return _detector_instance
