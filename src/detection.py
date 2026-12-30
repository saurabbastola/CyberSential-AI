"""Intrusion detection engine: validate records, predict, score severity, alert.

Usage:
    python -m src.detection --input dataset/sample_traffic_for_detection.csv --output results.csv

Severity is a configurable RISK SCORE (see config.CATEGORY_BASE_RISK and
config.SEVERITY_THRESHOLDS), not a guaranteed measure of an attack's impact:
    risk = base_risk(category) * attack_probability
"""
from __future__ import annotations

import argparse
import logging
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from src import config
from src.alert_manager import AlertManager
from src.evaluation import decide
from src.preprocessing import normalize_columns

logger = logging.getLogger(__name__)
MAX_RECORDS = 2_000_000  # guard against accidental huge uploads


class ModelNotFoundError(FileNotFoundError):
    pass


def assign_severity(category: str, attack_probability: float) -> str:
    """Map a prediction to LOW/MEDIUM/HIGH/CRITICAL using the documented rules."""
    if category == config.BENIGN_LABEL:
        return "NONE"
    risk = config.CATEGORY_BASE_RISK.get(category, config.DEFAULT_BASE_RISK) * float(attack_probability)
    for level, threshold in config.SEVERITY_THRESHOLDS:
        if risk >= threshold:
            return level
    return "LOW"


class IntrusionDetector:
    def __init__(self, model_path: Path = config.MODEL_PATH,
                 encoder_path: Path = config.LABEL_ENCODER_PATH,
                 alert_manager: AlertManager | None = None):
        model_path, encoder_path = Path(model_path), Path(encoder_path)
        if not model_path.exists() or not encoder_path.exists():
            raise ModelNotFoundError(
                f"Trained model not found ({model_path.name}). Train one first:\n"
                "  python -m src.train_model --synthetic   (demo)\n"
                "  python -m src.train_model --data dataset/network_traffic.csv"
            )
        self.pipeline = joblib.load(model_path)
        self.encoder = joblib.load(encoder_path)
        self.classes: list[str] = self.encoder.classes_.tolist()
        self.features: list[str] = list(self.pipeline.feature_names_in_)
        self.alerts = alert_manager or AlertManager()

    # ------------------------------------------------------------- validation
    def validate_input(self, df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
        """Return (feature_frame, report). Raises ValueError on unusable input.

        Non-numeric values and +/-inf become NaN and are imputed by the
        pipeline; rows where every feature is missing are rejected.
        """
        if not isinstance(df, pd.DataFrame):
            raise ValueError("Input must be a pandas DataFrame.")
        if df.empty:
            raise ValueError("Input contains no records.")
        if len(df) > MAX_RECORDS:
            raise ValueError(f"Input has {len(df):,} rows; limit is {MAX_RECORDS:,}.")
        df = normalize_columns(df)
        missing = [f for f in self.features if f not in df.columns]
        if missing:
            raise ValueError(f"Input is missing {len(missing)} required feature column(s): {missing}")
        X = df[self.features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
        empty_rows = X.isna().all(axis=1)
        if empty_rows.all():
            raise ValueError("No row contains any valid numeric feature values.")
        report = {"rows": int(len(X)), "rows_rejected": int(empty_rows.sum()),
                  "cells_imputed": int(X[~empty_rows].isna().sum().sum())}
        return X[~empty_rows], report

    # -------------------------------------------------------------- detection
    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """Predictions for each valid record (index preserved from the input)."""
        X, _ = self.validate_input(df)
        proba = self.pipeline.predict_proba(X)
        category, is_attack, attack_prob = decide(proba, self.classes)
        out = pd.DataFrame(index=X.index)
        out["Prediction"] = category
        out["Is_Attack"] = is_attack
        out["Attack_Probability"] = attack_prob.round(4)
        out["Confidence"] = np.where(is_attack, attack_prob, 1 - attack_prob).round(4)
        out["Severity"] = [assign_severity(c, p) for c, p in zip(category, attack_prob)]
        return out

    def detect(self, df: pd.DataFrame, source: str = "manual", generate_alerts: bool = True) -> dict:
        """Full detection run: predict, raise alerts, log the event."""
        _, report = self.validate_input(df)
        preds = self.predict(df)
        results = normalize_columns(df).loc[preds.index].join(preds)

        attacks = results[results["Is_Attack"]]
        created = merged = 0
        if generate_alerts and not attacks.empty:
            ports = attacks["Destination Port"] if "Destination Port" in attacks else pd.Series("", index=attacks.index)
            detections = [{
                "classification": cat, "severity": sev, "confidence": conf,
                "source": source, "destination_port": int(port) if pd.notna(port) and port != "" else "",
            } for cat, sev, conf, port in zip(attacks["Prediction"], attacks["Severity"],
                                              attacks["Attack_Probability"], ports)]
            created, merged = self.alerts.add_alerts(detections)
        event = self.alerts.log_detection_event(source, len(results), len(attacks), created, merged)
        logger.info("Detection on '%s': %d records, %d suspicious", source, len(results), len(attacks))
        return {"results": results, "validation": report, "event": event}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run intrusion detection on a CSV of flow records.")
    parser.add_argument("--input", required=True, help="CSV with CICFlowMeter feature columns")
    parser.add_argument("--output", help="Where to write per-record results (CSV)")
    parser.add_argument("--no-alerts", action="store_true", help="Do not create alerts")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        df = pd.read_csv(args.input, low_memory=False)
        out = IntrusionDetector().detect(df, source=Path(args.input).name, generate_alerts=not args.no_alerts)
    except (FileNotFoundError, ValueError) as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc
    res = out["results"]
    print(res["Prediction"].value_counts().to_string())
    print(f"Suspicious: {res['Is_Attack'].sum():,} / {len(res):,}  "
          f"(alerts created {out['event']['alerts_created']}, merged {out['event']['alerts_merged']})")
    if args.output:
        res.to_csv(args.output, index=False)
        print(f"Results written to {args.output}")


if __name__ == "__main__":
    main()
