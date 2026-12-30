"""Security alert management and detection-event logging (CSV storage).

Alerts are records for a human analyst to investigate. This module never
blocks traffic or runs any defensive action.

Duplicate handling: an alert's fingerprint is (classification, destination
port, source). If an open alert (NEW / INVESTIGATING) with the same
fingerprint was last seen within DEDUP_WINDOW_SECONDS, the existing alert's
occurrence count and last_seen are updated instead of creating a new alert.
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from src import config

logger = logging.getLogger(__name__)

ALERT_COLUMNS = [
    "alert_id", "timestamp", "last_seen", "classification", "severity", "confidence",
    "description", "status", "source", "destination_port", "occurrences", "fingerprint",
]
HISTORY_COLUMNS = [
    "timestamp", "source", "records_analyzed", "benign", "suspicious",
    "detection_rate", "alerts_created", "alerts_merged",
]
OPEN_STATUSES = {"NEW", "INVESTIGATING"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AlertManager:
    """CSV-backed alert store. shortcut: whole-file rewrite, no locking - fine for one
    analyst / thousands of alerts; move to SQLite for concurrent users or large volume."""

    def __init__(self, alerts_path: Path = config.ALERTS_PATH,
                 history_path: Path = config.DETECTION_HISTORY_PATH):
        self.alerts_path = Path(alerts_path)
        self.history_path = Path(history_path)
        self.alerts_path.parent.mkdir(parents=True, exist_ok=True)
        self.history_path.parent.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------------- storage
    def load_alerts(self) -> pd.DataFrame:
        if not self.alerts_path.exists() or self.alerts_path.stat().st_size == 0:
            return pd.DataFrame(columns=ALERT_COLUMNS)
        df = pd.read_csv(self.alerts_path, dtype={"alert_id": str, "fingerprint": str})
        missing = set(ALERT_COLUMNS) - set(df.columns)
        if missing:
            raise ValueError(f"Alert file {self.alerts_path} is missing columns: {sorted(missing)}")
        return df[ALERT_COLUMNS]

    def _save(self, df: pd.DataFrame) -> None:
        tmp = self.alerts_path.with_suffix(".tmp")
        df.to_csv(tmp, index=False)
        tmp.replace(self.alerts_path)  # atomic replace: a crash never leaves a half-written file

    # --------------------------------------------------------------- creation
    @staticmethod
    def fingerprint(classification: str, destination_port, source: str) -> str:
        key = f"{classification}|{destination_port}|{source}"
        return hashlib.sha1(key.encode()).hexdigest()[:16]

    def add_alerts(self, detections: list[dict]) -> tuple[int, int]:
        """Create alerts from detection dicts. Returns (created, merged).

        Each dict needs: classification, severity, confidence, source and may
        contain destination_port and description.
        """
        if not detections:
            return 0, 0
        df = self.load_alerts()
        now = _now()
        cutoff = (now - timedelta(seconds=config.DEDUP_WINDOW_SECONDS)).isoformat()
        open_idx = {}
        if not df.empty:
            recent = df[df["status"].isin(OPEN_STATUSES) & (df["last_seen"] >= cutoff)]
            open_idx = {fp: i for i, fp in zip(recent.index, recent["fingerprint"])}

        new_rows, merged = [], 0
        for d in detections:
            for field in ("classification", "severity", "confidence", "source"):
                if field not in d:
                    raise ValueError(f"Detection is missing '{field}': {d}")
            if d["severity"] not in config.SEVERITY_ORDER:
                raise ValueError(f"Invalid severity '{d['severity']}'")
            port = d.get("destination_port", "")
            fp = self.fingerprint(d["classification"], port, d["source"])
            if fp in open_idx:
                i = open_idx[fp]
                if i >= 0:  # existing alert on disk
                    df.at[i, "occurrences"] = int(df.at[i, "occurrences"]) + 1
                    df.at[i, "last_seen"] = now.isoformat()
                    if config.SEVERITY_ORDER.index(d["severity"]) > config.SEVERITY_ORDER.index(df.at[i, "severity"]):
                        df.at[i, "severity"] = d["severity"]
                    df.at[i, "confidence"] = max(float(df.at[i, "confidence"]), float(d["confidence"]))
                else:  # alert created earlier in this same batch
                    row = new_rows[-i - 1]
                    row["occurrences"] += 1
                    if config.SEVERITY_ORDER.index(d["severity"]) > config.SEVERITY_ORDER.index(row["severity"]):
                        row["severity"] = d["severity"]
                    row["confidence"] = max(row["confidence"], round(float(d["confidence"]), 4))
                merged += 1
                continue
            new_rows.append({
                "alert_id": f"ALR-{now:%Y%m%d}-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": now.isoformat(),
                "last_seen": now.isoformat(),
                "classification": d["classification"],
                "severity": d["severity"],
                "confidence": round(float(d["confidence"]), 4),
                "description": d.get("description") or
                f"Suspected {d['classification']} traffic to port {port} detected by ML model.",
                "status": "NEW",
                "source": d["source"],
                "destination_port": port,
                "occurrences": 1,
                "fingerprint": fp,
            })
            open_idx[fp] = -len(new_rows)  # negative index -> position in new_rows

        if new_rows:
            new_df = pd.DataFrame(new_rows, columns=ALERT_COLUMNS)
            df = new_df if df.empty else pd.concat([df, new_df], ignore_index=True)
        self._save(df)
        logger.info("Alerts: %d created, %d merged into existing alerts", len(new_rows), merged)
        return len(new_rows), merged

    # ------------------------------------------------------------ query/update
    def get_alerts(self, severity: list[str] | str | None = None, status: list[str] | str | None = None,
                   search: str | None = None) -> pd.DataFrame:
        df = self.load_alerts()
        if severity:
            df = df[df["severity"].isin([severity] if isinstance(severity, str) else severity)]
        if status:
            df = df[df["status"].isin([status] if isinstance(status, str) else status)]
        if search:
            text = df[["alert_id", "classification", "description", "source"]].astype(str).agg(" ".join, axis=1)
            df = df[text.str.contains(search, case=False, regex=False)]
        return df.sort_values("timestamp", ascending=False)

    def update_status(self, alert_id: str, status: str) -> None:
        if status not in config.ALERT_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Use one of {config.ALERT_STATUSES}")
        df = self.load_alerts()
        mask = df["alert_id"] == alert_id
        if not mask.any():
            raise KeyError(f"Alert '{alert_id}' not found")
        df.loc[mask, "status"] = status
        self._save(df)
        logger.info("Alert %s status -> %s", alert_id, status)

    # ------------------------------------------------------- detection events
    def log_detection_event(self, source: str, records: int, suspicious: int,
                            created: int, merged: int) -> dict:
        event = {
            "timestamp": _now().isoformat(),
            "source": source,
            "records_analyzed": int(records),
            "benign": int(records - suspicious),
            "suspicious": int(suspicious),
            "detection_rate": round(suspicious / records, 6) if records else 0.0,
            "alerts_created": int(created),
            "alerts_merged": int(merged),
        }
        write_header = not self.history_path.exists() or self.history_path.stat().st_size == 0
        pd.DataFrame([event], columns=HISTORY_COLUMNS).to_csv(
            self.history_path, mode="a", header=write_header, index=False)
        return event

    def load_history(self) -> pd.DataFrame:
        if not self.history_path.exists() or self.history_path.stat().st_size == 0:
            return pd.DataFrame(columns=HISTORY_COLUMNS)
        return pd.read_csv(self.history_path)
