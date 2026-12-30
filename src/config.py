"""Central configuration for the Intrusion Detection System.

All paths are relative to the project root so the project runs from any
location. Paths can be overridden with environment variables (used by tests
and for custom deployments) - no credentials are stored here.
"""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _path(env_var: str, default: Path) -> Path:
    return Path(os.environ.get(env_var, default)).resolve()


DATASET_DIR = _path("IDS_DATASET_DIR", BASE_DIR / "dataset")
MODELS_DIR = _path("IDS_MODELS_DIR", BASE_DIR / "models")
LOGS_DIR = _path("IDS_LOGS_DIR", BASE_DIR / "logs")
FIGURES_DIR = _path("IDS_FIGURES_DIR", BASE_DIR / "docs" / "figures")

DATASET_PATH = DATASET_DIR / "network_traffic.csv"            # real CIC-IDS2017 data (user supplied)
SYNTHETIC_DATASET_PATH = DATASET_DIR / "synthetic_network_traffic.csv"
SAMPLE_TRAFFIC_PATH = DATASET_DIR / "sample_traffic_for_detection.csv"

MODEL_PATH = MODELS_DIR / "intrusion_model.pkl"
LABEL_ENCODER_PATH = MODELS_DIR / "label_encoder.pkl"
METRICS_PATH = MODELS_DIR / "metrics.json"

ALERTS_PATH = LOGS_DIR / "alerts.csv"
DETECTION_HISTORY_PATH = LOGS_DIR / "detection_history.csv"
LAST_RESULTS_PATH = LOGS_DIR / "last_detection_results.csv"
APP_LOG_PATH = LOGS_DIR / "ids.log"

# ---------------------------------------------------------------- ML settings
RANDOM_STATE = 42
TEST_SIZE = 0.2
LABEL_COLUMN = "Label"
BENIGN_LABEL = "BENIGN"
# Categories with fewer samples than this are merged into "Other Attack" so a
# stratified split and per-class metrics remain meaningful.
MIN_CLASS_SAMPLES = 20

# Flow features produced by CICFlowMeter (CIC-IDS2017 column names after
# whitespace normalisation). A compact, interpretable subset - every one is
# derivable from packet headers and timing, never from payload content.
FEATURES: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
]

# Header variants seen across CICFlowMeter versions / CSE-CIC-IDS2018 exports.
COLUMN_ALIASES: dict[str, str] = {
    "Dst Port": "Destination Port",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "Pkt Size Avg": "Average Packet Size",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "label": "Label",
}

# Raw CIC-IDS2017 labels -> attack category used by the model.
LABEL_CATEGORY_MAP: dict[str, str] = {
    "BENIGN": "BENIGN",
    "DDoS": "DDoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "PortScan": "PortScan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
    "Web Attack Brute Force": "Web Attack",
    "Web Attack XSS": "Web Attack",
    "Web Attack Sql Injection": "Web Attack",
}

# ------------------------------------------------------------ Severity rules
# Severity is a CONFIGURABLE RISK SCORE, not a measure of real attack impact:
#   risk = CATEGORY_BASE_RISK[category] * attack_probability
# and the risk is bucketed with SEVERITY_THRESHOLDS (checked top-down).
CATEGORY_BASE_RISK: dict[str, float] = {
    "Heartbleed": 1.0,
    "Infiltration": 1.0,
    "DDoS": 0.95,
    "DoS": 0.9,
    "Bot": 0.9,
    "Web Attack": 0.85,
    "Brute Force": 0.8,
    "Other Attack": 0.75,
    "ATTACK": 0.75,
    "PortScan": 0.6,
}
DEFAULT_BASE_RISK = 0.75
SEVERITY_THRESHOLDS: list[tuple[str, float]] = [
    ("CRITICAL", 0.85),
    ("HIGH", 0.65),
    ("MEDIUM", 0.45),
    ("LOW", 0.0),
]
SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# ------------------------------------------------------------- Alert settings
ALERT_MIN_ATTACK_PROBABILITY = 0.5   # records below this never raise an alert
DEDUP_WINDOW_SECONDS = 300           # same fingerprint within window -> merged
ALERT_STATUSES = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
