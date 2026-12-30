import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src import config
from src.detection import IntrusionDetector, ModelNotFoundError, assign_severity

ROOT = Path(__file__).resolve().parent.parent


def test_training_saves_artifacts(trained_model):
    assert config.MODEL_PATH.exists() and config.LABEL_ENCODER_PATH.exists()
    metrics = json.loads(config.METRICS_PATH.read_text())
    assert metrics["data_source"] == "synthetic"
    assert {"Random Forest", "Logistic Regression"} <= set(metrics["models"])
    for m in metrics["models"].values():
        assert 0 <= m["recall"] <= 1 and 0 <= m["false_positive_rate"] <= 1


def test_model_loading_and_prediction(trained_model, traffic, alert_manager):
    det = IntrusionDetector(alert_manager=alert_manager)
    preds = det.predict(traffic.drop(columns=["Label"]))
    assert len(preds) == len(traffic)
    assert preds["Confidence"].between(0, 1).all()
    assert set(preds["Prediction"]) <= set(det.classes)
    assert (preds.loc[~preds["Is_Attack"], "Prediction"] == "BENIGN").all()
    assert set(preds["Severity"]) <= set(config.SEVERITY_ORDER) | {"NONE"}


def test_detect_creates_alerts_and_logs(trained_model, traffic, alert_manager):
    det = IntrusionDetector(alert_manager=alert_manager)
    out = det.detect(traffic, source="unit-test")
    n_attacks = int(out["results"]["Is_Attack"].sum())
    assert n_attacks > 0
    alerts = alert_manager.load_alerts()
    assert out["event"]["alerts_created"] == len(alerts)
    assert out["event"]["alerts_created"] + out["event"]["alerts_merged"] == n_attacks
    assert len(alert_manager.load_history()) == 1


def test_missing_model_raises(tmp_path):
    with pytest.raises(ModelNotFoundError, match="train_model"):
        IntrusionDetector(tmp_path / "x.pkl", tmp_path / "y.pkl")


@pytest.mark.parametrize("bad", [
    pd.DataFrame(),
    pd.DataFrame({"Flow Duration": [1, 2]}),
    "not a dataframe",
])
def test_invalid_input_rejected(trained_model, bad, alert_manager):
    with pytest.raises(ValueError):
        IntrusionDetector(alert_manager=alert_manager).predict(bad)


def test_garbage_values_are_imputed_or_rejected(trained_model, traffic, alert_manager):
    det = IntrusionDetector(alert_manager=alert_manager)
    df = traffic.drop(columns=["Label"]).head(5).astype(object)
    df.loc[df.index[0], "Flow Duration"] = "abc"
    df.loc[df.index[1], "Flow Bytes/s"] = np.inf
    df.loc[df.index[2], det.features] = "x"  # nothing valid -> row rejected
    X, report = det.validate_input(df)
    assert report["rows_rejected"] == 1 and len(X) == 4
    assert len(det.predict(df)) == 4


def test_severity_rules():
    assert assign_severity("BENIGN", 0.99) == "NONE"
    assert assign_severity("DDoS", 0.99) == "CRITICAL"
    assert assign_severity("PortScan", 0.99) == "MEDIUM"
    assert assign_severity("DoS", 0.55) == "MEDIUM"
    assert assign_severity("Unknown", 0.5) == "LOW"


def test_dashboard_starts_without_crashing(trained_model):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=60).run()
    assert not at.exception
    for page in ["Traffic Analysis", "Intrusion Detection", "Security Alerts",
                 "Model Performance", "System Information"]:
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception, page


def test_live_flow_aggregator():
    from live_monitor.live_capture import FlowAggregator
    agg = FlowAggregator(idle_timeout=5)
    agg.add_packet(0.0, "10.0.0.1", 5000, "10.0.0.2", 80, 6, 60, tcp_flags=0x02, window=64240)
    agg.add_packet(0.1, "10.0.0.2", 80, "10.0.0.1", 5000, 6, 60, tcp_flags=0x12, window=65160)
    agg.add_packet(0.2, "10.0.0.1", 5000, "10.0.0.2", 80, 6, 500, tcp_flags=0x18)
    assert agg.pop_expired(1.0) == []
    (f,) = agg.pop_expired(10.0)
    assert f["Destination Port"] == 80
    assert (f["Total Fwd Packets"], f["Total Backward Packets"]) == (2, 1)
    assert f["SYN Flag Count"] == 2 and f["ACK Flag Count"] == 2
    assert f["Init_Win_bytes_forward"] == 64240 and f["Init_Win_bytes_backward"] == 65160
    assert set(f) == set(config.FEATURES)


def test_dashboard_without_model_shows_setup(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    for name in ("MODEL_PATH", "LABEL_ENCODER_PATH", "METRICS_PATH", "ALERTS_PATH",
                 "DETECTION_HISTORY_PATH", "LAST_RESULTS_PATH", "SAMPLE_TRAFFIC_PATH"):
        monkeypatch.setattr(config, name, tmp_path / getattr(config, name).name)
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=60).run()
    for page in ["Overview", "Traffic Analysis", "Intrusion Detection", "Security Alerts",
                 "Model Performance", "System Information"]:
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception, page
    assert any("train_model" in w.value for w in at.warning)
