import pytest

from src import config


def _det(cls="DoS", sev="HIGH", conf=0.9, port=80, source="s1"):
    return {"classification": cls, "severity": sev, "confidence": conf, "destination_port": port, "source": source}


def test_alert_created_with_required_fields(alert_manager):
    created, merged = alert_manager.add_alerts([_det()])
    assert (created, merged) == (1, 0)
    a = alert_manager.load_alerts().iloc[0]
    for field in ("alert_id", "timestamp", "classification", "severity", "confidence", "description", "status"):
        assert str(a[field]) not in ("", "nan")
    assert a["status"] == "NEW" and a["alert_id"].startswith("ALR-")


def test_duplicates_merged_within_batch_and_across_batches(alert_manager):
    assert alert_manager.add_alerts([_det(), _det(sev="CRITICAL", conf=0.99), _det(port=443)]) == (2, 1)
    assert alert_manager.add_alerts([_det()]) == (0, 1)
    df = alert_manager.load_alerts()
    row = df[df["destination_port"] == 80].iloc[0]
    assert row["occurrences"] == 3 and row["severity"] == "CRITICAL" and row["confidence"] == 0.99


def test_resolved_alert_not_merged(alert_manager):
    alert_manager.add_alerts([_det()])
    aid = alert_manager.load_alerts().iloc[0]["alert_id"]
    alert_manager.update_status(aid, "RESOLVED")
    assert alert_manager.add_alerts([_det()]) == (1, 0)


def test_storage_persists_between_instances(alert_manager):
    from src.alert_manager import AlertManager
    alert_manager.add_alerts([_det()])
    again = AlertManager(alert_manager.alerts_path, alert_manager.history_path)
    assert len(again.load_alerts()) == 1


def test_filtering_and_search(alert_manager):
    alert_manager.add_alerts([_det(), _det(cls="PortScan", sev="LOW", port=22)])
    assert len(alert_manager.get_alerts(severity="LOW")) == 1
    assert len(alert_manager.get_alerts(severity=["LOW", "HIGH"])) == 2
    assert len(alert_manager.get_alerts(status="NEW")) == 2
    assert len(alert_manager.get_alerts(search="portscan")) == 1
    assert alert_manager.get_alerts(search="nothing-matches").empty


def test_status_update_validation(alert_manager):
    alert_manager.add_alerts([_det()])
    aid = alert_manager.load_alerts().iloc[0]["alert_id"]
    alert_manager.update_status(aid, "INVESTIGATING")
    assert alert_manager.load_alerts().iloc[0]["status"] == "INVESTIGATING"
    with pytest.raises(ValueError):
        alert_manager.update_status(aid, "DELETED")
    with pytest.raises(KeyError):
        alert_manager.update_status("ALR-missing", "RESOLVED")


def test_invalid_detection_rejected(alert_manager):
    with pytest.raises(ValueError):
        alert_manager.add_alerts([{"classification": "DoS"}])
    with pytest.raises(ValueError):
        alert_manager.add_alerts([_det(sev="APOCALYPTIC")])


def test_detection_event_logging(alert_manager):
    alert_manager.log_detection_event("a.csv", 100, 25, 3, 22)
    alert_manager.log_detection_event("b.csv", 50, 0, 0, 0)
    h = alert_manager.load_history()
    assert list(h["records_analyzed"]) == [100, 50]
    assert h.iloc[0]["detection_rate"] == 0.25 and h.iloc[0]["benign"] == 75


def test_empty_store(alert_manager):
    assert alert_manager.load_alerts().empty
    assert alert_manager.load_history().empty
    assert alert_manager.add_alerts([]) == (0, 0)
    assert config.ALERT_STATUSES[0] == "NEW"
