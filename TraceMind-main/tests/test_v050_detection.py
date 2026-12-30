import pandas as pd
import pytest

from tracemind.detector import detect_rapid_file_access
from tracemind.analyser import analyse_events
from tracemind.evaluator import evaluate_event_detection


def _file_events(minutes):
    return pd.DataFrame({
        "timestamp": [f"2026-12-29T10:{minute:02d}:00Z" for minute in minutes],
        "user_id": ["analyst_1"] * len(minutes),
        "event_type": ["file_access"] * len(minutes),
        "resource": [f"/docs/file-{i}.pdf" for i in range(len(minutes))],
        "source_ip": ["192.0.2.10"] * len(minutes),
        "label": [1] * len(minutes),
    })


def test_file_access_detection_requires_burst_inside_window():
    spread_out = _file_events([0, 10, 20, 30, 40])
    assert detect_rapid_file_access(
        spread_out, total_threshold=5, unique_threshold=5, window_minutes=5
    ) == []

    burst = _file_events([0, 1, 2, 3, 4])
    alerts = detect_rapid_file_access(
        burst, total_threshold=5, unique_threshold=5, window_minutes=5
    )
    assert len(alerts) == 1
    assert alerts[0]["total_access_events"] == 5
    assert alerts[0]["unique_files_accessed"] == 5
    assert len(alerts[0]["event_indices"]) == 5


def test_event_evaluation_uses_event_references_not_whole_user():
    events = pd.DataFrame({
        "user_id": ["u1", "u1", "u2", "u3"],
        "event_type": ["login_failed", "login_success", "login_success", "login_success"],
        "label": [1, 0, 0, 1],
    })
    alerts = [{"user_id": "u1", "detections": [{"event_indices": [0]}]}]
    metrics = evaluate_event_detection(events, alerts)
    assert metrics["evaluation_level"] == "event"
    assert metrics["true_positive"] == 1
    assert metrics["false_positive"] == 0
    assert metrics["false_negative"] == 1
    assert metrics["true_negative"] == 2
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 0.5


def test_event_evaluation_rejects_alerts_without_evidence_references():
    events = pd.DataFrame({"label": [1, 0]})
    with pytest.raises(ValueError, match="no event references"):
        evaluate_event_detection(events, [{"user_id": "u1", "detections": [{}]}])


def test_analyser_applies_file_window_when_timestamps_exist():
    events = _file_events([0, 10, 20, 30, 40])
    alerts = analyse_events(
        events,
        failed_login_threshold=99,
        window_login_threshold=99,
        total_access_threshold=5,
        unique_file_threshold=5,
        file_access_window_minutes=5,
    )
    assert alerts == []


def test_live_analysis_automatically_links_evidence():
    import uuid
    from fastapi.testclient import TestClient
    from tracemind.api import app
    from tracemind.storage import get_all_alerts, get_alert_evidence

    client = TestClient(app)
    test_user = "evidence_test_" + uuid.uuid4().hex[:10]
    for minute in range(15):
        response = client.post("/events", json={
            "timestamp": f"2026-12-29T11:00:{minute:02d}Z",
            "user_id": test_user,
            "event_type": "file_access",
            "resource": f"/private/test-{minute}.txt",
            "source_ip": "192.0.2.77",
        })
        assert response.status_code == 201

    result = client.get("/analyse/live")
    assert result.status_code == 200
    data = result.json()
    assert data["total_alerts"] >= 1
    saved = next(item for item in data["stored_alerts"] if item["user_id"] == test_user)
    assert saved["evidence_events_linked"] == 15
    evidence = get_alert_evidence(saved["alert_id"])
    assert len(evidence) == 15

    # Re-running unchanged data should reuse the same fingerprinted alert.
    repeated = client.get("/analyse/live")
    repeated_saved = next(
        item for item in repeated.json()["stored_alerts"]
        if item["user_id"] == test_user
    )
    assert repeated_saved["alert_id"] == saved["alert_id"]
    assert len(get_alert_evidence(saved["alert_id"])) == 15
