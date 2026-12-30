
import pandas as pd
import pytest

from tracemind.detector import detect_rapid_file_access


def test_detect_total_access_threshold():

    events = pd.DataFrame({
        "user_id": ["user_01"] * 20,
        "event_type": ["file_access"] * 20,
        "resource": ["document_A"] * 20
    })

    alerts = detect_rapid_file_access(events)

    assert len(alerts) == 1
    assert alerts[0]["total_access_events"] == 20
    assert alerts[0]["unique_files_accessed"] == 1


def test_detect_unique_file_threshold():

    events = pd.DataFrame({
        "user_id": ["user_01"] * 15,
        "event_type": ["file_access"] * 15,
        "resource": [f"document_{i}" for i in range(15)]
    })

    alerts = detect_rapid_file_access(events)

    assert len(alerts) == 1
    assert alerts[0]["unique_files_accessed"] == 15


def test_no_alert_below_threshold():

    events = pd.DataFrame({
        "user_id": ["user_01"] * 5,
        "event_type": ["file_access"] * 5,
        "resource": [f"document_{i}" for i in range(5)]
    })

    alerts = detect_rapid_file_access(events)

    assert len(alerts) == 0


def test_both_metrics_are_recorded():

    events = pd.DataFrame({
        "user_id": ["user_01"] * 25,
        "event_type": ["file_access"] * 25,
        "resource": [f"document_{i}" for i in range(25)]
    })

    alerts = detect_rapid_file_access(events)

    assert alerts[0]["total_access_events"] == 25
    assert alerts[0]["unique_files_accessed"] == 25
    assert len(alerts[0]["trigger_reasons"]) == 2


def test_invalid_threshold():

    events = pd.DataFrame({
        "user_id": ["user_01"],
        "event_type": ["file_access"],
        "resource": ["document_A"]
    })

    with pytest.raises(ValueError):
        detect_rapid_file_access(events, total_threshold=0)
