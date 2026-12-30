
import pandas as pd

from tracemind.preprocessor import preprocess_events


def test_events_are_sorted():
    events = pd.DataFrame({
        "timestamp": pd.to_datetime([
            "2026-12-19 10:03:00",
            "2026-12-19 10:01:00"
        ]),
        "user_id": ["user_01", "user_02"],
        "event_type": ["file_access", "login_success"],
        "resource": ["document_A", "system"],
        "source_ip": ["192.168.1.10", "192.168.1.11"],
        "label": [0, 0]
    })

    processed, _ = preprocess_events(events)

    assert processed["timestamp"].is_monotonic_increasing


def test_events_are_preserved():
    events = pd.DataFrame({
        "timestamp": pd.to_datetime([
            "2026-12-19 10:01:00",
            "2026-12-19 10:01:00"
        ]),
        "user_id": ["user_01", "user_01"],
        "event_type": ["file_access", "file_access"],
        "resource": ["document_A", "document_A"],
        "source_ip": ["192.168.1.10", "192.168.1.10"],
        "label": [0, 0]
    })

    processed, _ = preprocess_events(events)

    assert len(processed) == 2
    assert processed["potential_duplicate"].all()


def test_user_grouping():
    events = pd.DataFrame({
        "timestamp": pd.to_datetime([
            "2026-12-19 10:01:00",
            "2026-12-19 10:02:00"
        ]),
        "user_id": ["user_01", "user_02"],
        "event_type": ["login_success", "login_failed"],
        "resource": ["system", "system"],
        "source_ip": ["192.168.1.10", "192.168.1.11"],
        "label": [0, 0]
    })

    _, user_activity = preprocess_events(events)

    assert "user_01" in user_activity
    assert "user_02" in user_activity
