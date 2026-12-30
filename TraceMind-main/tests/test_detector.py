
import pandas as pd
import pytest

from tracemind.detector import (
    detect_failed_logins,
    detect_failed_logins_in_window
)


def test_detect_failed_login_threshold():

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_failed"
        }
        for _ in range(5)
    ])

    alerts = detect_failed_logins(events)

    assert len(alerts) == 1
    assert alerts[0]["failure_count"] == 5


def test_no_alert_below_threshold():

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_failed"
        }
        for _ in range(3)
    ])

    alerts = detect_failed_logins(events)

    assert alerts == []


def test_successful_logins_not_counted():

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_success"
        }
        for _ in range(10)
    ])

    alerts = detect_failed_logins(events)

    assert alerts == []


def test_custom_threshold():

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_failed"
        }
        for _ in range(3)
    ])

    alerts = detect_failed_logins(
        events,
        threshold=3
    )

    assert len(alerts) == 1


def test_invalid_threshold():

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_failed"
        }
    ])

    with pytest.raises(ValueError):
        detect_failed_logins(
            events,
            threshold=0
        )


def test_failed_logins_within_time_window():

    events = pd.DataFrame([
        {
            "timestamp": "2026-12-19 10:00:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        },
        {
            "timestamp": "2026-12-19 10:01:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        },
        {
            "timestamp": "2026-12-19 10:02:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        },
        {
            "timestamp": "2026-12-19 10:03:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        },
        {
            "timestamp": "2026-12-19 10:04:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        }
    ])

    alerts = detect_failed_logins_in_window(events)

    assert len(alerts) == 1
    assert alerts[0]["failure_count"] == 5


def test_no_time_window_alert_when_failures_are_spread_out():

    events = pd.DataFrame([
        {
            "timestamp": f"2026-12-19 10:{minute:02d}:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        }
        for minute in [0, 10, 20, 30, 40]
    ])

    alerts = detect_failed_logins_in_window(events)

    assert alerts == []


def test_time_window_custom_threshold():

    events = pd.DataFrame([
        {
            "timestamp": f"2026-12-19 10:0{minute}:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        }
        for minute in range(3)
    ])

    alerts = detect_failed_logins_in_window(
        events,
        threshold=3,
        window_minutes=5
    )

    assert len(alerts) == 1


def test_invalid_time_window():

    events = pd.DataFrame([
        {
            "timestamp": "2026-12-19 10:00:00",
            "user_id": "user_01",
            "event_type": "login_failed"
        }
    ])

    with pytest.raises(ValueError):
        detect_failed_logins_in_window(
            events,
            window_minutes=0
        )
