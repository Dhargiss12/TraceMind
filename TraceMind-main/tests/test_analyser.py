
from tracemind.analyser import analyse_events


def test_consolidates_user_alerts():

    events = [
        {
            "user_id": "user_01",
            "event_type": "login_failed",
            "resource": "login",
            "source_ip": "192.168.1.10"
        }
        for _ in range(5)
    ]

    import pandas as pd

    df = pd.DataFrame(events)

    alerts = analyse_events(df)

    assert len(alerts) == 1
    assert alerts[0]["user_id"] == "user_01"
    assert alerts[0]["detection_count"] == 1


def test_no_alerts_for_normal_activity():

    import pandas as pd

    events = pd.DataFrame([
        {
            "user_id": "user_01",
            "event_type": "login_success",
            "resource": "login",
            "source_ip": "192.168.1.10"
        }
    ])

    alerts = analyse_events(events)

    assert alerts == []
