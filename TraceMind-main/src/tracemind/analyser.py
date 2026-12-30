"""Orchestrates individual detections into user-centred investigation alerts."""
from tracemind.detector import (
    detect_failed_logins,
    detect_failed_logins_in_window,
    detect_rapid_file_access,
)


def analyse_events(
    events,
    failed_login_threshold=5,
    window_login_threshold=5,
    window_minutes=5,
    total_access_threshold=20,
    unique_file_threshold=15,
    file_access_window_minutes=5,
):
    cumulative = detect_failed_logins(events, threshold=failed_login_threshold)
    windowed = []
    file_window = None
    if "timestamp" in events.columns:
        windowed = detect_failed_logins_in_window(
            events, threshold=window_login_threshold, window_minutes=window_minutes
        )
        file_window = file_access_window_minutes
    file_alerts = detect_rapid_file_access(
        events,
        total_threshold=total_access_threshold,
        unique_threshold=unique_file_threshold,
        window_minutes=file_window,
    )

    grouped = {}
    for detection in cumulative + windowed + file_alerts:
        user_id = detection["user_id"]
        item = grouped.setdefault(user_id, {
            "user_id": user_id, "detection_count": 0,
            "severity": "High", "detections": [],
        })
        item["detections"].append(detection)
        item["detection_count"] += 1
    return list(grouped.values())
