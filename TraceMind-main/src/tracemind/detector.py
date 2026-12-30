"""Explainable, rule-based behavioural detection functions."""

import pandas as pd


def validate_columns(events, required_columns):
    missing = [column for column in required_columns if column not in events.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")


def _event_references(frame):
    """Return persisted event IDs when available, otherwise source row indices."""
    if "id" in frame.columns:
        return {"event_ids": [int(value) for value in frame["id"].tolist()]}
    return {"event_indices": [int(value) for value in frame.index.tolist()]}


def detect_failed_logins(events, threshold=5):
    if threshold <= 0:
        raise ValueError("Threshold must be greater than zero.")
    validate_columns(events, ["user_id", "event_type"])
    failed = events[events["event_type"] == "login_failed"]
    alerts = []
    for user_id, group in failed.groupby("user_id", sort=True):
        count = len(group)
        if count >= threshold:
            alerts.append({
                "user_id": user_id,
                "alert_type": "Repeated Failed Logins",
                "failure_count": int(count),
                "threshold": int(threshold),
                "severity": "High",
                "trigger_reason": f"{count} failed login events reached the threshold of {threshold}.",
                **_event_references(group),
            })
    return alerts


def detect_failed_logins_in_window(events, threshold=5, window_minutes=5):
    if threshold <= 0 or window_minutes <= 0:
        raise ValueError("Threshold and window must be greater than zero.")
    validate_columns(events, ["timestamp", "user_id", "event_type"])
    failed = events[events["event_type"] == "login_failed"].copy()
    if failed.empty:
        return []
    failed["timestamp"] = pd.to_datetime(failed["timestamp"], errors="raise", utc=True)
    alerts = []
    for user_id, group in failed.groupby("user_id", sort=True):
        group = group.sort_values("timestamp", kind="stable")
        left = 0
        rows = list(group.iterrows())
        for right in range(len(rows)):
            while (rows[right][1]["timestamp"] - rows[left][1]["timestamp"]).total_seconds() > window_minutes * 60:
                left += 1
            count = right - left + 1
            if count >= threshold:
                window = group.loc[[row[0] for row in rows[left:right + 1]]]
                alerts.append({
                    "user_id": user_id,
                    "alert_type": "Failed Logins Within Time Window",
                    "failure_count": int(count),
                    "threshold": int(threshold),
                    "window_minutes": int(window_minutes),
                    "severity": "High",
                    "start_time": window["timestamp"].iloc[0].isoformat(),
                    "end_time": window["timestamp"].iloc[-1].isoformat(),
                    "trigger_reason": f"{count} failed logins occurred within {window_minutes} minutes.",
                    **_event_references(window),
                })
                break
    return alerts


def detect_rapid_file_access(events, total_threshold=20, unique_threshold=15, window_minutes=None):
    """Detect file-access bursts. Without timestamps/window, retain legacy aggregate mode."""
    if total_threshold <= 0 or unique_threshold <= 0:
        raise ValueError("Thresholds must be greater than zero.")
    required = ["user_id", "event_type", "resource"]
    if window_minutes is not None:
        if window_minutes <= 0:
            raise ValueError("Window must be greater than zero.")
        required.append("timestamp")
    validate_columns(events, required)
    file_events = events[events["event_type"] == "file_access"].copy()
    if file_events.empty:
        return []

    # Legacy aggregate mode remains available for older callers without timestamps.
    if window_minutes is None:
        activity = file_events.groupby("user_id").agg(
            total_access_events=("resource", "size"),
            unique_files_accessed=("resource", "nunique"),
        )
        alerts = []
        for user_id, row in activity.iterrows():
            total, unique = int(row["total_access_events"]), int(row["unique_files_accessed"])
            reasons = []
            if total >= total_threshold:
                reasons.append("Total access threshold reached")
            if unique >= unique_threshold:
                reasons.append("Unique file threshold reached")
            if reasons:
                group = file_events[file_events["user_id"] == user_id]
                alerts.append({
                    "user_id": user_id, "alert_type": "Rapid File Access",
                    "total_access_events": total, "unique_files_accessed": unique,
                    "trigger_reasons": reasons, "severity": "High",
                    **_event_references(group),
                })
        return alerts

    file_events["timestamp"] = pd.to_datetime(file_events["timestamp"], errors="raise", utc=True)
    alerts = []
    for user_id, group in file_events.groupby("user_id", sort=True):
        group = group.sort_values("timestamp", kind="stable")
        rows = list(group.iterrows())
        left = 0
        best = None
        for right in range(len(rows)):
            while (rows[right][1]["timestamp"] - rows[left][1]["timestamp"]).total_seconds() > window_minutes * 60:
                left += 1
            window = group.loc[[row[0] for row in rows[left:right + 1]]]
            total = len(window)
            unique = int(window["resource"].nunique())
            if total >= total_threshold or unique >= unique_threshold:
                score = (int(unique >= unique_threshold), total, unique)
                if best is None or score > best[0]:
                    best = (score, window.copy(), total, unique)
        if best is not None:
            _, window, total, unique = best
            reasons = []
            if total >= total_threshold:
                reasons.append(f"At least {total_threshold} file-access events within {window_minutes} minutes")
            if unique >= unique_threshold:
                reasons.append(f"At least {unique_threshold} unique resources within {window_minutes} minutes")
            alerts.append({
                "user_id": user_id, "alert_type": "Rapid File Access",
                "total_access_events": int(total), "unique_files_accessed": int(unique),
                "window_minutes": int(window_minutes), "severity": "High",
                "trigger_reasons": reasons,
                "start_time": window["timestamp"].iloc[0].isoformat(),
                "end_time": window["timestamp"].iloc[-1].isoformat(),
                "trigger_reason": "; ".join(reasons),
                **_event_references(window),
            })
    return alerts
