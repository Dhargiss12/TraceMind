
import pandas as pd


def preprocess_events(events):
    """
    Prepare security events for behavioural analysis.

    Preserves all original events and adds metadata
    for potential duplicate investigation.
    """

    if events.empty:
        raise ValueError(
            "Cannot preprocess an empty dataset."
        )

    required_columns = [
        "timestamp",
        "user_id",
        "event_type",
        "resource",
        "source_ip",
        "label"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in events.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    processed = events.copy()

    processed["timestamp"] = pd.to_datetime(
        processed["timestamp"],
        errors="raise"
    )

    processed = processed.sort_values(
        by="timestamp",
        kind="stable"
    ).reset_index(drop=True)

    processed["potential_duplicate"] = (
        processed.duplicated(
            subset=required_columns,
            keep=False
        )
    )

    user_activity = {
        user_id: group.copy()
        for user_id, group in processed.groupby(
            "user_id",
            sort=False
        )
    }

    return processed, user_activity
