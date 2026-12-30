
def evaluate_detection(events, alerts):
    """
    Evaluate detection performance at user level.

    Ground truth:
    A user is suspicious if at least one event
    has label 1.

    Prediction:
    A user is detected if at least one alert
    is generated.
    """

    required_columns = ["user_id", "label"]

    missing_columns = [
        column
        for column in required_columns
        if column not in events.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    if events.empty:
        raise ValueError(
            "Cannot evaluate an empty dataset."
        )

    if not events["label"].isin([0, 1]).all():
        raise ValueError(
            "Labels must contain only 0 or 1."
        )

    actual_suspicious_users = set(
        events.loc[
            events["label"] == 1,
            "user_id"
        ]
    )

    detected_users = {
        alert["user_id"]
        for alert in alerts
    }

    all_users = set(events["user_id"])

    true_positive = len(
        actual_suspicious_users & detected_users
    )

    false_positive = len(
        detected_users - actual_suspicious_users
    )

    false_negative = len(
        actual_suspicious_users - detected_users
    )

    true_negative = len(
        all_users
        - actual_suspicious_users
        - detected_users
    )

    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive > 0
        else 0.0
    )

    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative > 0
        else 0.0
    )

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0
        else 0.0
    )

    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "true_negative": true_negative,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1_score, 4)
    }


def evaluate_event_detection(events, alerts):
    """Evaluate event-level predictions against labelled ground-truth events.

    Detections must carry event_indices (CSV/in-memory rows) or event_ids
    (persisted database rows). This avoids interpreting a user-level alert as
    proof that every event belonging to that user was correctly detected.
    """
    required = {"label"}
    missing = required - set(events.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")
    if events.empty:
        raise ValueError("Cannot evaluate an empty dataset.")
    if events["label"].isnull().any() or not events["label"].isin([0, 1]).all():
        raise ValueError("Labels must contain only 0 or 1.")

    if "id" in events.columns:
        event_key = "id"
        actual_keys = set(events.loc[events["label"] == 1, "id"].astype(int))
        universe = set(events["id"].astype(int))
        prediction_fields = ("event_ids",)
    else:
        event_key = None
        actual_keys = set(events.index[events["label"] == 1].tolist())
        universe = set(events.index.tolist())
        prediction_fields = ("event_indices",)

    predicted = set()
    for alert in alerts:
        for detection in alert.get("detections", []):
            for field in prediction_fields:
                predicted.update(int(value) if field == "event_ids" else value
                                 for value in detection.get(field, []))

    # A detection with no event references cannot be evaluated at event level.
    if not predicted and alerts:
        raise ValueError("Alerts contain no event references; event-level evaluation is unavailable.")
    predicted &= universe
    tp = len(actual_keys & predicted)
    fp = len(predicted - actual_keys)
    fn = len(actual_keys - predicted)
    tn = len(universe - actual_keys - predicted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "evaluation_level": "event",
        "total_events": len(universe),
        "predicted_events": len(predicted),
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "note": "Metrics are calculated against the supplied event labels and the events referenced by detections.",
    }
