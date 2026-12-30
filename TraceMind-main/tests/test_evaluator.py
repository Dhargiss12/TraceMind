
import pandas as pd

from tracemind.evaluator import evaluate_detection


def test_evaluation_metrics():

    events = pd.DataFrame({
        "user_id": [
            "user_01",
            "user_02",
            "user_03",
            "user_04"
        ],
        "label": [1, 1, 0, 0]
    })

    alerts = [
        {"user_id": "user_01"},
        {"user_id": "user_03"}
    ]

    results = evaluate_detection(events, alerts)

    assert results["true_positive"] == 1
    assert results["false_positive"] == 1
    assert results["false_negative"] == 1
    assert results["true_negative"] == 1

    assert results["precision"] == 0.5
    assert results["recall"] == 0.5
    assert results["f1_score"] == 0.5


def test_perfect_detection():

    events = pd.DataFrame({
        "user_id": ["user_01", "user_02"],
        "label": [1, 0]
    })

    alerts = [{"user_id": "user_01"}]

    results = evaluate_detection(events, alerts)

    assert results["true_positive"] == 1
    assert results["false_positive"] == 0
    assert results["false_negative"] == 0
    assert results["true_negative"] == 1

    assert results["precision"] == 1.0
    assert results["recall"] == 1.0
    assert results["f1_score"] == 1.0


def test_no_alerts():

    events = pd.DataFrame({
        "user_id": ["user_01", "user_02"],
        "label": [1, 0]
    })

    results = evaluate_detection(events, [])

    assert results["true_positive"] == 0
    assert results["false_positive"] == 0
    assert results["false_negative"] == 1
    assert results["true_negative"] == 1

    assert results["precision"] == 0.0
    assert results["recall"] == 0.0
    assert results["f1_score"] == 0.0


def test_invalid_labels():

    events = pd.DataFrame({
        "user_id": ["user_01"],
        "label": [2]
    })

    try:
        evaluate_detection(events, [])
        assert False, "Expected ValueError"
    except ValueError:
        pass
