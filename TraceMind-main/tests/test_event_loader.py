
import pytest
import pandas as pd

from tracemind.event_loader import load_events


def test_load_valid_events(tmp_path):
    """Check whether valid security events load correctly."""

    file_path = tmp_path / "valid_events.csv"

    data = {
        "timestamp": ["2026-12-19 10:00:00"],
        "user_id": ["user_01"],
        "event_type": ["login_success"],
        "resource": ["system"],
        "source_ip": ["192.168.1.10"],
        "label": [0]
    }

    pd.DataFrame(data).to_csv(file_path, index=False)

    events = load_events(file_path)

    assert len(events) == 1
    assert events.iloc[0]["user_id"] == "user_01"
    assert pd.api.types.is_datetime64_any_dtype(
        events["timestamp"]
    )


def test_missing_file():
    """Check whether a missing file is rejected."""

    with pytest.raises(FileNotFoundError):
        load_events("nonexistent.csv")


def test_missing_columns(tmp_path):
    """Check whether incomplete event data is rejected."""

    file_path = tmp_path / "incomplete.csv"

    pd.DataFrame({
        "timestamp": ["2026-12-19 10:00:00"],
        "user_id": ["user_01"]
    }).to_csv(file_path, index=False)

    with pytest.raises(ValueError, match="Missing required columns"):
        load_events(file_path)
