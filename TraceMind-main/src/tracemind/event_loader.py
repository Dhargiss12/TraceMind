
import pandas as pd
from pathlib import Path


REQUIRED_COLUMNS = [
    "timestamp",
    "user_id",
    "event_type",
    "resource",
    "source_ip",
    "label"
]


def load_events(file_path):

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"Event file not found: {file_path}"
        )

    if not file_path.is_file():
        raise ValueError(
            f"Provided path is not a file: {file_path}"
        )

    try:
        events = pd.read_csv(file_path)

    except pd.errors.EmptyDataError:
        raise ValueError(
            "Event dataset is empty."
        )

    except pd.errors.ParserError as error:
        raise ValueError(
            f"Invalid CSV format: {error}"
        )

    if events.empty:
        raise ValueError(
            "Event dataset is empty."
        )

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in events.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    if events[REQUIRED_COLUMNS].isnull().any().any():
        raise ValueError(
            "Dataset contains missing required values."
        )

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="raise"
    )

    if not events["label"].isin([0, 1]).all():
        raise ValueError(
            "Labels must contain only 0 or 1."
        )

    events["label"] = events["label"].astype(int)

    return events
