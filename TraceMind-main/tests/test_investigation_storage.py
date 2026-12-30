
import sqlite3
import pytest

from tracemind import investigation_storage


@pytest.fixture
def test_database(tmp_path, monkeypatch):

    database_path = tmp_path / "test_tracemind.db"

    monkeypatch.setattr(
        investigation_storage,
        "DATABASE_PATH",
        database_path
    )

    with sqlite3.connect(database_path) as connection:

        connection.execute("""
            CREATE TABLE security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT
            )
        """)

        connection.execute("""
            INSERT INTO security_alerts (id)
            VALUES (1)
        """)

    investigation_storage.initialize_investigation_storage()

    return database_path


def test_add_investigation_note(test_database):

    note_id = investigation_storage.add_investigation_note(
        1,
        "Started investigating repeated failed login activity."
    )

    assert note_id == 1


def test_get_investigation_notes(test_database):

    investigation_storage.add_investigation_note(
        1,
        "Reviewed the failed login events."
    )

    notes = investigation_storage.get_investigation_notes(1)

    assert len(notes) == 1
    assert notes[0]["alert_id"] == 1
    assert notes[0]["note"] == "Reviewed the failed login events."


def test_multiple_notes_are_preserved(test_database):

    investigation_storage.add_investigation_note(
        1,
        "First investigation observation."
    )

    investigation_storage.add_investigation_note(
        1,
        "Second investigation observation."
    )

    notes = investigation_storage.get_investigation_notes(1)

    assert len(notes) == 2


def test_empty_note_is_rejected(test_database):

    with pytest.raises(ValueError):

        investigation_storage.add_investigation_note(
            1,
            "   "
        )


def test_nonexistent_alert_is_rejected(test_database):

    with pytest.raises(ValueError):

        investigation_storage.add_investigation_note(
            999,
            "This alert does not exist."
        )


def test_empty_history(test_database):

    notes = investigation_storage.get_investigation_notes(1)

    assert notes == []
