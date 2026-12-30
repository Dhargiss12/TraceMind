
import sqlite3
import os
from pathlib import Path
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = Path(os.environ.get("TRACEMIND_DB_PATH", PROJECT_ROOT / "data" / "tracemind.db")).expanduser()


def get_investigation_connection():

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
    connection.execute("PRAGMA busy_timeout = 15000")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_investigation_storage():

    with get_investigation_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_notes (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                alert_id INTEGER NOT NULL,

                note TEXT NOT NULL,

                created_at TEXT NOT NULL,

                FOREIGN KEY (alert_id)
                    REFERENCES security_alerts(id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_investigation_notes_alert_id
            ON investigation_notes(alert_id)
        """)


def add_investigation_note(alert_id, note):

    clean_note = note.strip()

    if not clean_note:
        raise ValueError("Investigation note cannot be empty.")

    with get_investigation_connection() as connection:

        alert = connection.execute(
            "SELECT id FROM security_alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if alert is None:
            raise ValueError("Alert not found.")

        created_at = datetime.now(timezone.utc).isoformat()

        cursor = connection.execute(
            """
            INSERT INTO investigation_notes
            (alert_id, note, created_at)
            VALUES (?, ?, ?)
            """,
            (alert_id, clean_note, created_at)
        )

        return cursor.lastrowid


def get_investigation_notes(alert_id):

    with get_investigation_connection() as connection:

        alert = connection.execute(
            "SELECT id FROM security_alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if alert is None:
            raise ValueError("Alert not found.")

        rows = connection.execute(
            """
            SELECT id, alert_id, note, created_at
            FROM investigation_notes
            WHERE alert_id = ?
            ORDER BY created_at ASC, id ASC
            """,
            (alert_id,)
        ).fetchall()

        return [dict(row) for row in rows]
