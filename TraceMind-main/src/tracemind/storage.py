
import sqlite3
import json
import hashlib
import os
from pathlib import Path

import pandas as pd


def get_database_connection():

    project_dir = Path(__file__).resolve().parents[2]

    database_path = Path(os.environ.get("TRACEMIND_DB_PATH", project_dir / "data" / "tracemind.db")).expanduser()

    database_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(database_path, timeout=15)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 15000")

    return connection


def initialize_database():

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                resource TEXT NOT NULL,
                source_ip TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                detection_count INTEGER NOT NULL,
                detections_json TEXT NOT NULL,
                fingerprint TEXT,
                status TEXT NOT NULL DEFAULT 'New',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        columns = [
            column[1]
            for column in cursor.execute(
                "PRAGMA table_info(security_alerts)"
            ).fetchall()
        ]

        if "fingerprint" not in columns:
            cursor.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN fingerprint TEXT
            """)

        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_security_alerts_fingerprint
            ON security_alerts(fingerprint)
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alert_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (alert_id)
                    REFERENCES security_alerts(id),

                FOREIGN KEY (event_id)
                    REFERENCES security_events(id),

                UNIQUE(alert_id, event_id)
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_alert_evidence_alert_id
            ON alert_evidence(alert_id)
        """)

        connection.commit()

    finally:
        connection.close()


def save_event(event):

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO security_events (
                timestamp,
                user_id,
                event_type,
                resource,
                source_ip
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            event["timestamp"],
            event["user_id"],
            event["event_type"],
            event["resource"],
            event["source_ip"]
        ))

        connection.commit()

        return cursor.lastrowid

    finally:
        connection.close()


def get_all_events():

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                timestamp,
                user_id,
                event_type,
                resource,
                source_ip
            FROM security_events
            ORDER BY id ASC
        """)

        return cursor.fetchall()

    finally:
        connection.close()


def get_events_dataframe():

    connection = get_database_connection()

    try:
        events = pd.read_sql_query("""
            SELECT
                id,
                timestamp,
                user_id,
                event_type,
                resource,
                source_ip
            FROM security_events
            ORDER BY id ASC
        """, connection)

    finally:
        connection.close()

    events["timestamp"] = pd.to_datetime(
        events["timestamp"]
    )

    return events


def save_alert(alert):

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        fingerprint_data = json.dumps(
            alert,
            sort_keys=True,
            separators=(",", ":")
        )

        fingerprint = hashlib.sha256(
            fingerprint_data.encode("utf-8")
        ).hexdigest()

        cursor.execute("""
            INSERT INTO security_alerts (
                user_id,
                severity,
                detection_count,
                detections_json,
                fingerprint,
                status
            )
            VALUES (?, ?, ?, ?, ?, 'New')
            ON CONFLICT(fingerprint) DO NOTHING
        """, (
            alert["user_id"],
            alert["severity"],
            alert["detection_count"],
            json.dumps(alert["detections"], sort_keys=True),
            fingerprint
        ))

        connection.commit()

        if cursor.rowcount == 1:
            return cursor.lastrowid

        cursor.execute("""
            SELECT id
            FROM security_alerts
            WHERE fingerprint = ?
        """, (fingerprint,))

        existing = cursor.fetchone()

        return existing[0] if existing else None

    finally:
        connection.close()


def get_all_alerts():

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                user_id,
                severity,
                detection_count,
                detections_json,
                fingerprint,
                status,
                created_at
            FROM security_alerts
            ORDER BY id DESC
        """)

        return cursor.fetchall()

    finally:
        connection.close()


def get_alert_by_id(alert_id):

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                user_id,
                severity,
                detection_count,
                detections_json,
                fingerprint,
                status,
                created_at
            FROM security_alerts
            WHERE id = ?
        """, (alert_id,))

        return cursor.fetchone()

    finally:
        connection.close()


def update_alert_status(alert_id, status):

    allowed_statuses = {
        "New",
        "Investigating",
        "Resolved"
    }

    if status not in allowed_statuses:
        raise ValueError(
            f"Invalid status. Allowed statuses: {allowed_statuses}"
        )

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE security_alerts
            SET status = ?
            WHERE id = ?
        """, (status, alert_id))

        connection.commit()

        return cursor.rowcount > 0

    finally:
        connection.close()


def link_event_to_alert(alert_id, event_id):

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT id FROM security_alerts WHERE id = ?",
            (alert_id,)
        )

        if cursor.fetchone() is None:
            raise ValueError("Alert not found.")

        cursor.execute(
            "SELECT id FROM security_events WHERE id = ?",
            (event_id,)
        )

        if cursor.fetchone() is None:
            raise ValueError("Event not found.")

        cursor.execute("""
            INSERT INTO alert_evidence (
                alert_id,
                event_id
            )
            VALUES (?, ?)
            ON CONFLICT(alert_id, event_id) DO NOTHING
        """, (alert_id, event_id))

        connection.commit()

        cursor.execute("""
            SELECT id
            FROM alert_evidence
            WHERE alert_id = ? AND event_id = ?
        """, (alert_id, event_id))

        return cursor.fetchone()[0]

    finally:
        connection.close()


def get_alert_evidence(alert_id):

    connection = get_database_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT id FROM security_alerts WHERE id = ?",
            (alert_id,)
        )

        if cursor.fetchone() is None:
            raise ValueError("Alert not found.")

        cursor.execute("""
            SELECT
                ae.id AS evidence_id,
                ae.alert_id,
                se.id AS event_id,
                se.timestamp,
                se.user_id,
                se.event_type,
                se.resource,
                se.source_ip,
                ae.linked_at
            FROM alert_evidence ae
            JOIN security_events se
                ON ae.event_id = se.id
            WHERE ae.alert_id = ?
            ORDER BY ae.id ASC
        """, (alert_id,))

        return [
            dict(zip(
                [column[0] for column in cursor.description],
                row
            ))
            for row in cursor.fetchall()
        ]

    finally:
        connection.close()
