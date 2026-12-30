
import json
import csv
import io
from pathlib import Path
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi import FastAPI, HTTPException, UploadFile, File

from tracemind.storage import (
    initialize_database,
    save_event,
    save_alert,
    get_all_events,
    get_events_dataframe,
    get_all_alerts,
    get_alert_by_id,
    update_alert_status,
    link_event_to_alert,
    get_alert_evidence
)

from tracemind.investigation_storage import (
    initialize_investigation_storage,
    add_investigation_note,
    get_investigation_notes
)

from tracemind.schemas import IncomingSecurityEvent
from tracemind.event_loader import load_events
from tracemind.preprocessor import preprocess_events
from tracemind.analyser import analyse_events
from tracemind.evaluator import evaluate_event_detection


app = FastAPI(
    title="TraceMind API",
    description="Behavioural Security Analytics Platform",
    version="0.6.0"
)

initialize_database()
initialize_investigation_storage()

PROJECT_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIST = PROJECT_DIR / "frontend" / "dist"
if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="frontend-assets")

@app.get("/dashboard", include_in_schema=False)
def dashboard():
    # Prefer the compiled React application. Keep the legacy dashboard as a
    # development fallback so the API remains usable before the frontend build.
    react_index = FRONTEND_DIST / "index.html"
    if react_index.exists():
        return FileResponse(react_index, media_type="text/html")
    dashboard_path = Path(__file__).with_name("dashboard.html")
    return FileResponse(dashboard_path, media_type="text/html")
def format_alert(alert):

    return {
        "id": alert[0],
        "user_id": alert[1],
        "severity": alert[2],
        "detection_count": alert[3],
        "detections": json.loads(alert[4]),
        "fingerprint": alert[5],
        "status": alert[6],
        "created_at": alert[7]
    }


@app.get("/", include_in_schema=False)
def root():
    react_index = FRONTEND_DIST / "index.html"

    if react_index.exists():
        return FileResponse(react_index, media_type="text/html")

    return {
        "product": "TraceMind",
        "status": "running",
        "message": "Behavioural Security Analytics API",
        "version": "0.6.0"
    }


@app.get("/health", tags=["System"])
def health_check():
    """Lightweight health endpoint for local/container health checks."""
    return {
        "status": "healthy",
        "service": "tracemind-api",
        "version": "0.6.0"
    }


@app.get("/stats", tags=["System"])
def dashboard_stats():
    """Return persisted event and alert counts for the analyst dashboard."""
    events = get_all_events()
    alerts = [format_alert(item) for item in get_all_alerts()]
    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "new_alerts": sum(item["status"] == "New" for item in alerts),
        "investigating_alerts": sum(item["status"] == "Investigating" for item in alerts),
        "resolved_alerts": sum(item["status"] == "Resolved" for item in alerts),
        "users_observed": len({item[2] for item in events}),
    }


@app.get("/analyse", tags=["Analysis"])
def analyse():

    project_dir = Path(__file__).resolve().parents[2]

    data_path = (
        project_dir
        / "data"
        / "raw"
        / "security_events.csv"
    )

    events = load_events(data_path)

    processed_events, user_activity = preprocess_events(
        events
    )

    alerts = analyse_events(processed_events)

    metrics = evaluate_event_detection(
        processed_events,
        alerts
    )

    return {
        "product": "TraceMind",
        "status": "analysis_complete",
        "total_events": len(processed_events),
        "users_analysed": len(user_activity),
        "total_alerts": len(alerts),
        "alerts": alerts,
        "evaluation": metrics
    }


@app.post("/events", status_code=201)
def receive_event(event: IncomingSecurityEvent):

    event_data = event.model_dump(mode="json")

    event_id = save_event(event_data)

    return {
        "status": "event_received",
        "message": "Security event successfully stored",
        "event_id": event_id,
        "event": event_data
    }


@app.get("/events")
def get_events():

    events = get_all_events()

    return {
        "total_events": len(events),
        "events": [
            {
                "id": event[0],
                "timestamp": event[1],
                "user_id": event[2],
                "event_type": event[3],
                "resource": event[4],
                "source_ip": event[5]
            }
            for event in events
        ]
    }


@app.post("/events/import", tags=["Events"])
async def import_events_csv(file: UploadFile = File(...)):
    """Import a CSV with timestamp,user_id,event_type,resource,source_ip columns."""
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Upload a .csv file.")
    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="CSV must be 5 MB or smaller.")
    try:
        content = raw.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(content))
        required = {"timestamp", "user_id", "event_type", "resource", "source_ip"}
        headers = set(reader.fieldnames or [])
        missing = sorted(required - headers)
        if missing:
            raise HTTPException(status_code=400, detail={"message": "CSV is missing required columns.", "missing_columns": missing})
        rows = list(reader)
        if not rows:
            raise HTTPException(status_code=400, detail="CSV contains no event rows.")
        if len(rows) > 10000:
            raise HTTPException(status_code=413, detail="CSV is limited to 10,000 events per import.")
        saved_ids = []
        errors = []
        for line_number, row in enumerate(rows, start=2):
            try:
                event = IncomingSecurityEvent.model_validate({key: row.get(key, "").strip() for key in required})
                saved_ids.append(save_event(event.model_dump(mode="json")))
            except Exception as exc:
                errors.append({"line": line_number, "error": str(exc)})
        return {"status": "import_complete", "received": len(rows), "imported": len(saved_ids), "rejected": len(errors), "event_ids": saved_ids, "errors": errors[:25]}
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="CSV must be UTF-8 encoded.")


@app.post("/events/demo", tags=["Events"])
def load_demo_events():
    """Load the bundled synthetic demo dataset once into an empty event store."""
    if get_all_events():
        raise HTTPException(status_code=409, detail="The event store is not empty. Use CSV import or clear the local demo database before loading the demo dataset.")
    project_dir = Path(__file__).resolve().parents[2]
    demo_path = project_dir / "data" / "raw" / "demo_security_events.csv"
    try:
        rows = load_events(demo_path)
        records = rows.drop(columns=["label"]).to_dict(orient="records")
        ids = []
        for row in records:
            row["timestamp"] = row["timestamp"].isoformat()
            ids.append(save_event(row))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not load demo dataset: {exc}")
    return {"status": "demo_loaded", "imported": len(ids), "event_ids": ids, "notice": "Synthetic training data; not real telemetry."}


@app.get("/analyse/live")
def analyse_live_events():

    events = get_events_dataframe()

    if events.empty:
        return {
            "status": "no_events",
            "message": "No stored events available for analysis.",
            "total_events": 0,
            "alerts": []
        }

    alerts = analyse_events(events)

    stored_alerts = []

    for alert in alerts:

        alert_id = save_alert(alert)

        # Automatically attach the source events that caused each detection.
        linked_event_ids = set()
        for detection in alert.get("detections", []):
            linked_event_ids.update(detection.get("event_ids", []))
        for event_id in sorted(linked_event_ids):
            link_event_to_alert(alert_id, int(event_id))

        stored_alerts.append({
            "alert_id": alert_id,
            "user_id": alert["user_id"],
            "severity": alert["severity"],
            "detection_count": alert["detection_count"],
            "evidence_events_linked": len(linked_event_ids)
        })

    return {
        "product": "TraceMind",
        "status": "live_analysis_complete",
        "total_events": len(events),
        "users_analysed": int(events["user_id"].nunique()),
        "total_alerts": len(alerts),
        "alerts": alerts,
        "stored_alerts": stored_alerts
    }


@app.get("/alerts")
def get_alerts():

    alerts = get_all_alerts()

    return {
        "total_alerts": len(alerts),
        "alerts": [
            format_alert(alert)
            for alert in alerts
        ]
    }


@app.get("/alerts/{alert_id}")
def get_single_alert(alert_id: int):

    alert = get_alert_by_id(alert_id)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return format_alert(alert)


@app.patch("/alerts/{alert_id}/status")
def change_alert_status(
    alert_id: int,
    status: str
):

    allowed_statuses = {
        "New",
        "Investigating",
        "Resolved"
    }

    if status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Invalid alert status",
                "allowed_statuses": sorted(allowed_statuses)
            }
        )

    updated = update_alert_status(
        alert_id,
        status
    )

    if not updated:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    alert = get_alert_by_id(alert_id)

    return {
        "message": "Alert status updated successfully",
        "alert": format_alert(alert)
    }


@app.post("/alerts/{alert_id}/notes", status_code=201)
def create_investigation_note(
    alert_id: int,
    note: str
):

    try:

        note_id = add_investigation_note(
            alert_id,
            note
        )

        return {
            "message": "Investigation note added successfully",
            "note_id": note_id,
            "alert_id": alert_id
        }

    except ValueError as error:

        raise HTTPException(
            status_code=404 if str(error) == "Alert not found." else 400,
            detail=str(error)
        )


@app.get("/alerts/{alert_id}/notes")
def get_alert_investigation_notes(alert_id: int):

    try:

        notes = get_investigation_notes(alert_id)

        return {
            "alert_id": alert_id,
            "total_notes": len(notes),
            "notes": notes
        }

    except ValueError:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )


@app.post(
    "/alerts/{alert_id}/evidence/{event_id}",
    status_code=201
)
def create_alert_evidence(
    alert_id: int,
    event_id: int
):

    try:

        evidence_id = link_event_to_alert(
            alert_id,
            event_id
        )

        return {
            "message": "Evidence linked successfully",
            "evidence_id": evidence_id,
            "alert_id": alert_id,
            "event_id": event_id
        }

    except ValueError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        )


@app.get("/alerts/{alert_id}/evidence")
def get_alert_evidence_records(alert_id: int):

    try:

        evidence = get_alert_evidence(alert_id)

        return {
            "alert_id": alert_id,
            "total_evidence": len(evidence),
            "evidence": evidence
        }

    except ValueError:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )
