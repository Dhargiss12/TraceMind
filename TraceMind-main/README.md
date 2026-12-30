# TraceMind — Behavioural Security Analytics

TraceMind is a portfolio-scale security analytics application that ingests security events, detects selected suspicious behaviours, consolidates detections into alerts, links source events as evidence, and supports an analyst investigation workflow.

## Current capabilities

- Responsive browser-based analyst console served by FastAPI.
- Security-event ingestion through the API and CSV upload.
- Bundled synthetic demonstration dataset (23 events).
- Rule-based detection for repeated failed logins, failed logins in a time window, and rapid file access.
- Alert consolidation, severity, status, and fingerprint-based duplicate suppression.
- Evidence links from alerts to the source events that triggered them.
- Investigation notes and status lifecycle: New → Investigating → Resolved.
- SQLite persistence across application restarts.
- Dashboard counters, alert search/filter, recent event view, and API documentation.
- Health endpoint and Docker configuration for container-based hosting.

## Architecture

```text
CSV upload / REST event ingestion / Demo dataset
                    |
                    v
             FastAPI ingestion
                    |
                    v
             SQLite event store
                    |
                    v
       Preprocessing + rule detectors
                    |
                    v
          Alert consolidation
                    |
          +---------+---------+
          |                   |
          v                   v
    Alert records       Evidence links
          |                   |
          +---------+---------+
                    |
                    v
      Analyst dashboard + notes + status
```

## Run locally on Windows

The portfolio interface is a React + Vite frontend served by the FastAPI application. Install Python 3.11–3.14 and Node.js 20+ first. From the project root, the easiest startup is:

```powershell
.\start_windows.ps1
```

The launcher creates the Python virtual environment if needed, installs backend dependencies, installs/builds the React frontend, and starts the API and web application together. Open the single analyst application at:

- **TraceMind web app:** http://127.0.0.1:8000/dashboard

Developer endpoints remain available when needed, but are not part of the normal analyst workflow:

- API documentation: http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/health

For frontend development, use `cd frontend; npm ci; npm run dev` while the backend is running. The Vite dev server proxies API requests to port 8000. A production frontend build is written to `frontend/dist` and served by FastAPI at `/dashboard`.

## End-to-end demonstration

1. Open the dashboard.
2. Click **Load demo events**. The bundled dataset can be loaded only when the event store is empty.
3. Click **Run analysis**.
4. Inspect the generated alerts in the Security alerts table.
5. Click **Investigate** on an alert.
6. Inspect the linked source evidence.
7. Change the status to **Investigating**.
8. Add an analyst note and save it.
9. Change the status to **Resolved**.
10. Stop and restart the API; the alerts, notes, and evidence remain in SQLite.

To import your own event CSV, use the dashboard's CSV importer. Required columns:

```csv
timestamp,user_id,event_type,resource,source_ip
2026-12-29T09:03:00Z,analyst_demo,login_failed,/login,192.0.2.10
```

The CSV importer accepts UTF-8 CSV files up to 5 MB and 10,000 rows. `label` is not required for live telemetry imports.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Service identity and version |
| GET | `/health` | Health check |
| GET | `/stats` | Dashboard counters |
| GET | `/events` | List stored events |
| POST | `/events` | Ingest one event |
| POST | `/events/import` | Import CSV telemetry |
| POST | `/events/demo` | Load bundled demo data into an empty store |
| GET | `/analyse` | Analyse bundled labelled data without persisting alerts |
| GET | `/analyse/live` | Analyse stored events and persist alerts/evidence |
| GET | `/alerts` | List alerts |
| GET | `/alerts/{id}` | Get one alert |
| PATCH | `/alerts/{id}/status` | Update investigation status |
| POST | `/alerts/{id}/notes` | Add investigation note |
| GET | `/alerts/{id}/notes` | List investigation notes |
| POST | `/alerts/{id}/evidence/{event_id}` | Link source event as evidence |
| GET | `/alerts/{id}/evidence` | List linked evidence |

## Tests

```powershell
python -m pytest tests -v
```

## Docker

The Docker build compiles the React frontend and packages it with the FastAPI backend.

```bash
docker compose up --build
```

Then open http://localhost:8000/dashboard.

## Security and deployment limitations

This is a portfolio and authorised-lab prototype, not a production SIEM. The current API does **not** implement user authentication, role-based access control, tenant isolation, audit-grade access logging, TLS termination, or production secrets management. Do not expose it directly to the public internet or ingest real sensitive telemetry until those controls are implemented and independently reviewed. For a public portfolio demo, use synthetic data and deploy behind a trusted access-control layer (for example, an authenticated reverse proxy) while keeping the database private. The React interface is an integrated analyst console, but it does not itself provide an authentication boundary.

The detection rules are heuristic and narrow. The 100% metrics from the bundled demonstration dataset are expected because the data is synthetic and intentionally constructed to exercise the rules; they are not evidence of real-world detection accuracy. TraceMind does not collect endpoint telemetry by itself and is not an autonomous SOC agent.

## Project structure

```text
TraceMind-Complete/
├── data/raw/                 # bundled synthetic demo data
├── frontend/                 # React + Vite analyst console
├── src/tracemind/            # API, detection engine, storage
├── tests/                    # automated tests
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── MANUAL_TEST_CHECKLIST.md
└── README.md
```
