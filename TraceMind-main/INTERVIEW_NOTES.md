# TraceMind v0.5.0 — Interview Notes

## Accurate project description

TraceMind is a lightweight Python/FastAPI behavioural security analytics prototype. It analyses security events supplied through CSV or a REST API, detects repeated failed logins and rapid file-access bursts, groups detections into alerts, links alerts to source events, and supports basic investigation notes and status tracking.

## What was changed in v0.5.0

1. Rapid file-access detection now uses a sliding time window in the main timestamped analysis pipeline. It checks both total accesses and unique resources within that window.
2. Detections retain source event references (`event_indices` for in-memory/CSV rows and `event_ids` for persisted API events).
3. Event-level evaluation compares referenced events with their binary ground-truth labels. This is distinct from the legacy user-level evaluator.
4. Live analysis automatically links referenced persisted events to alert evidence records.
5. Database path can be configured through `TRACEMIND_DB_PATH`; SQLite connections use a busy timeout.

## What TraceMind does not currently do

- It does not capture live network traffic or install endpoint agents.
- It does not provide authentication or role-based access control.
- It does not use machine learning or claim autonomous AI threat detection.
- It does not provide enterprise-scale ingestion, distributed correlation or automated incident response.
- It is not safe to expose as a public production service without additional security work.

## Explain the evaluation carefully

- TP: a labelled suspicious event was referenced by a detection.
- FP: a labelled normal event was referenced by a detection.
- FN: a labelled suspicious event was not referenced by a detection.
- TN: a labelled normal event was not referenced by a detection.

The metrics depend on the quality of the dataset labels and whether the detection correctly references contributing events. Synthetic demo metrics are demonstration results, not real-world accuracy.

## Explain the file-access detection

The timestamped pipeline sorts each user's file-access events and uses a sliding window. Within each window it counts total file-access events and distinct resource values. It generates an alert when either configured threshold is reached. The alert includes the time range, counts, trigger reasons and references to the source events.

## Explain evidence linking

When `/analyse/live` saves a consolidated alert, it collects the `event_ids` from each detection and inserts the alert-event relationships into `alert_evidence`. The database has a uniqueness constraint on `(alert_id, event_id)`, so repeated linking is idempotent.

## Important interview honesty

Only describe the features you have personally run and can explain. The code and tests establish what is implemented in this project copy; your own manual execution is still needed before describing the manual test as completed.
