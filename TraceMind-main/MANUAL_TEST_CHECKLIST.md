# TraceMind end-to-end manual test checklist

- [ ] Start the API and confirm `/health` returns `healthy`.
- [ ] Open `/dashboard` and confirm the layout adapts to desktop and mobile widths.
- [ ] Load the demo dataset from the dashboard (expected: 23 events).
- [ ] Run analysis (expected: two consolidated alert groups for the supplied demo data).
- [ ] Open each alert and inspect the linked source evidence.
- [ ] Change an alert from New to Investigating.
- [ ] Add an investigation note and confirm it appears in the workspace.
- [ ] Change the alert to Resolved.
- [ ] Search alerts by user and filter by status.
- [ ] Confirm recent telemetry appears in the event table.
- [ ] Restart the API and verify alerts, notes, evidence, and statuses persist.
- [ ] Import a separate valid CSV into a fresh/cleared demo database.
- [ ] Confirm malformed CSV rows are reported as rejected rather than silently accepted.
- [ ] Verify the public deployment is protected by an authenticated access layer before sharing it outside a trusted demo environment.

## Demo-data note

The bundled data is synthetic and designed to trigger the current rules. Its evaluation metrics must not be presented as real-world detection performance.
