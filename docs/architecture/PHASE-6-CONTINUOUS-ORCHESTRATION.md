# Phase 6 — Continuous Monitoring and Orchestration

## Scope

Phase 6 hardens the existing Cloudflare Queues and scheduled-monitoring pipeline. It does not replace the existing queue, event normalizer, detection engine, or scheduled jobs.

## Event queue processing

- Normalized events are inserted with the existing tenant-scoped deduplication key.
- Detection work now has a durable per-event state: `PENDING`, `PROCESSING`, `COMPLETED`, or `FAILED`.
- A conditional D1 update leases an event before detection, preventing duplicate queue deliveries from running the same detection concurrently.
- Processing attempts and a bounded error field are retained for operational diagnosis.
- A stale processing lease can be reclaimed after two minutes; completed work is acknowledged idempotently.
- Failed deliveries use bounded backoff and Cloudflare Queues dead-letter handling. The queue consumer retry ceiling is raised to ten deliveries.
- Existing events with `detection_processed_at` are migrated to `COMPLETED`, preserving the existing processing history.

## Scheduled triage

- Scheduled high/critical alert triage can recover a stale `PROCESSING` lease after five minutes.
- Scheduled triage remains capped at three attempts. Expired work at the limit is marked terminal `FAILED` with an explanatory error.
- Auto-generated case identifiers are stable per source record.
- Case creation uses the tenant-scoped unique case key; the corresponding SOC record is inserted only if that source-record triage record does not already exist.
- This prevents duplicate cases and investigation records if a scheduled execution is interrupted after a partial write.

## Operational safety

- All event and scheduled triage operations remain tenant-scoped.
- Detection and agent connectors remain read-only; no host containment or remediation is introduced.
- Malformed or repeatedly failing queue messages are retried only within the configured queue policy and then routed to the existing dead-letter queue.
- Error text is bounded before storage; raw event evidence remains stored in its existing event record.

## Migration and validation

Apply `0008_durable_event_orchestration.sql` to the configured D1 database before deploying the updated Worker. Validate with the repository's existing CI workflow, which runs Node unit tests, frontend typecheck/build, Wrangler dry-run, and Wazuh poller checks.

## Remaining operational requirement

The deployment is not considered complete until the migration is applied, the Worker is deployed, and a real queued event is observed transitioning through detection to `COMPLETED` (with a failure/retry path verified separately in a non-production test environment).
