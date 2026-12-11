# Phase 4 — Event Correlation and Evidence Verification

**Branch:** `phase-4/correlation-verification`  
**Status:** Implementation and automated validation in progress; production rollout is gated on CI and review.

## Scope

Phase 4 strengthens the Phase 3 detection output without changing the existing event-ingestion or deterministic detection pipeline.

### Delivered in this phase branch

- **Bounded cross-source correlation:** when a detection fires, SentinelX looks for independent medium/high/critical telemetry from another source within a 15-minute window. A match must share a non-loopback source IP, or both the same host and account. The query is tenant-scoped and capped at 25 additional events per finding.
- **Evidence preservation:** correlated events are linked to the existing incident and receive the same sanitized event-snapshot + SHA-256 evidence treatment. Existing uniqueness constraints make repeated evaluation idempotent.
- **Accurate counts:** incident event counts use distinct event rows, while source diversity counts distinct telemetry sources.
- **Explicit correlation metadata:** incidents record the correlation window, distinct event/source counts, correlation level and whether independent sources are present. The existing risk model receives the corrected distinct counts.
- **Read-only incident verification API:** `GET /api/incidents/:id/verification` returns a tenant-scoped chronological event timeline, per-snapshot SHA-256 checks, source/host/account/IP diversity, correlation level, candidate MITRE mappings and explicit evidence limitations. It does not mutate the incident or trigger an AI investigation.
- **Analyst UI:** detection incident details show correlation metrics, chronological linked events, evidence hash results and limitations.
- **Honest confidence language:** multiple events from one source are labelled `single_source_multi_event`; only distinct source names qualify as `cross_source`. A valid SHA-256 digest verifies stored-payload integrity only, not the truthfulness of the originating sensor.

## Safety and cost controls

- No LLM calls, external threat-intelligence calls, queue sends, KV writes, or recurring cron jobs are introduced by verification.
- Correlation runs only for events that already matched a detection rule.
- Cross-source lookups are restricted to the same organization, a 15-minute time window, medium/high/critical severity, shared identity, and a 25-row cap.
- Verification is read-only and tenant-scoped.
- No event, incident, user, session, queue or DLQ data is deleted or replayed.

## Validation requirements

- Node tests cover correlation classification, distinct source handling, evidence-integrity failures and missing evidence.
- GitHub Actions must pass the GUI typecheck/build, all Worker unit tests and Wrangler dry-run bundle validation.
- Before production rollout, confirm the Worker API route and UI in the deployed environment. Cross-source live corroboration remains dependent on a second real telemetry integration being connected; the current production feed is predominantly Wazuh, so no cross-source success should be claimed until that source is live.
