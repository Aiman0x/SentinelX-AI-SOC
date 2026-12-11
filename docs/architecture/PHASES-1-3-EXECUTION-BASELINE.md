# SentinelX — Phase 1–3 Execution Baseline

**Baseline branch:** `main`  
**Baseline commit:** `a89f22685533fe4228601e12d604d2b902f6027f`  
**Audit date:** 2026-12-08  
**Scope:** Architecture, active Cloudflare deployment metadata, D1 schema and aggregate health, Queue backlog, ingestion/normalization code, detection rules, frontend data paths.

> This is an implementation baseline. Production D1 data was queried read-only. No production rows, credentials, queue messages, collectors, or response actions were modified during this audit.

## 1. Authoritative architecture for this delivery

- React/Vite is the analyst console.
- The Cloudflare Worker is the authoritative API and event-processing runtime.
- Collector authentication resolves the organization before an event is queued.
- Cloudflare Queues separates intake from persistence/detection.
- D1 stores normalized event metadata, incidents, evidence, cases, audit records, and workflow state.
- Wazuh Manager/Indexer remains private on the Linux VM; the Linux poller sends alert and raw archive telemetry to the Worker.
- ActivePieces remains a connector/legacy workflow source where explicitly configured. It is not the authoritative store for new security events or D1 detection incidents.
- Built-in detection rules execute in the Worker. Custom rules are organization-scoped in D1.
- The existing AI investigation system is outside the scope of Phases 1–3; do not redesign it in this release.

## 2. Verified production baseline

Read-only Cloudflare checks observed:

| Item | Observed state |
|---|---|
| Active Worker | `sentinelx-api-gateway`, version 126 at 100% |
| Active Worker deployment | 2026-11-30 16:54:54 UTC |
| D1 database | `sentinelx-auth-users` |
| D1 tables | 23 |
| D1 migration ledger | 11 migration filenames recorded |
| Security events | 24,959 at the latest aggregate query |
| Latest Wazuh event received | 2026-12-07 19:21 UTC |
| Linux collector | Active, unpaused; heartbeat 2026-12-07 19:23 UTC |
| Incidents | 29 open: 18 high, 11 medium |
| Evidence snapshots | 358 |
| Custom D1 detection rules | 0; 12 built-in rules are served from Worker code |
| Analyst feedback labels | 0 |
| Queue backlog | 2,731 messages; oldest message 2026-12-07 19:06:13 UTC |
| Dead-letter queue | 12 messages; oldest 2026-12-07 19:23:01 UTC |

The D1 event processing snapshot showed 24,932 completed events, 26 processing events, and 1 pending event. A later check found 37 processing rows with one detection attempt and no recorded error. At least 21 processing rows were older than five minutes. Queue metrics independently confirmed a material backlog. This is not yet a real-time processing pass.

A read-only peek of the 12 DLQ messages found all were valid `wazuh / windows_event_5379` payloads with matching D1 rows still marked `PROCESSING` and no stored error. This is consistent with consumer invocations being interrupted before their batch finished; the exact runtime cause still requires post-deployment log verification. The 12 DLQ messages have not been acknowledged, purged or replayed.

The production event stream is predominantly Wazuh. The last observed `windows_security` source event was 2026-11-14. No live Sysmon, Suricata, or Zeek event source was observed. The Linux collector heartbeat confirms the poller bridge is active; it does not prove every other endpoint collector is installed or healthy.

## 3. Phase 1 — Architecture audit

### Keep
- Worker authentication and tenant resolution before collector intake.
- Cloudflare Queue + D1 event pipeline.
- Wazuh private API access through the Linux poller; do not expose Wazuh Manager/Indexer ports publicly.
- Tenant-scoped deduplication, normalized timestamps, secret-key scrubbing, evidence snapshots and SHA-256 integrity verification.
- Built-in detection engine and organization-scoped custom Sigma storage.
- Existing D1 schema and migration ledger. The current database already records 11 migrations; do not replay old migrations.

### Improve
- Queue throughput and visibility into backlog, retry, processing age and DLQ volume.
- Windows-source classification so Wazuh archive events appear in the Windows Telemetry page.
- Windows authentication event correlation so Event IDs 4625 and 4624 participate in failure/success correlation even when the event type is `windows_event_4625` or `windows_event_4624`.
- Composite indexes for tenant-scoped authentication correlation queries.
- Automated regression coverage for normalization, event classification, retry/idempotency and detection behavior.
- Frontend labels and data provenance so a source is not shown as connected or verified unless the backend reports that state.

### Do not change in Phases 1–3
- Agent A / Agent B / LLM architecture.
- Investigation planner, tool selection or report generation.
- Automated response actions or containment.
- Existing user data, legacy cases, incidents, collector tokens, KV secrets or connector credentials.
- Historical telemetry or incident dispositions.

## 4. Phase 2 — Data pipeline findings

### Existing working components
- Wazuh alert poller queries Manager and Indexer over HTTPS.
- Raw Wazuh archive reader uses a persistent file-offset state and stable event IDs.
- Collector intake authenticates a hashed collector token, resolves the tenant, validates a bounded batch and returns HTTP 202 only after queue acceptance.
- Queue consumer persists events with tenant-scoped deduplication and uses a bounded detection-processing state.
- D1 stores normalized event fields and the scrubbed raw/normalized payload.
- A 30-day retention routine is present.

### Release blockers
1. Queue consumer is capped at two concurrent invocations and processes each delivered batch sequentially. With a batch size of 50, autoscaling cannot react until the full batch finishes. Production queue backlog was 2,731 with a roughly 19-minute-old oldest message.
2. The DLQ contained 12 messages and has no consumer. Preserve these messages; do not purge or automatically replay them without classifying the failure.
3. The Windows Telemetry API filter only included `windows_security` and `sysmon` for its default Windows view. The Wazuh poller sends Windows archive events with the source `wazuh`, so those records were excluded from that view.
4. Processing age and retry outcomes need an explicit operational acceptance check. A successful collector heartbeat alone is not proof that the queue has drained or detection has completed.

## 5. Phase 3 — Detection engine findings

### Existing coverage
- Twelve built-in rules cover authentication, password spraying, script execution, persistence, remote access, outbound beacon-like patterns, audit log clearing, service installation, account creation and group changes.
- A limited Sigma parser and organization-scoped custom rule API exist.
- Incidents aggregate related event rows and evidence snapshots.
- Risk scoring is an explainable heuristic and is explicitly not a probability.
- Analyst feedback storage exists, but no feedback labels have been collected yet.

### Release blockers
1. Authentication correlation queries count failed/success events using event-type text only. Wazuh raw archive events are represented as `windows_event_4625` and `windows_event_4624`; these can be recognized as the current event by the detector but are not reliably included in the SQL look-back counts. This can prevent repeated-failure, password-spray and failed-then-success rules from correlating Windows archive events.
2. Authentication look-back queries filter on tenant, host, source IP, username and event time but have no dedicated composite indexes. Add indexes and use canonical UTC ISO timestamps for bounded time comparisons.
3. The production D1 custom-rules table is empty. The 12 built-ins are code-defined, not database-seeded. Do not describe the custom-rule table as populated.
4. Risk scores are heuristic; they must not be presented as calibrated probabilities. Do not tune rules automatically without analyst labels and a measured evaluation set.

## 6. Frontend data paths

- The Alerts page calls `/api/alerts`. The Worker routes this to `handleDetectionRoute` before the ActivePieces fallback, so it reads D1 detection incidents. This is the correct source of truth.
- The Windows Telemetry page calls `/api/events?source=windows`; the backend filter must include Wazuh Windows archive records as well as explicit Windows Security and Sysmon sources.
- The Detection Rules page reads the Worker built-in/custom rules API. Custom Sigma rule creation is not currently exposed in the GUI; that is not a blocker for the current built-in detection release.
- Do not replace the frontend with mock or seeded security data. Keep empty states explicit when no real telemetry is present.

## 7. Release acceptance gates

### Phase 1
- Architecture and data ownership documented.
- Production bindings, D1 migration state and current deployment version reconciled.
- No destructive database changes or changes to credentials/tenant data.

### Phase 2
- Fresh Wazuh alert and archive events reach D1.
- Windows Telemetry view includes Wazuh Windows archive records.
- Queue backlog trends down under normal poller input; no unexplained DLQ growth.
- Events become `COMPLETED` within the agreed processing target; stale `PENDING`/`PROCESSING` and `FAILED` rows are accounted for.
- Duplicate poller delivery does not create duplicate event rows.

### Phase 3
- Windows Event IDs 4625/4624 are included in look-back correlation.
- Detection rules are tested against positive and benign fixtures.
- Incident/event/evidence links remain tenant-scoped and idempotent.
- Risk output remains explainable and explicitly non-probabilistic.
- False-positive and false-negative metrics are reported only from labelled test scenarios, not guessed from production event volume.

## 8. Deployment safeguards

- Work on an isolated branch from the audited `main` commit.
- Run frontend typecheck/build, Node unit tests, Python poller tests, shell syntax checks and Wrangler dry-run before merge.
- Apply only new additive migrations. The current 11 migrations must not be replayed.
- Keep the 12 DLQ messages intact while diagnosing/replaying.
- Merge/deploy only after CI is green; then verify Worker version, health endpoint, new event receipt, queue metrics, detection completion and frontend data.
- If a release fails, revert the Worker code/config to the previous verified version; never delete production events or incidents as a rollback strategy.

## 9. Implementation merged and deployed

The isolated implementation branch now contains:

- `schemaVersion 1.2` normalized events with a canonical `eventCode`.
- A Windows Telemetry source filter that includes Wazuh archive event types beginning `windows_event_` while excluding Linux Wazuh archive records.
- Queue consumer settings are live at batch size 1 / bounded concurrency 10 / 1-second batch wait. The main queue is now empty; 77 preserved messages remain in the DLQ and 53 corresponding D1 events remain PROCESSING pending replay.
- Queue ingestion now compresses each collector request into one gzip/base64 queue message (splitting only if the compressed payload approaches 110 KB), reducing the current 25 individual messages per request to one message.
- Authentication failure/success SQL filters that recognize Event IDs 4625/4624 in both the new canonical field and legacy nested event data.
- Canonical UTC ISO look-back bounds and two additive D1 correlation indexes.
- Fix the queue stale-lease comparison: the old code compared ISO timestamps containing `T` with SQLite `datetime()` values containing a space, so stale PROCESSING rows were not reclaimable. The new claim logic compares ISO-to-ISO, caps attempts, and marks exhausted stale leases FAILED.
- Node SQLite regression tests for Windows source filtering, Windows authentication correlation, contradictory event-code/message precedence, and index selection.

### Local validation completed
- Eleven focused Node tests passed under Node 22.
- GitHub Actions validation run 47904918687 passed: GUI typecheck/build, event normalization tests, Worker bundle validation, and Wazuh poller Python/installer validation.
- Deployment run 47904518733 passed: GUI assets and API gateway deployed, followed by a successful deployed-API smoke test.
- Authentication correlation SQL was executed against in-memory SQLite fixtures; 4625/4624 counts and event-code precedence passed.
- The query planner selected the composite authentication correlation index in the fixture.
- The Windows source SQL fixture included Windows Security, Sysmon and Wazuh Windows archive events, while excluding Wazuh Linux archive records.
- The new index migration executed successfully against a representative SQLite schema.
- The edited Wrangler TOML parsed successfully and queue settings were within documented limits.

### Remaining operational acceptance gates
- Resolve the Cloudflare Free-tier capacity constraint before running this telemetry volume continuously. The observed intake is approximately 240 events/minute. Request-level compression reduces the Queue message count from roughly 240/minute to about 10/minute, but that still costs about 43,200 Queue operations/day (10,000/day Free limit). D1 Free also allows 100,000 rows written/day; the current per-event insert/status lifecycle can exceed that. At this rate, Workers Paid or a materially lower ingestion rate is required.
- After the Queue quota resets or the account is upgraded, replay the 77 preserved DLQ messages in compressed batches and verify all corresponding D1 rows leave PROCESSING.
- Verify live Windows archive events appear in the deployed Windows Telemetry page and run a controlled 4625/4624 detection validation without leaving synthetic events in the tenant database.

**Current state:** PR #73 is merged to main at `390267301364fa32d5bc52b4ee9de2402ce5c152`. Worker version 128 is active at 100%; the GUI assets and API gateway deployment succeeded, and the deployed API smoke test passed. GitHub validation run 47904918687 also passed. D1 migration 0010 and both indexes are applied and verified. The live Queue consumer is batch size 1 / concurrency 10 / 1-second wait; the four secret bindings were preserved. Main Queue backlog is 0; DLQ contains 77 preserved messages; D1 shows 26,143 COMPLETED and 53 PROCESSING events. The Free-tier daily Queue operation limit was reached, so DLQ replay was rejected and no messages were acknowledged.


## Production addendum — 2026-12-11

- **Worker:** version 133 is deployed at 100%. The PR validation pipeline (Node tests, GUI typecheck/build and Worker bundle) passed.
- **D1:** 13 migration filenames are applied and reconciled in `d1_migrations`. Migration `0011_collector_integration_health.sql` adds tenant/collector-scoped health snapshots.
- **KV quota:** recurring collector heartbeat health writes were moved from Workers KV to D1. The legacy KV Wazuh health value stopped changing after the rollout, while the D1 heartbeat timestamp continues to refresh. Remaining KV writes are explicit configuration or manual connector-test actions, not every heartbeat.
- **Free-tier intake:** Wazuh raw archive noise is filtered before Queue insertion. Windows Security/Sysmon and Linux authentication/audit records are retained; routine service/OS noise is excluded. A recent poll read 9 raw archive records and queued 4. Wazuh alert documents and other sources remain unfiltered.
- **Queue recovery:** the main queue backlog is at or near zero. A bounded consumer is draining the preserved historical DLQ; repeated failures are routed to `sentinelx-events-dlq-recovery`. The recovery queue remained empty during verification. No manual purge was performed.
- **Detection recovery:** a scheduled, idempotent D1 recovery job processes up to 20 stale PENDING/FAILED/PROCESSING rows per minute without new Queue sends or LLM calls. Production last-hour telemetry was COMPLETED with no new PENDING rows in that window.
- **Detection/triage policy:** deterministic event detection runs on ingested security telemetry. Scheduled AI triage is limited to high/critical alert/finding records, not every incoming event.
- **Remaining live acceptance gate:** current production telemetry has 493 normalized Windows 4624 events but no current normalized 4625 event. The 4625/4624 correlation unit fixtures pass; one controlled failed-login event (and a multi-account spray test if desired) must still be generated on the enrolled Windows endpoint to validate the complete live path. No synthetic production event was inserted.
- **Data integrity:** no security event, incident, user, session, connector credential, or queue/DLQ message was manually purged. No sample/demo security events were found in the production event table.
