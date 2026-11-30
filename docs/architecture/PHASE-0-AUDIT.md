# SentinelX — Phase 0 Repository and Deployment Baseline Audit

**Audited baseline:** `main` at `38d10919321324f38f1bf19806f70939c6be5580`  
**Isolated audit branch:** `phase-0/audit-mainline`  
**Audit date:** 2026-11-30  
**Scope:** Full recursive repository inventory (174 tree entries), targeted source review, branch comparison, CI/workflow review, and read-only Cloudflare Worker deployment metadata inspection.

> This is a source/configuration and deployment-metadata audit. It is not an end-to-end runtime certification. No production database rows, queues, credentials, customer telemetry, collectors, or response actions were modified.

## 1. Executive assessment

SentinelX is no longer just a Wazuh dashboard. The current `main` branch contains a real multi-tenant Cloudflare Worker/D1 platform, event ingestion through Cloudflare Queues, rule-based detection and evidence records, a bounded read-only AI investigation endpoint, configurable security connectors, a Windows collector, a Wazuh poller, scheduled alert triage and report generation, and an approval-gated Cloudflare response connector.

The remaining gap is the quality and autonomy of the investigation product, not simply adding another model call. The current investigator can plan complementary queries, collect connector results and produce a conclusion, but it does not dynamically re-plan after each result. Its evidence labels are retrieval-shape checks, not independent semantic verification. The scheduled monitor is a narrow triage routine, not the complete event-to-investigation lifecycle.

**Critical baseline correction:** the long-lived branch `feat/byo-llm-multi-tenant-integrations` is not the current release baseline. GitHub reports it has diverged from `main` (190 commits ahead and 110 behind; merge-base `d4547249a922affac0fdf6efc9fe89e4ebb8ef50`). Do not merge it wholesale or deploy it as a replacement for main. It must be reconciled deliberately, feature by feature, if any unique changes are still needed.

## 2. Repository inventory

The recursive Git tree returned 174 entries and was not truncated.

| Area | Current contents |
|---|---|
| Frontend | React/Vite application, 12 pages, shared components, auth/app contexts, API services and typed models |
| Worker | `ai.ts`, `auth.ts`, `collectors.ts`, `connectors.ts`, `data.ts`, `detections.ts`, `events.ts`, `incidentReports.ts`, `index.ts` |
| Database | 8 automatic SQL migration files plus one separately documented manual auth/org-scope migration |
| Endpoint collection | PowerShell local agent, PowerShell Windows collector, Python collector |
| Wazuh | Linux poller, installer, upgrade script, systemd service/timer and Python unit test |
| Integrations | Integration catalog and adapter contract documentation |
| CI/CD | Worker deployment workflow, multi-tenant validation workflow and validation workflow |
| Tests | Test plan and Windows ingestion test procedure; Python Wazuh poller unit tests |
| Documentation | Architecture, setup, collectors, ActivePieces, connectors, response review, project overview and AI/multi-tenant contract |

The repository has separate `app/` and `backend/` README placeholders; the actual maintained frontend and Worker sources are at repository root `src/` and `cloudflare-worker/`.

## 3. Current architecture observed on main

```text
React + Vite SOC console
        |
        v
Cloudflare Worker API gateway
  | auth / RBAC / tenant context
  | collector enrollment and connector APIs
  | fixed platform AI configuration
  |
  +--> D1: organizations, memberships, sessions, cases,
  |        security_events, incidents, evidence, audit, SOC records
  |
  +--> KV: encrypted connector configuration, platform AI settings,
  |        connector/poller health
  |
  +--> Collector and webhook event intake
              |
              v
       Cloudflare Queue + DLQ
              |
              v
       Normalize / deduplicate / persist
              |
              v
       Detection + correlation + evidence snapshots
              |
              +--> Incident and analyst APIs
              |
              +--> Scheduled high/critical triage (limited scope)

On-demand AI investigation:
  analyst prompt + optional case/incident context
       -> fixed platform model
       -> read-only connector catalog
       -> bounded planned query batch
       -> connector retrieval + audit
       -> final narrative + persisted agent run

Separate report paths:
  AI-generated scheduled/daily/weekly/case report
  deterministic rule-based incident report (Markdown)
```

## 4. What is already implemented

### 4.1 Frontend
- React 18, TypeScript strict mode, Vite and Tailwind.
- SOC overview, alerts, cases, assets, audit, detection rules, integrations, investigation, playbooks, settings, users and Windows telemetry pages.
- Investigation workspace components for agent investigation, reports, evidence and analyst assistance.
- API client and backend mappers provide the frontend/backend boundary.

### 4.2 Authentication and tenancy
- Worker session authentication, password hashing using PBKDF2, secure HttpOnly/Secure/SameSite=Lax cookie, login rate limiting and membership-bound organization context.
- User identities are global; organization memberships and sessions bind access to a workspace.
- Collector tokens are stored as hashes and resolved to a tenant before event intake.
- Reviewed data/event/detection routes bind tenant IDs from authenticated context rather than accepting arbitrary browser-supplied tenant IDs.
- Viewer restrictions are implemented in the reviewed write paths.
- Platform model configuration is restricted to an explicit platform-admin allowlist.

### 4.3 Event ingestion and evidence
- Collector/webhook intake validates event batches and normalizes timestamps, host, account, source/destination IP, severity and event type.
- Windows/Wazuh nested event payloads have additional extraction support, including target account and Windows Event IDs.
- Common secret-like field names are scrubbed from stored raw payloads.
- Queue delivery separates intake from persistence; HTTP 202 means queued, not persisted.
- Dedupe is tenant-scoped; queue retries and DLQ are configured.
- A processing marker allows detection processing to be retried after event persistence.
- Event retention is configured for 30 days in the reviewed scheduled retention routine.
- Incident evidence snapshots store SHA-256 digests and expose a verification endpoint.

### 4.4 Detection and correlation
- Built-in authentication and endpoint/network heuristics, custom rules and a limited Sigma parser.
- Windows event-aware parsing handles event codes, logon type, process image, share names and remote IP fields.
- Selected benign service logons and noisy inventory events are suppressed.
- The failed-login/success and remote service detection paths use event context and correlation rather than only trusting the incoming Wazuh severity.
- Incidents aggregate related event rows and evidence snapshots.
- Rule confidence remains an explainable heuristic score, not a calibrated probability of compromise.

### 4.5 Connectors and collectors
- Connector adapters implement schema, connect, test, query and disconnect contracts.
- Query-capable integrations are exposed to the agent through a read-only tool catalog.
- Reviewed connector set includes Wazuh/ActivePieces, Sysmon, Suricata, Zeek, VirusTotal, AbuseIPDB and URLScan; action-only Cloudflare Response is kept outside the AI read-only query catalog.
- Per-user + organization connector configurations are encrypted in KV.
- Wazuh poller is a Linux service/timer-based bridge to private/local Wazuh Manager and Indexer APIs; it forwards telemetry to the Worker rather than requiring public Wazuh ports.
- Windows and Python collector sources are present. Source presence does not establish that they are running on an endpoint.

### 4.6 AI investigator and reporting
- The mainline code implements one centrally managed SentinelX investigator identity and a fixed OpenRouter model.
- The platform API key is stored encrypted and is not returned to the browser.
- The agent can accept case/incident context and uses the incident's first-seen time as an anchor for related telemetry queries.
- Tool catalog access is read-only; query fields are checked server-side; individual tool calls are audited.
- The agent run and its output are persisted as a tenant-scoped SOC record.
- Scheduled AI reports and a scheduled high/critical triage routine exist.
- A separate deterministic incident report endpoint builds a Markdown report, records evidence integrity results and stores the report record.

## 5. Product-critical gaps

### P0 — No fully autonomous incident lifecycle
- The event Queue consumer persists and detects events, but does not enqueue a durable full investigation job for each qualifying incident.
- Scheduled monitoring selects only recent high/critical alert/finding records from `soc_records`, with a per-organization batch limit of 10 and retry attempts capped at three.
- That monitor performs one-shot AI triage and creates a case/investigation record. It does not automatically invoke the full read-only connector investigation loop.
- Medium/low events can still be useful for later correlation; the future system should retain them and investigate based on accumulated context rather than run a full model investigation on every raw event.

### P0 — Planner does not dynamically re-plan after evidence
- The current `/api/ai/agent` endpoint asks the model for a plan and up to five complementary queries in one planner response.
- It then executes those queries in sequence and sends the accumulated evidence to a final model call.
- It does not ask the planner to reconsider the next action after each tool result. This prevents evidence-driven branching and adaptive investigation.
- The current loop is bounded and useful, but it is a planned batch, not the Observe → Decide → Act → Verify → Replan loop required for the target product.

### P0 — Evidence review helper is not integrated into the run
- `reviewAgentEvidence()` exists in `ai.ts`, but the main agent execution path does not call it for each tool result.
- The current evidence assessment counts non-empty results as `partial` and empty/error results as `unverified`.
- The code explicitly labels the method as deterministic retrieval-shape checks, not source authenticity or semantic verification.
- The next implementation must use a distinct verification stage, record what claim each result supports, detect contradictions, and refuse to elevate an unverified connector response into a confirmed finding.

### P0 — Threat intelligence enrichment is incomplete in the core incident path
- Event normalization extracts source/destination IPs but does not itself provide GeoIP, ASN, ISP/network owner, reverse DNS or reputation verdicts.
- VirusTotal/AbuseIPDB/URLScan adapters exist, but the agent only uses a connector if it selects it and the relevant user configuration is present and healthy.
- There is no guaranteed automatic enrichment stage that enriches every eligible external indicator, caches results and clearly labels approximate GeoIP vs verified identity.
- Private, loopback, documentation, reserved and malformed IPs need to be filtered before external lookups.

### P1 — Report is not a finished PDF workflow
- The deterministic incident report route returns Markdown and stores it in D1.
- The AI report route returns generated narrative and stores a report record.
- No production PDF rendering pipeline was established in the reviewed Worker/report sources.
- Need one versioned report schema, HTML template, PDF renderer, report download/history, evidence references and clear facts/hypotheses/limitations sections.

### P1 — No formal investigation scheduler/state machine
- No dedicated durable investigation queue/state machine with leases, claim ownership, recovery after Worker restart, cancellation, idempotent transitions, max runtime, dead-letter/replay and analyst escalation was established in the reviewed architecture.
- The existing Queue is the telemetry pipeline; it should not be overloaded as a full multi-step investigation coordinator without an explicit job contract.
- Cloudflare Workflows or a durable orchestration pattern should be evaluated against the actual investigation lifecycle and pricing before choosing.

### P1 — Learning is not yet a validated feedback system
- There is no demonstrated, labelled analyst feedback dataset and measured feedback loop for false-positive reduction.
- Do not train a custom LLM now. First capture structured true/false-positive labels, evidence, outcome and analyst rationale; later evaluate task-specific ML with a held-out dataset.

## 6. Security and reliability review priorities

1. Keep all tenant-owned reads/writes scoped to the authenticated organization; add automated cross-tenant negative tests for every API family.
2. Verify that every connector action/query is audited before execution and that audit failure prevents side effects or withholds results. The mainline connector test/query handlers have improved failure handling; retain this behavior in future refactors.
3. Treat all telemetry, case payloads, URLs, filenames, process command lines and connector results as untrusted data. Preserve prompt-injection defenses in every model call.
4. Do not expose customer API keys, collector tokens, session tokens, bootstrap secrets or raw sensitive telemetry in logs, agent prompts or reports.
5. Apply strict egress allowlists and DNS/IP validation to custom connector endpoints; prevent SSRF and redirect-based credential leakage.
6. Enforce bounded request bodies, query field schemas, output limits, model token budgets, connector timeouts, retries and rate limits.
7. Preserve human approval, requester/approver separation, immutable action binding, expiry, single execution claim and read-back verification for Cloudflare IP blocking.
8. Confirm data retention, deletion, backup and recovery policies against customer requirements. The current 30-day retention routine must not silently conflict with incident/legal hold requirements.
9. Add observability for queue age, DLQ volume, connector health, investigation duration, model errors, retry count and tenant-level quotas.
10. Review all SQL migrations for clean-install and upgrade compatibility before any production schema change.

## 7. Tests and CI baseline

### Existing tests
- `tests/README.md` is a test plan, not an executable test suite.
- `tests/WINDOWS_COLLECTOR_INGESTION.md` documents the synthetic event contract and manual end-to-end checks.
- `scripts/wazuh-poller/test_poller.py` is a Python unit test suite for the Wazuh poller.
- `scripts/wazuh-poller/poller.py` is syntax-checked in the GitHub validation workflow.
- The mainline validation workflow runs:
  - `npm ci`
  - `npm run build`
  - Wrangler Worker dry-run bundle
  - Python bytecode compilation
  - Wazuh poller unittest discovery
  - Bash syntax checks for installer and upgrade scripts

### Missing automated coverage
- No frontend unit/component/e2e test runner is declared in the root package scripts.
- No dedicated Worker unit/integration test harness was established in the reviewed root package.
- No automated D1 migration test from empty schema and prior production schema was established.
- No automated Queue retry/DLQ/idempotency integration test was established.
- No agent planner/tool-schema/prompt-injection/evidence-verification regression suite was established.
- No report PDF rendering tests exist because the PDF output path is not implemented.
- Existing test documentation itself states that live webhook authentication testing remains unverified and UI tests are not written.

### CI result status
- The latest GitHub Actions deployment run for current `main` commit `38d10919321324f38f1bf19806f70939c6be5580` completed with **success** (run ID `43743271668`).
- Dependency installation, frontend production build and Cloudflare Worker/assets deployment each returned success.
- This is a genuine successful build/deployment workflow for the current main commit, not a new full test suite run.
- No local `npm run build` was executed in this environment.
- The current validation workflow includes the Wazuh poller Python unit tests and syntax checks, but the successful deployment run above is not evidence that those validation-only checks ran on this commit.

## 8. Branch and deployment baseline

### Git branch comparison
- `main`: `38d10919321324f38f1bf19806f70939c6be5580`.
- `feat/byo-llm-multi-tenant-integrations`: 190 commits ahead and 110 behind main; GitHub reports the branches have diverged.
- A separate `phase-0/audit-mainline` branch was created from main for safe audit work.
- A separate `phase-0/audit-baseline` branch was created from the older feature branch for comparison only.
- No changes were made to main, and no production deployment was triggered by this audit.

### Read-only Cloudflare deployment metadata
- The account contains a Worker named `sentinelx-api-gateway`.
- Its active deployment metadata reports Worker version number 108, version ID `a440819f-de0b-49ee-b490-e2a953273c34`, deployed on 2026-11-15 17:49:58 UTC at 100%.
- Worker script metadata reports handlers `fetch`, `queue` and `scheduled`, assets enabled and observability enabled.
- This establishes that a Worker deployment exists. It does **not** prove that the deployed source equals current `main`, that every binding/secret is healthy, or that the full product works end-to-end.
- The current main deployment workflow builds the frontend and deploys Worker/assets on main pushes; D1 migrations are documented as separately applied with a scoped Cloudflare connection.
- Do not deploy the audit branch or apply migrations until a migration plan, resource backup and release validation are ready.

## 9. Read-only production data-plane verification

The following checks were performed through read-only Cloudflare API/D1 queries. Only aggregate counts and timestamps were retrieved; no event payloads, credentials, case contents or customer identifiers were modified.

| Signal | Observed result |
|---|---|
| Organizations / users | 1 organization / 2 users |
| Security events | 22,986 total |
| Event volume, last 24 hours | 3,211 |
| Sources | 22,952 Wazuh / 34 Windows Security |
| Latest Wazuh event | 2026-11-30 07:06:46 UTC |
| Latest Windows Security event | 2026-11-14 16:44:24 UTC |
| Detection processing | 22,986 processed / 0 pending |
| Incidents | 23 open: 15 high, 8 medium |
| Evidence | 157 records across all 23 incidents |
| Cases | 6 total: 1 legacy triaged + 5 new |
| Agent investigation runs | 7 persisted |
| Scheduled SOC reports | 17 persisted |
| Host collectors | 1 active, unpaused Linux collector; last seen 2026-11-30 07:06:47 UTC |
| Platform admins | 1 |

### Operational interpretation
- Wazuh telemetry is actively reaching the production D1 store, and the active Linux collector heartbeat is recent.
- All currently stored events have a non-null detection processing timestamp. This confirms the persisted event rows have passed the processing marker, not that every rule is correct.
- Windows Security telemetry is stale relative to the Wazuh stream (last received 2026-11-14). Its endpoint/collector path requires a fresh controlled validation.
- The production event store currently contains Wazuh and Windows Security sources only; no live Sysmon, Suricata or Zeek source rows appeared in the aggregate source query.
- The 23 incidents are all currently open. Their analyst disposition, false-positive status and whether they should remain open require a controlled review before changing case/incident state.
- The six case rows and legacy SOC records were not deleted. Their source-schema labels alone do not prove whether they are sample or production records.

### Cloudflare Queue configuration
- `sentinelx-events` exists with the Worker configured as one producer and one consumer.
- Consumer settings observed: batch size 50, max retries 5, retry delay 10 seconds, max concurrency 2, dead-letter queue `sentinelx-events-dlq`.
- The DLQ exists but has no consumer configured. Queue depth and DLQ message count were not retrieved in this audit; do not assume the DLQ is empty.

### D1 migration ledger caveat
- The live D1 database contains the expected core tables, including `organizations`, `users`, `cases`, `security_events`, `security_incidents`, `incident_events`, `evidence_records`, `monitoring_processed`, `platform_admins` and `bridge_tasks`.
- A read-only query for a conventional `d1_migrations` table returned `no such table`. This does not prove migrations are missing; it means the applied migration history could not be confirmed through that conventional table name. Reconcile the migration ledger and manual migration record before applying future schema changes.

## 10. Recommended engineering decisions

1. Use `main` as the baseline and selectively port any still-needed work from divergent branches after reviewing diffs.
2. Keep the core investigation engine code-first and deterministic: state, goals, policy, tool schemas, scoring, correlation, verification and stopping criteria must not depend on an LLM behaving correctly.
3. Keep the LLM optional for planning suggestions, narrative explanation and report wording; do not require local inference on the analyst's laptop.
4. Implement a durable investigation job/state model with bounded read-only tool calls and dynamic replanning after each evidence result.
5. Add mandatory evidence verification and a claim-to-evidence ledger before the final conclusion.
6. Add a structured enrichment service for external IP/domain/hash indicators with caching, provenance, timestamps and failure states.
7. Add explainable risk scoring and correlation that combine event evidence, asset criticality, identity, network context, threat intelligence and temporal sequence.
8. Build a professional HTML/PDF reporting pipeline from structured incident data.
9. Add regression tests before replacing existing detection, ingestion or auth behavior.
10. Deploy only through a staged, verified release with rollback plan and post-deploy checks.

## 11. Phase 0 checklist

- [x] Confirmed repository identity, default branch and write permission.
- [x] Retrieved complete recursive repository tree (174 entries, not truncated).
- [x] Inspected frontend manifest, entry points and principal UI pages/components inventory.
- [x] Inspected Worker entry point, auth, AI, connector, event, detection, incident report and data route modules.
- [x] Inspected automatic and manual migration inventory and Wrangler bindings.
- [x] Inspected collector, Wazuh poller, installer, unit-test and CI workflow inventory.
- [x] Compared the long-lived integration feature branch against main and identified divergence.
- [x] Read current Cloudflare Worker deployment/version metadata without changing production.
- [x] Created isolated audit branch from current main.
- [x] Documented product gaps and implementation priorities.
- [x] Verified latest mainline build/deployment workflow completed successfully (run 43743271668).
- [x] Verified live aggregate Wazuh event ingestion, event detection processing markers, incident/evidence counts, Linux collector heartbeat and Queue producer/consumer configuration.
- [ ] Exercise a controlled fresh Windows Security event through collector → Queue → D1 → detection → investigation → report.
- [ ] Reconcile production D1 migration history, verify KV configuration without exposing secrets, and inspect queue/DLQ depth and failure metrics.
- [x] Verified one active Linux collector heartbeat and recent Wazuh event persistence; Windows Security source is stale.
- [ ] Confirm deployed Worker source/version corresponds to an approved release commit.
- [ ] Complete a tested backup and rollback procedure.

**Phase 0 is a source audit baseline, not a production-ready release gate.** The mainline build/deployment and Wazuh ingestion path have positive evidence; Windows Security freshness, queue/DLQ metrics, migration history and full end-to-end investigation/report validation remain open.


## 12. Post-audit Phase 1 release verification

- Phase 1 normalization changes were merged to main in commit `b5df861189fa73dcfa45650febd23cb213072da7`.
- GitHub deployment workflow `46376347551` completed successfully.
- Cloudflare confirms Worker version `109` (`2bac24c8-20d5-4a68-b30e-27e555c6a4ba`) is active at 100%.
- PR checks completed successfully, including frontend build, Node normalization tests, Wrangler dry-run and Wazuh poller Python/shell validation.
- A post-release read-only D1 query did not find any new event after deployment, so schema version 1.1 has not yet been observed in production.
- The latest Wazuh collector heartbeat/event timestamp remained approximately 2026-11-30 07:06 UTC at the time of the post-release check; Windows Security source remained stale since 2026-11-14.
- Therefore code deployment is verified, but post-release real-event smoke testing remains open. Restore/verify the collector before marking ingestion end-to-end PASS.


## 13. Phase 2 deployment and workspace configuration verification

- Phase 2 threat-intelligence code and UI were merged in PR `#58`; the mainline deployment workflow `46377708689` completed successfully.
- Cloudflare reports Worker version `110` (`1a42196c-a68b-4664-9044-45aba121d200`) active at 100%, deployed 2026-11-30 07:57:55 UTC.
- Read-only KV key listing for the workspace-specific shared threat-intelligence configuration returned no matching key. Therefore the feature is deployed but no workspace VirusTotal/AbuseIPDB credentials have been configured in the new shared scope, and automatic external lookups remain disabled.
- Existing user-scoped connector credentials, if any, were not copied into workspace scope because that would silently broaden who can use them and authorize third-party sharing without explicit owner/admin consent.
- No third-party lookups were executed during deployment or audit.
- A real provider test requires a workspace owner/admin to configure a provider key and explicitly authorize external lookups in Settings. The one-time connection test uses only public test IP `8.8.8.8`.
