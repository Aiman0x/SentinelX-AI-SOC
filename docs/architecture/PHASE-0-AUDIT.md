# SentinelX Phase 0 — Architecture & Repository Audit

**Audit baseline:** `feat/byo-llm-multi-tenant-integrations`  
**Audit branch:** `phase-0/audit-baseline`  
**Scope:** Static review of the repository entry points, Worker runtime, AI investigator, event pipeline, detections, connector registry, authentication, D1 migrations, frontend entry points, Wrangler configuration and GitHub Actions workflows.

> This is a code-level baseline, not a claim that production behavior has been end-to-end verified. Cloudflare runtime, D1 data, Queue delivery, Activepieces execution, provider credentials and live customer telemetry require separate controlled tests.

## 1. Executive assessment

SentinelX already has meaningful foundations: a React/Vite console, Cloudflare Worker API, D1 tenant-scoped data plane, KV-backed encrypted connector configuration, collector-token authentication, Queue-based telemetry ingestion, detection/evidence records, a bounded read-only LLM tool loop and scheduled reporting/triage code.

The main product gap is not the absence of an AI endpoint. It is the missing connection between the event/detection pipeline and a durable, evidence-led autonomous investigation lifecycle. The current scheduled monitor is a limited high/critical alert triage routine; it does not constitute continuous full investigation of all newly detected incidents.

The repository also contains multiple feature branches and a deployment workflow that deploys only from `main`. The feature branch reviewed here is not equivalent to the currently deployed Worker until its changes are deliberately released and production validation is completed.

## 2. Current architecture observed

```text
React / Vite SOC Console
        |
        v
Cloudflare Worker API Gateway
  |        |          |
  |        |          +--> KV (encrypted integration/provider config)
  |        +-------------> D1 (tenant-scoped SOC data)
  +----------------------> Auth / RBAC / Collector enrollment
        |
        +--> Collector + webhook event intake
                    |
                    v
              Cloudflare Queue
                    |
                    v
          D1 security_events store
                    |
                    v
          Detection / correlation
                    |
                    +--> security_incidents
                    +--> incident_events
                    +--> evidence_records (SHA-256)
                    |
                    v
             Analyst console

Separate current paths:
  POST /api/ai/agent      -> bounded model planner + read-only connector tools
  Cron scheduled monitor  -> high/critical soc_records triage -> cases
  Cron report generation  -> scheduled narrative reports
```

## 3. Verified strengths

### Platform and data plane
- React 18 + Vite frontend; strict TypeScript compiler options are enabled for the frontend build.
- Cloudflare Worker serves API routes and built frontend assets.
- D1 is used for organizations, memberships, sessions, cases, SOC records, audit logs, security events, incidents and evidence.
- Tenant identity for analyst routes is derived from the authenticated session; collector identity is resolved from a hashed collector token.
- Queue ingestion uses bounded event batches, normalization, secret-field scrubbing and a tenant-scoped unique deduplication key.
- Queue consumer retries failures and uses a dead-letter queue configured in Wrangler.
- Event detection is retried through a persisted processing marker.
- Evidence snapshots include SHA-256 digests and an endpoint to recompute integrity.
- Connector configuration is encrypted using AES-GCM and bound with additional authenticated data.
- Read-only viewer restrictions exist in the reviewed auth/data/connector paths.

### Agent and tools
- The AI agent endpoint is bounded to a maximum of five tool calls.
- The agent is restricted to a read-only query catalog and schema-validated query fields.
- Connector execution writes a start audit record before running the tool and records success/failure.
- Tool output is treated as untrusted input in the agent system instructions.
- LLM provider configuration supports a primary provider and fallbacks, with bounded input.
- Connector adapters include Wazuh, Activepieces, Sysmon, Suricata, Zeek, VirusTotal, AbuseIPDB and URLScan; Cloudflare Response is an action-only connector outside the read-only agent catalog.

### Detection and reporting
- Built-in rules cover selected authentication, script interpreter, persistence, remote service and periodic outbound patterns.
- Custom rule storage and a documented limited Sigma subset exist.
- Incident records group related events for selected authentication patterns.
- Detection reports include event timeline, evidence integrity checks, candidate MITRE mappings, gaps and defensive next steps.
- Scheduled report generation is separate from containment/remediation.

## 4. Critical product gaps

### P0 — Autonomous investigation is not end-to-end
- Event queue processing persists and evaluates events, but it does not automatically launch the full AI agent investigation loop for every qualified incident.
- The scheduled monitoring routine reads recent `soc_records` whose entity type resembles alert/finding, only when severity is high/critical, only for organizations with an AI provider configured, and processes at most 10 records per organization per run.
- That routine creates a triage case and investigation record from a single bounded LLM triage prompt; it does not run the connector tool loop, collect cross-source evidence, verify hypotheses or dynamically re-plan.
- It should be renamed/treated as automated triage until the durable autonomous investigation lifecycle is implemented.

### P0 — Agent is prompt-driven and bounded, not a SOC investigation state machine
- `POST /api/ai/agent` requires an analyst-supplied prompt.
- It uses a model planner to select one read-only connector query at a time, up to five calls, then generates a conclusion.
- It does not maintain a durable multi-stage investigation state across retries/Worker restarts.
- It does not yet implement a deterministic goal/utility engine, hypothesis ledger, independent evidence-verification gate or formal stop conditions.
- The existing bounded loop is a useful component to reuse, not a reason to rebuild the entire platform.

### P0 — Detection depth and attribution are limited
- The built-in detection function uses event type/message text and selected authentication lookups; it is not a full behavioral analytics engine.
- The repeated-authentication rules group on source IP and username. Missing/rotating identifiers and NAT/shared-source cases need explicit handling.
- Several endpoint/network rules are text-pattern heuristics and must remain candidate detections, not claims of confirmed compromise.
- No automatic GeoIP/ASN/organization enrichment is present in the reviewed event normalization/detection path.
- Current confidence is a rule score adjusted by event/source counts; it is not a calibrated probability.

### P1 — Reporting output is not yet a polished PDF product
- The incident report endpoint returns Markdown and stores a report record.
- Evidence integrity is checked, but a report renderer that creates a branded, paginated PDF was not established in the reviewed route.
- LLM narrative and rule-based incident report are separate paths and need one validated report schema/template pipeline.

### P1 — Operational lifecycle and analyst workflow
- Need durable investigation records with state transitions, leases/locks, idempotency, retry policy, cancellation, timeouts and dead-letter/replay handling.
- Need case grouping/deduplication across alerts and incidents.
- Need analyst actions to assign, acknowledge, close, reopen, suppress and provide feedback with audit history.
- Need clear separation of observed facts, hypotheses, intelligence-provider assertions and analyst conclusions.

## 5. Risks and verification items

These are audit findings to validate and address; they are not all confirmed exploitable vulnerabilities.

1. **Release drift:** `deploy-worker.yml` deploys only on pushes to `main`; the reviewed feature branch has a separate validation workflow and is not deployed by that workflow.
2. **Branch drift:** There are many long-lived feature/fix branches. Before release, compare the selected release branch with `main`, resolve only intentional changes and run the full validation suite.
3. **Connector audit consistency:** The agent's `runAgentTool` path fails closed on audit-start failure. The general connector test/query route has a separate audit helper whose audit failures are swallowed; unify audit semantics and ensure sensitive query values are not logged.
4. **Tenant and user configuration semantics:** The code has both organization-scoped AI configuration and user+organization-scoped connector configuration patterns. Document and test which settings are shared, user-owned or organization-owned.
5. **Automatic monitoring claim:** Cron triage must not be described as continuous autonomous investigation. README language should remain explicit until the full event-to-investigation workflow ships.
6. **Detection semantics:** Static severity/confidence values require calibration and transparent evidence rationale. Never present the confidence field as a statistical probability.
7. **Data minimization:** Raw event storage is scrubbed for common secret-like field names, but nested vendor-specific sensitive fields and personal data require additional tests and retention controls.
8. **External indicators:** Threat-intelligence queries may transmit submitted indicators to third-party providers; sensitive customer indicators require policy controls and clear disclosure.
9. **Response connector:** Cloudflare IP blocking is a real external side effect. Preserve strict approval, four-eyes, immutable action binding, expiry, idempotency and read-back verification. Do not enable unattended containment.
10. **Live system state:** The code review does not verify current D1 contents, Cloudflare secrets/bindings, queue health, deployed Worker SHA, Activepieces live flow status, Wazuh poller health or live event delivery.

## 6. Build and test baseline

Root `package.json` currently exposes:
- `npm run build`: TypeScript check + Vite production build.
- `npm run typecheck`: frontend TypeScript check.
- `npm run dev` and `npm run preview`.

The reviewed package manifest does not define a dedicated unit, integration, end-to-end or security test script. The feature-branch GitHub workflow installs dependencies, builds the frontend and runs a Wrangler Worker dry-run bundle. It does not deploy.

Required validation to add:
- Worker TypeScript/bundle validation.
- Unit tests for normalization, deduplication, risk scoring, rule matching, incident grouping, state transitions and report serialization.
- D1 migration tests from an empty database and from a representative previous schema.
- Tenant-isolation and RBAC tests.
- Queue retry/DLQ/idempotency tests.
- Agent tool-schema, prompt-injection, budget, timeout and audit fail-closed tests.
- Connector adapter contract tests with mocked providers.
- End-to-end synthetic telemetry test from collector intake through event persistence, detection, investigation and report.
- PDF rendering and content integrity tests.

## 7. Phase 0 exit checklist

- [x] Repository identity, default branch and write permissions verified.
- [x] Feature branch selected as the current implementation baseline.
- [x] Isolated audit branch created; `main` left untouched.
- [x] Frontend entry points and build scripts inspected.
- [x] Worker routing, event ingestion, AI agent, detection, connector, auth and report modules inspected.
- [x] Key D1 migrations and Wrangler bindings inspected.
- [x] Validation and deployment workflows inspected.
- [x] Existing strengths, gaps, risks and test requirements documented.
- [ ] Full repository-wide source inventory and branch comparison completed.
- [ ] Baseline CI/build run against the selected branch.
- [ ] Production deployment SHA and live Cloudflare resource health verified.
- [ ] Phase 0 findings reviewed against the live environment before implementation begins.

## 8. Recommended implementation order after audit

1. Complete source inventory, branch comparison and CI baseline.
2. Close critical data-plane/auth/tenant-isolation issues before feature expansion.
3. Establish typed event and evidence contracts with tests.
4. Add indicator enrichment and explainable risk scoring.
5. Implement durable investigation state, job queue and idempotent lifecycle.
6. Connect qualifying incidents to the autonomous agent with bounded read-only tools.
7. Add independent verification and human review gates.
8. Consolidate report schema and render branded PDF.
9. Add UI for investigation lifecycle, evidence and report review.
10. Complete production security, end-to-end tests, staged rollout and deployment verification.

## 9. Release guardrails

- Do not deploy from the audit branch.
- Do not merge to `main` until CI and migration checks pass.
- Do not run destructive migrations or delete live telemetry/demo records without an explicit reviewed cleanup plan and backup.
- Do not expose API keys, bootstrap secrets, session tokens or raw customer secrets in logs, commits or reports.
- Keep agent access read-only by default; real response actions remain separately approved and audited.
- Treat live deployment as complete only after deployed commit SHA, health endpoints, authentication, tenant isolation, ingestion, queue processing and rollback path are verified.
