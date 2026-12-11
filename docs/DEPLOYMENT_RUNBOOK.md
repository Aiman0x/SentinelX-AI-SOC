# SentinelX Production Deployment Runbook

## Deployment model

- GitHub `main` is the source of truth.
- Pull requests run frontend typecheck/build, Node unit tests, Worker bundle validation and poller checks.
- Merging a code change to `main` triggers `.github/workflows/deploy-worker.yml`.
- The workflow builds the React/Vite application and deploys the Worker + static assets to the configured Cloudflare account.
- **The workflow does not apply D1 migrations.** Database migrations must be applied separately and in order.

## Required Cloudflare resources

- Worker: `sentinelx-api-gateway`
- D1 database: `sentinelx-auth-users`
- KV namespace: `INTEGRATION_CONFIGS`
- Queue producer/consumer: `sentinelx-events`
- Dead-letter queue: `sentinelx-events-dlq`
- Recovery dead-letter queue: `sentinelx-events-dlq-recovery`
- Rate limiter: `LOGIN_RATE_LIMITER`
- Worker secrets: `BOOTSTRAP_SECRET`, `CONFIG_ENCRYPTION_KEY`, and any explicitly required gateway/bridge credentials
- Worker vars: `ALLOWED_ORIGIN`, API base configuration and required webhook URLs

Do not paste secrets into Git, PR comments, logs, screenshots or customer documentation. Secret values are not expected to be returned by metadata APIs.

## D1 migration procedure

1. Confirm the target account and database name/ID in the Cloudflare dashboard.
2. Check the current schema and the `d1_migrations` ledger before applying any SQL. Do not assume a migration has run because a Worker deployment succeeded.
3. **Current connected production database:** the schema for all 13 migration files in `cloudflare-worker/migrations/` was verified, and the matching migration filenames have been recorded in `d1_migrations`. This includes `0008_durable_event_orchestration.sql` and `0009_analyst_feedback.sql`; they must not be replayed.
4. For future releases, apply only pending migrations to the explicitly selected remote database using `npx wrangler d1 migrations apply sentinelx-auth-users --remote --config cloudflare-worker/wrangler.toml`. Review the target database ID and command output before proceeding.
5. Verify Phase 6 columns using `PRAGMA table_info(security_events)`; confirm `detection_status`, `detection_attempts`, `detection_started_at`, and `detection_last_error`.
6. Verify Phase 7 table and indexes using `sqlite_master`; confirm `incident_feedback` and its indexes.
7. Never re-run an `ALTER TABLE ADD COLUMN` statement manually if that column already exists. Keep schema and migration ledger synchronized.
8. Keep a record of migration IDs and application time in the deployment change log.

## Deployment verification

1. Confirm the latest `Deploy SentinelX to Cloudflare Workers` GitHub Actions run is successful.
2. Request `GET /api/health`; expect HTTP 200 and `status: "ok"`. This endpoint intentionally reveals no database or secret details.
3. Open the deployed SentinelX UI and confirm login and authenticated `/api/auth/me`.
4. Confirm the active host collector is enrolled and its heartbeat is fresh.
5. In a controlled test window, ingest one real test event through the collector/queue. Confirm it appears in `security_events` and reaches `detection_status='COMPLETED'`. Confirm Wazuh heartbeat health is refreshed from D1 and does not generate a KV put per poll.
6. Confirm a normal analyst feedback GET/POST works against a valid detection incident and remains tenant-scoped.
7. Generate an incident report and verify the printable A4 document opens and the browser can save it as PDF.
8. Check audit logs for the event ingestion, tool calls, feedback and report generation.
9. Confirm no demo/sample data is mixed into production cases or alerts.

## Rollback

- Use Cloudflare Worker deployment history to roll back to the last known-good Worker version if the new version causes API errors.
- Do not drop Phase 6/7 D1 columns or tables as part of a Worker rollback; additive schema is backward-compatible with the prior Worker.
- If a migration partially applies, inspect the actual schema and continue only with missing statements. Never blindly replay an `ALTER TABLE`.
- Preserve D1 data. For data corruption, use the configured Cloudflare D1 recovery/restore procedure and verify the restore in a separate maintenance window.
- After rollback, re-run health, authentication, event ingestion and collector heartbeat checks.

## Release gate

A release is not complete until code validation, D1 schema verification, Worker deployment, API health, a real event-processing test, tenant-scope checks and report export have all passed. A successful GitHub deploy job alone is not sufficient.
