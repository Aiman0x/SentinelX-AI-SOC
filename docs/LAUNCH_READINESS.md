# SentinelX Launch Readiness

## Product status

SentinelX has completed the code roadmap through Phase 12's offline evaluation harness. The Phase 13 packaging and customer-onboarding documentation is being prepared here. A production deployment still requires live validation against the connected Cloudflare environment.

## Completed code deliverables

- Multi-tenant gateway and tenant-scoped D1 data model
- Normalized live event ingestion and queue processing
- Threat-intelligence enrichment and private-indicator protections
- Detection, risk and correlation foundations
- Code-first autonomous investigation engine with read-only tool selection and evidence verification
- Event timeline, attack progression and qualified root-cause assessment
- Durable event processing leases, bounded retries and dead-letter handling
- Analyst feedback dataset and transparent rule-quality metrics
- Print-ready A4 incident reports with browser PDF export
- SOC console agent activity and threat-intelligence workspace
- Connector registry and approval-gated response boundary
- Security headers and generic API error handling
- Offline synthetic evaluation fixtures and metric harness

## Required before public/commercial launch

- [ ] Apply and verify all pending D1 migrations in production.
- [ ] Confirm latest Worker + asset deployment and live health endpoint.
- [ ] Verify real event ingestion and queue transition to COMPLETED.
- [ ] Verify analyst feedback GET/POST and audit trail in production.
- [ ] Verify PDF report generation and print-to-PDF in production.
- [ ] Execute a controlled attack simulation in an isolated lab tenant.
- [ ] Measure precision, recall, false-positive rate, evidence coverage and investigation latency on labelled scenarios.
- [ ] Test tenant isolation with at least two independent workspaces.
- [ ] Test backup/restore and rollback procedures.
- [ ] Review Cloudflare secret bindings, API token scopes, CORS origins, session settings and retention policy.
- [ ] Complete privacy notice, terms, data-processing agreement and third-party provider disclosure.
- [ ] Define support process, incident response contact, SLA and release/update policy.
- [ ] Decide licensing, packaging, billing and usage limits; do not advertise pricing until approved.
- [ ] Run a limited pilot with customer-owned telemetry and documented consent.

## Commercial status

This repository does not implement billing, licensing enforcement, contractual SLAs or a staffed support operation. Do not represent SentinelX as commercially production-ready until the checklist above is completed and reviewed.

## Known limitations to disclose

- GeoIP and ASN information are approximate network metadata and do not identify a person.
- Root-cause and attack-chain conclusions depend on available, corroborated telemetry.
- PDF export uses browser Print → Save as PDF from a print-ready HTML report; it is not a server-side binary PDF service.
- Feedback metrics are based on analyst labels and are not model probabilities.
- The evaluation suite is synthetic/offline; it does not claim live attack execution on the production Wazuh host.
- Automated containment/remediation is not enabled by the autonomous agent.
