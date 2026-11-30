# Phase 8 — Professional SOC Reporting

## Report contents

Incident reports now combine tenant-scoped incident context with linked event records, evidence integrity checks, candidate ATT&CK mappings and the latest saved autonomous-agent investigation for the same incident.

The report includes:
- Executive summary and incident metadata
- Severity, heuristic rule confidence, risk score and risk classification
- Host, account, source IP and incident time bounds
- Chronological event timeline
- Saved agent conclusion, qualified root-cause assessment, attack progression and corroboration markers when an investigation exists
- Evidence register with SHA-256 verification results
- Candidate MITRE ATT&CK mappings
- Evidence gaps, limitations and defensive next steps
- Explicit statement that no response/remediation action was executed

## PDF export

The Worker generates a sanitized, print-ready A4 HTML report and stores it with the audit-backed report record. The incident detail view can open this document in a separate browser tab. Analysts can use the browser's **Print → Save as PDF** workflow to export a PDF.

This is a client-side print-to-PDF workflow, not a server-side binary PDF renderer. It avoids adding a heavy PDF runtime to the Cloudflare Worker and keeps the HTML report usable as a standalone document.

## Security and evidence handling

- All user/event-controlled text is HTML-escaped before insertion into the printable document.
- The report is assembled only from records scoped to the authenticated organization.
- Agent-originated event rows retain explicit corroborated/unverified labels.
- SHA-256 checks are recomputed against stored evidence payloads at report generation time.
- The report does not claim attacker identity, compromise, or containment unless independently supported by available evidence.
- Report creation is persisted to the SOC record store and audit log.

## Validation

Node tests verify A4 print markup, event/evidence inclusion and HTML escaping. CI also runs frontend typecheck/build and Cloudflare Worker bundle validation.
