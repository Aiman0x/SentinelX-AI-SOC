# Phase 2 — Threat Intelligence and Indicator Enrichment

**Branch:** `phase-2/threat-intelligence-enrichment`  
**Status:** Code and UI deployed to production Worker version 110. Automatic external lookups remain disabled until a workspace owner/admin adds a provider key and explicitly authorizes sharing.

## Delivered in this phase branch

- Workspace-scoped VirusTotal and AbuseIPDB settings, managed only by workspace owners/admins.
- Provider API keys encrypted with AES-GCM in the existing KV integration namespace and bound to the workspace-specific key as additional authenticated data.
- Explicit `allowExternalLookups` consent. Saving a provider key does not enable external sharing until an owner/admin checks the authorization control.
- Provider test endpoint uses only the public test IP `8.8.8.8`.
- Scheduled enrichment reads recent normalized security events, extracts source/destination IPs and filters to globally routable public addresses.
- Private, loopback, link-local, carrier-grade NAT, multicast, documentation, benchmark and selected special-use IPv4/IPv6 ranges are excluded.
- Provider requests use fixed HTTPS endpoints, API keys in headers, manual redirect handling, bounded response sizes and an 8-second timeout.
- Results are reduced to selected fields: country, ASN, network owner/ISP, network, reputation, abuse confidence, report counts, usage type and provider timestamps. Raw provider payloads and API keys are not persisted in the enrichment record.
- Results are stored in the existing tenant-scoped `soc_records` table as `threat_intel_enrichment`, with a per-indicator cache, lease/claim state, retry state and 24-hour successful cache TTL.
- Processing is capped at three distinct public IP indicators per workspace per minute and 400 indicator attempts per rolling 24 hours. Partial provider failures retry after 10 minutes; successful provider results are not treated as proof of malicious activity.
- Every external lookup is preceded by an automation audit record. If the audit record cannot be written, the provider request is not made.
- Recent enrichment records are exposed through an authenticated workspace-scoped API and displayed in Settings.
- On-demand AI investigations for detection incidents now receive matching, unexpired cached enrichment records in their case context. The investigator is instructed to identify the provider/time and not confuse network ownership or country with attacker identity.

## Data handling and privacy rules

1. Only literal IP addresses that pass normalization and conservative global-routability checks are eligible.
2. Customer IP indicators are sent to a third party only after the workspace owner/admin explicitly enables external lookups.
3. No private or internal IP, API key, full event payload, username or hostname is sent to VirusTotal/AbuseIPDB by this enrichment worker.
4. The lookup uses the IP value only; associated host and event context remains inside SentinelX.
5. API keys are encrypted in KV, never returned by GET endpoints, never included in audit details, and never added to LLM prompts.
6. Provider results preserve per-provider status, timestamp and provenance. A missing result, rate limit or provider error is not interpreted as a clean verdict.
7. Geo/network ownership is approximate network attribution, not an individual's physical location or identity.
8. Provider reputation is a signal to correlate with local telemetry; it does not independently prove compromise.

## API contract

- `GET /api/threat-intel/config`: masked provider configuration state and admin capability.
- `POST /api/threat-intel/config`: owner/admin-only key update, key revocation and external-lookup consent.
- `POST /api/threat-intel/test`: owner/admin-only connection test against `8.8.8.8`.
- `GET /api/threat-intel/enrichments?limit=25`: tenant-scoped recent cached enrichment records.
- Scheduled execution is attached to the existing one-minute Worker cron and is disabled unless an authorized workspace configuration exists.

## Known limits

- This first enrichment release covers public IP indicators. Domain, URL, file-hash, DNS history and certificate enrichment remain future work.
- VirusTotal and AbuseIPDB keys are optional and must be configured by the workspace owner/admin. No API key is created or assumed by SentinelX.
- The service uses a conservative three-indicator/minute cap; larger workspaces will need a configurable quota and fair scheduler.
- The cache and claim lease use the existing `soc_records` table; a dedicated typed indicator/cache/job schema may be warranted when the data model matures.
- No external lookups are performed when the explicit authorization flag is false.
