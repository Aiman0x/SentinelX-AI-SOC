# Phase 3 — Detection, Risk and Correlation

**Branch:** `phase-3/detection-risk-correlation`  
**Status:** Implementation and validation in progress.

## Delivered in this phase branch

### Detection coverage
- Added password-spraying detection: one source IP producing failed logons against at least five distinct accounts within a rolling 10-minute event-time window triggers a high-severity incident; ten or more distinct accounts raises it to critical.
- The password-spraying correlation groups across hosts and usernames by source IP, rather than fragmenting one campaign into separate host/user incidents.
- Added privileged security-group membership detection for Windows event IDs 4728, 4732 and 4756 when the group name identifies a privileged group (Administrators, Domain Admins, Enterprise Admins, Schema Admins, Account Operators, Server Operators, Backup Operators or DNSAdmins).
- Existing generic group membership detection remains for other security-enabled groups.

### Correlation correctness
- Replaced lexicographic comparisons between ISO timestamps and SQLite `datetime()` strings with `julianday()` comparisons in authentication correlation windows. This prevents events older than the intended ten-minute window from being counted merely because the ISO string uses a `T` separator.
- Incident fingerprints now include a UTC day bucket. Repeated detections no longer collapse indefinitely into one historical incident.
- New matching events reopen a previously closed incident, update title/description, preserve the earliest `first_seen` and latest `last_seen`, and retain the highest severity using explicit severity ordering.
- Generic Wazuh alert fingerprints include event type to avoid unrelated alert types on the same host/account/source being merged into one incident.

### Explainable risk score
- Added deterministic `heuristic-v1` risk scoring from severity, rule confidence, correlated event count, distinct telemetry source count and cached threat-intelligence signals.
- Score range: 0–100. It is explicitly marked `isProbability: false`; it is not a calibrated probability of compromise.
- Formula: 70% severity base + 30% detection confidence + up to 12 points for event corroboration + 8 points for multiple sources + 15 points for a high-risk provider signal or 8 for a suspicious signal.
- A provider's "no strong negative signal" result never reduces the score or declares an indicator safe.
- The score, label, model version, factor contributions and threat-intelligence summary are stored in the incident's existing `detection_json`; no schema migration is required.
- `GET /api/incidents` now exposes `rule_key`, `risk_score` and `risk_label`. Case summaries show the heuristic score and explicitly state that it is not a probability.

## Validation to run

- Node unit tests cover risk-score bounds, monotonic corroboration, threat-intelligence adjustments and probability disclaimer.
- Worker validation must also pass existing normalization/public-IP tests, frontend build, Worker dry-run and Wazuh poller checks.
- Before production release, exercise controlled failed-login and password-spray events and confirm the incident grouping, 10-minute window, risk factors and case UI.

## Limitations

- Asset criticality is not yet part of the score because the current production data model does not have a reliable, customer-maintained criticality field. No criticality adjustment is fabricated.
- Risk score is deterministic and explainable but still heuristic; it requires validation against analyst-labelled incidents before being treated as calibrated.
- The password-spray threshold is a starting rule and should be tuned using false-positive measurements.
- Privileged-group matching depends on the group name being present in normalized Windows event fields.
