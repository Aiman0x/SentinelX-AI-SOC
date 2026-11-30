# Phase 12 — SOC Testing and Evaluation

## Offline regression scenario matrix

The repository now includes a synthetic, non-production scenario matrix for:
- Brute-force authentication attempts
- Failed authentication followed by successful authentication
- Password spraying across multiple accounts
- Suspicious PowerShell execution
- Privilege escalation / privileged group changes
- Malicious public-IP reputation with related telemetry
- Benign approved administrative activity (false-positive control)
- Known malicious activity with missing telemetry

The fixtures are stored under `cloudflare-worker/test-fixtures` and are never seeded into customer or production D1 databases.

## Evaluation metrics

The reusable evaluation module calculates:
- Confusion matrix: TP, FP, TN, FN
- Precision, recall, F1, accuracy and false-positive rate
- Expected evidence coverage
- Corroborated evidence coverage
- Evidence integrity pass rate
- Investigation duration

Metrics are null where a denominator is unavailable; the harness does not report misleading 0% or 100% values for empty classes. Predictions outside the labelled scenario set are counted as false positives. Metric output is explicitly labelled as offline scenario evidence, not a production guarantee or model probability.

## Regression coverage

Existing tests cover event normalization, password-spray detection helpers, chronological authentication progression, reversed event chronology, unverified source-event context, connector validation, retry/idempotency, feedback metrics, report HTML escaping and security headers.

## Production acceptance gate

A synthetic CI pass does not substitute for controlled real-world SOC validation. Before production release, run an isolated authorized exercise against a test collector or dedicated lab tenant, validate the actual source telemetry and detection outcomes, record analyst labels, and measure false positives and evidence completeness. Do not inject synthetic records into the customer's live incident database.

Required release measurements:
- Detection precision/recall and false-positive rate
- Evidence completeness and source corroboration
- Enrichment coverage and provider failure rate
- Root-cause assessment accuracy
- Investigation latency and retry recovery
- Report completeness and evidence hash verification
- Tenant-isolation and authorization tests

## Limitations

This phase provides the offline evaluation harness and scenario fixtures. It does not claim that all eight attack scenarios have been executed against the live Azure Wazuh VM or that production accuracy has been measured. That requires a controlled test window and a separately isolated lab target.
