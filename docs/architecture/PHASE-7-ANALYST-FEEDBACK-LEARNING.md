# Phase 7 — Analyst Feedback and Adaptive Intelligence

## Current implementation

Phase 7 introduces a validated feedback loop without pretending the system has trained a new model.

- Analysts can label live detection incidents as true positive, false positive, benign/expected, or needs more data.
- Each analyst has one updatable disposition per incident. Notes are bounded to 2,000 characters.
- Feedback is tenant-scoped, tied to the authenticated user, and written to the audit log.
- Rule-quality summaries group feedback by incident so repeated analyst submissions do not inflate the sample count.
- Conflicting true-positive and false-positive labels are surfaced separately and excluded from the TP/FP rate.
- A rule is flagged for human review only after at least five unconflicted TP/FP-labelled incidents and a false-positive rate of at least 30%.
- Incident detail shows recent analyst labels and the associated rule's measured feedback statistics.

## Metrics semantics

The displayed false-positive rate is:

`FP / (TP + FP)`

The displayed precision estimate is:

`TP / (TP + FP)`

These are empirical estimates from analyst-labelled incidents, not model probabilities or guarantees of detection performance. Benign/expected and needs-more-data labels are tracked but excluded from TP/FP calculations. Conflicting labels are reported separately.

## Safety and learning boundaries

- No detection rule is automatically disabled, rewritten, or reweighted from a small feedback sample.
- The feedback store is a labelled dataset foundation for later evaluation and task-specific ML.
- Any future anomaly model must be trained/evaluated on validated tenant-authorized data, with versioning, holdout testing, drift monitoring and rollback.
- No custom LLM training is introduced.
- Analyst notes and feedback remain tenant-scoped; no cross-tenant dataset pooling is performed.

## Migration and validation

Apply `0009_analyst_feedback.sql` after the Phase 6 migration. Run the repository CI suite before deployment.
