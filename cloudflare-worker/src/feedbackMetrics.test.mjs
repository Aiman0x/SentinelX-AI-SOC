import test from "node:test";
import assert from "node:assert/strict";
import { buildRuleFeedbackMetric, normalizeFeedbackDisposition } from "./feedbackMetrics.mjs";

test("normalizes only supported analyst dispositions", () => {
  assert.equal(normalizeFeedbackDisposition("true_positive"), "TRUE_POSITIVE");
  assert.equal(normalizeFeedbackDisposition(" FALSE_POSITIVE "), "FALSE_POSITIVE");
  assert.equal(normalizeFeedbackDisposition("malicious"), null);
  assert.equal(normalizeFeedbackDisposition(null), null);
});

test("computes transparent rule quality metrics from unconflicted labels", () => {
  const metric = buildRuleFeedbackMetric({ true_positive: 6, false_positive: 4, conflicting: 2, labeled_incidents: 12 });
  assert.equal(metric.reviewed_incidents, 10);
  assert.equal(metric.false_positive_rate, 0.4);
  assert.equal(metric.precision_estimate, 0.6);
  assert.equal(metric.review_recommended, true);
  assert.match(metric.metric_note, /not a model probability/i);
});

test("does not recommend tuning without a sufficient labelled sample", () => {
  const metric = buildRuleFeedbackMetric({ true_positive: 3, false_positive: 1 });
  assert.equal(metric.review_recommended, false);
  assert.equal(metric.false_positive_rate, 0.25);
  assert.equal(buildRuleFeedbackMetric({}).false_positive_rate, null);
});
