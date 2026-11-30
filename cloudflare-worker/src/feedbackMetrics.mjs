export const FEEDBACK_DISPOSITIONS = Object.freeze(["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_EXPECTED", "NEEDS_MORE_DATA"]);

export function normalizeFeedbackDisposition(value) {
  const normalized = String(value ?? "").trim().toUpperCase();
  return FEEDBACK_DISPOSITIONS.includes(normalized) ? normalized : null;
}

export function buildRuleFeedbackMetric(row) {
  const truePositive = Number(row?.true_positive ?? 0) || 0;
  const falsePositive = Number(row?.false_positive ?? 0) || 0;
  const reviewed = truePositive + falsePositive;
  const falsePositiveRate = reviewed ? falsePositive / reviewed : null;
  return {
    ...row,
    true_positive: truePositive,
    false_positive: falsePositive,
    reviewed_incidents: reviewed,
    false_positive_rate: falsePositiveRate,
    precision_estimate: reviewed ? truePositive / reviewed : null,
    review_recommended: reviewed >= 5 && falsePositiveRate !== null && falsePositiveRate >= 0.3,
    metric_note: "Based on analyst-labelled incidents only; conflicting labels are excluded from TP/FP rates. Not a model probability."
  };
}
