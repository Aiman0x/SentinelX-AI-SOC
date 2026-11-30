export function evaluateDetections(truths, predictions) {
  const actual = new Map();
  for (const item of Array.isArray(truths) ? truths : []) {
    if (!item?.scenarioId || actual.has(String(item.scenarioId))) throw new Error("Ground-truth scenario IDs must be present and unique.");
    actual.set(String(item.scenarioId), item.malicious === true);
  }
  const predicted = new Map();
  for (const item of Array.isArray(predictions) ? predictions : []) {
    const id = String(item?.scenarioId ?? "");
    if (!id) throw new Error("Prediction scenario ID is required.");
    predicted.set(id, predicted.get(id) === true || item.detected === true);
  }
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const [id, malicious] of actual) {
    const detected = predicted.get(id) === true;
    if (malicious && detected) tp++;
    else if (malicious) fn++;
    else if (detected) fp++;
    else tn++;
  }
  const unmatchedPredictions = [...predicted.keys()].filter(id => !actual.has(id));
  fp += unmatchedPredictions.length;
  const precision = tp + fp ? tp / (tp + fp) : null;
  const recall = tp + fn ? tp / (tp + fn) : null;
  const falsePositiveRate = fp + tn ? fp / (fp + tn) : null;
  const f1 = precision !== null && recall !== null && precision + recall ? 2 * precision * recall / (precision + recall) : null;
  const total = tp + fp + tn + fn;
  return {
    truePositive: tp, falsePositive: fp, trueNegative: tn, falseNegative: fn,
    precision, recall, f1, falsePositiveRate,
    accuracy: total ? (tp + tn) / total : null,
    scenarioCount: actual.size, unmatchedPredictions,
    metricNote: "Offline labelled-scenario metrics only. They are not a production guarantee or model probability."
  };
}

export function evaluateEvidenceCoverage(expectedEvidence, observedEvidence) {
  const expected = [...new Set((Array.isArray(expectedEvidence) ? expectedEvidence : []).map(String).filter(Boolean))];
  const observed = Array.isArray(observedEvidence) ? observedEvidence : [];
  const seen = new Set(observed.map(item => String(item?.type ?? "")).filter(Boolean));
  const verified = new Set(observed.filter(item => item?.verified === true).map(item => String(item.type ?? "")).filter(Boolean));
  const covered = expected.filter(type => seen.has(type));
  const corroborated = expected.filter(type => verified.has(type));
  const integrityChecks = observed.filter(item => item?.integrityChecked === true);
  const integrityPassed = integrityChecks.filter(item => item?.integrityValid === true);
  return {
    expectedCount: expected.length,
    observedCount: observed.length,
    coveredCount: covered.length,
    corroboratedCount: corroborated.length,
    coverage: expected.length ? covered.length / expected.length : null,
    corroborationCoverage: expected.length ? corroborated.length / expected.length : null,
    integrityChecks: integrityChecks.length,
    integrityPassRate: integrityChecks.length ? integrityPassed.length / integrityChecks.length : null,
    missingEvidence: expected.filter(type => !seen.has(type))
  };
}

export function evaluateInvestigationLatency(startedAt, completedAt) {
  const start = Date.parse(String(startedAt ?? ""));
  const end = Date.parse(String(completedAt ?? ""));
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return { valid: false, durationMs: null, durationSeconds: null };
  const durationMs = end - start;
  return { valid: true, durationMs, durationSeconds: durationMs / 1000 };
}
