export function evaluateDetections(truths: Array<{ scenarioId: string; malicious: boolean }>, predictions: Array<{ scenarioId: string; detected: boolean }>): {
  truePositive: number; falsePositive: number; trueNegative: number; falseNegative: number;
  precision: number | null; recall: number | null; f1: number | null; falsePositiveRate: number | null; accuracy: number | null;
  scenarioCount: number; unmatchedPredictions: string[]; metricNote: string;
};
export function evaluateEvidenceCoverage(expectedEvidence: string[], observedEvidence: Array<{ type: string; verified?: boolean; integrityChecked?: boolean; integrityValid?: boolean }>): {
  expectedCount: number; observedCount: number; coveredCount: number; corroboratedCount: number; coverage: number | null;
  corroborationCoverage: number | null; integrityChecks: number; integrityPassRate: number | null; missingEvidence: string[];
};
export function evaluateInvestigationLatency(startedAt: string, completedAt: string): { valid: boolean; durationMs: number | null; durationSeconds: number | null };
