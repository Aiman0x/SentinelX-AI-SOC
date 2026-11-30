export const FEEDBACK_DISPOSITIONS: readonly string[];
export function normalizeFeedbackDisposition(value: unknown): string | null;
export function buildRuleFeedbackMetric(row: Record<string, unknown>): Record<string, unknown>;
