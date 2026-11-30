export type IndicatorType = "ip" | "domain" | "url" | "hash";
export function validateIndicator(input: Record<string, unknown>): { type: IndicatorType; value: string };
