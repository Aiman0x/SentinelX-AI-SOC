export type NormalizedTimestampSource = "event" | "ingest_time";
export function normalizeIpAddress(value: unknown): string | null;
export function normalizeEventTimestamp(
  value: unknown,
  fallbackMs?: number
): { iso: string; source: NormalizedTimestampSource };
export function isPublicIpAddress(value: unknown): boolean;
