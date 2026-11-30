export function eventRetryDelay(attempts) {
  const deliveryAttempt = Number.isFinite(Number(attempts)) ? Math.max(1, Math.floor(Number(attempts))) : 1;
  return Math.min(300, 30 * deliveryAttempt);
}

export function stableTriageCaseId(recordId) {
  const stableId = String(recordId ?? "").replace(/[^a-z0-9]/gi, "").slice(0, 12).toUpperCase();
  if (!stableId) throw new Error("A source record ID is required for an idempotent triage case.");
  return "SX-AUTO-" + stableId;
}

export function isExpiredLease(status, updatedAt, now = Date.now(), leaseMs = 5 * 60_000) {
  if (status !== "PROCESSING") return false;
  const timestamp = Date.parse(String(updatedAt ?? ""));
  return Number.isFinite(timestamp) && timestamp <= now - leaseMs;
}

export function canRetryTriage(status, attempts, maxAttempts = 3) {
  const count = Number.isFinite(Number(attempts)) ? Number(attempts) : maxAttempts;
  return count < maxAttempts && (status === "FAILED" || status === "PROCESSING");
}
