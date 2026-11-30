import test from "node:test";
import assert from "node:assert/strict";
import { canRetryTriage, eventRetryDelay, isExpiredLease, stableTriageCaseId } from "./orchestration.mjs";

test("event retries use bounded exponential-independent delivery backoff", () => {
  assert.equal(eventRetryDelay(0), 30);
  assert.equal(eventRetryDelay(1), 30);
  assert.equal(eventRetryDelay(3), 90);
  assert.equal(eventRetryDelay(99), 300);
});

test("automatic triage case IDs are deterministic and safe", () => {
  assert.equal(stableTriageCaseId("record-1234-abcd"), "SX-AUTO-RECORD1234AB");
  assert.equal(stableTriageCaseId("record-1234-abcd"), stableTriageCaseId("record-1234-abcd"));
  assert.throws(() => stableTriageCaseId(""), /record ID is required/i);
});

test("only stale processing leases are reclaimable", () => {
  const now = Date.parse("2026-11-30T12:00:00Z");
  assert.equal(isExpiredLease("PROCESSING", "2026-11-30T11:54:59Z", now), true);
  assert.equal(isExpiredLease("PROCESSING", "2026-11-30T11:55:01Z", now), false);
  assert.equal(isExpiredLease("COMPLETED", "2026-11-30T11:00:00Z", now), false);
  assert.equal(isExpiredLease("PROCESSING", "invalid", now), false);
});

test("triage retry budget is finite and terminal after the configured attempts", () => {
  assert.equal(canRetryTriage("FAILED", 1), true);
  assert.equal(canRetryTriage("PROCESSING", 2), true);
  assert.equal(canRetryTriage("FAILED", 3), false);
  assert.equal(canRetryTriage("COMPLETED", 1), false);
});
