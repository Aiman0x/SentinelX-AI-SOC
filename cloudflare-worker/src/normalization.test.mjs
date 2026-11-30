import test from "node:test";
import assert from "node:assert/strict";
import { normalizeEventTimestamp, normalizeIpAddress } from "./normalization.mjs";

test("normalizes IPv4 and rejects malformed values", () => {
  assert.equal(normalizeIpAddress("192.168.001.010"), "192.168.1.10");
  assert.equal(normalizeIpAddress("203.0.113.7"), "203.0.113.7");
  assert.equal(normalizeIpAddress("256.1.1.1"), null);
  assert.equal(normalizeIpAddress("192.0.2.1:443"), null);
  assert.equal(normalizeIpAddress("host.example.com"), null);
  assert.equal(normalizeIpAddress("-"), null);
});

test("normalizes IPv6 using canonical compressed form", () => {
  assert.equal(normalizeIpAddress("2001:0db8:0000:0000:0000:ff00:0042:8329"), "2001:db8::ff00:42:8329");
  assert.equal(normalizeIpAddress("2001:db8::1"), "2001:db8::1");
  assert.equal(normalizeIpAddress("::"), "::");
  assert.equal(normalizeIpAddress("[2001:db8::1]"), "2001:db8::1");
  assert.equal(normalizeIpAddress("::ffff:192.0.2.128"), "::ffff:c000:280");
  assert.equal(normalizeIpAddress("2001::db8::1"), null);
  assert.equal(normalizeIpAddress("fe80::1%eth0"), null);
});

test("accepts ISO, Unix seconds and Unix milliseconds", () => {
  assert.equal(normalizeEventTimestamp("2026-11-30T07:00:00.000Z").iso, "2026-11-30T07:00:00.000Z");
  assert.equal(normalizeEventTimestamp(1796022000).iso, "2026-12-01T07:00:00.000Z");
  assert.equal(normalizeEventTimestamp(1796022000000).iso, "2026-12-01T07:00:00.000Z");
  assert.equal(normalizeEventTimestamp("1796022000").iso, "2026-12-01T07:00:00.000Z");
});

test("marks ingestion-time fallback and rejects invalid timestamps", () => {
  assert.deepEqual(normalizeEventTimestamp(undefined, 1796022000000), {
    iso: "2026-12-01T07:00:00.000Z",
    source: "ingest_time"
  });
  assert.equal(normalizeEventTimestamp("2026-11-30T07:00:00Z").source, "event");
  assert.throws(() => normalizeEventTimestamp("not-a-timestamp"), /valid date\/time/);
});
