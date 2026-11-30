import test from "node:test";
import assert from "node:assert/strict";
import { isPublicIpAddress, normalizeEventTimestamp, normalizeIpAddress } from "./normalization.mjs";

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
  assert.equal(normalizeEventTimestamp(1796022000).iso, "2026-11-30T07:00:00.000Z");
  assert.equal(normalizeEventTimestamp(1796022000000).iso, "2026-11-30T07:00:00.000Z");
  assert.equal(normalizeEventTimestamp("1796022000").iso, "2026-11-30T07:00:00.000Z");
});

test("marks ingestion-time fallback and rejects invalid timestamps", () => {
  assert.deepEqual(normalizeEventTimestamp(undefined, 1796022000000), {
    iso: "2026-11-30T07:00:00.000Z",
    source: "ingest_time"
  });
  assert.equal(normalizeEventTimestamp("2026-11-30T07:00:00Z").source, "event");
  assert.throws(() => normalizeEventTimestamp("not-a-timestamp"), /valid date\/time/);
});

test("only marks globally routable IP addresses as public", () => {
  assert.equal(isPublicIpAddress("8.8.8.8"), true);
  assert.equal(isPublicIpAddress("1.1.1.1"), true);
  assert.equal(isPublicIpAddress("192.168.1.1"), false);
  assert.equal(isPublicIpAddress("10.0.0.1"), false);
  assert.equal(isPublicIpAddress("100.64.0.1"), false);
  assert.equal(isPublicIpAddress("203.0.113.7"), false);
  assert.equal(isPublicIpAddress("192.31.196.1"), false);
  assert.equal(isPublicIpAddress("224.0.0.1"), false);
  assert.equal(isPublicIpAddress("2001:4860:4860::8888"), true);
  assert.equal(isPublicIpAddress("fc00::1"), false);
  assert.equal(isPublicIpAddress("fe80::1"), false);
  assert.equal(isPublicIpAddress("2001:db8::1"), false);
  assert.equal(isPublicIpAddress("2000::1"), false);
  assert.equal(isPublicIpAddress("2001:20::1"), false);
  assert.equal(isPublicIpAddress("2001:0::1"), false);
  assert.equal(isPublicIpAddress("2002:0808:0808::1"), false);
  assert.equal(isPublicIpAddress("2606:4700:4700::1111"), true);
  assert.equal(isPublicIpAddress("::ffff:8.8.8.8"), true);
  assert.equal(isPublicIpAddress("not-an-ip"), false);
});
