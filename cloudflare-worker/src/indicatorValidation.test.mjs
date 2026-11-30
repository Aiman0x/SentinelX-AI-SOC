import test from "node:test";
import assert from "node:assert/strict";
import { validateIndicator } from "./indicatorValidation.mjs";

test("accepts and normalizes public IPv4 and IPv6 indicators", () => {
  assert.deepEqual(validateIndicator({ type: "ip", indicator: "8.8.8.8" }), { type: "ip", value: "8.8.8.8" });
  assert.deepEqual(validateIndicator({ type: "ip", indicator: "2606:4700:4700::1111" }), { type: "ip", value: "2606:4700:4700::1111" });
});

test("blocks private, loopback, link-local, reserved and malformed IPs", () => {
  for (const indicator of ["10.0.0.1", "127.0.0.1", "192.168.1.2", "169.254.1.1", "fc00::1", "::1", "192.0.2.1", "::::"]) {
    assert.throws(() => validateIndicator({ type: "ip", indicator }), /public IP|valid IP/i, indicator);
  }
});

test("accepts public domains and blocks local or reserved hostnames", () => {
  assert.deepEqual(validateIndicator({ type: "domain", indicator: "Example.COM" }), { type: "domain", value: "example.com" });
  for (const indicator of ["localhost", "router.local", "host.internal", "dev.test", "demo.example"]) {
    assert.throws(() => validateIndicator({ type: "domain", indicator }), /valid domain|Local and reserved/i, indicator);
  }
});

test("accepts public HTTP URLs and rejects unsafe protocols, credentials and private destinations", () => {
  assert.equal(validateIndicator({ type: "url", indicator: "https://example.com/path" }).value, "https://example.com/path");
  for (const indicator of ["file:///etc/passwd", "https://user:pass@example.com/", "http://127.0.0.1/admin", "https://192.168.1.5/", "http://localhost/", "http://printer.local/"]) {
    assert.throws(() => validateIndicator({ type: "url", indicator }), /Only HTTP|private|Local and reserved/i, indicator);
  }
});

test("accepts only standard file hash lengths", () => {
  assert.equal(validateIndicator({ type: "hash", indicator: "a".repeat(32) }).value.length, 32);
  assert.equal(validateIndicator({ type: "hash", indicator: "a".repeat(64) }).value.length, 64);
  assert.throws(() => validateIndicator({ type: "hash", indicator: "not-a-hash" }), /valid MD5/);
});
