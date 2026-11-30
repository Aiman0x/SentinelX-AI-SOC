import test from "node:test";
import assert from "node:assert/strict";
import { applySecurityHeaders } from "./securityHeaders.mjs";

test("adds defensive browser headers to API responses", async () => {
  const response = applySecurityHeaders(new Response(JSON.stringify({ ok: true }), {
    status: 200, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "https://example.com" }
  }));
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.equal(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
  assert.match(response.headers.get("Content-Security-Policy") || "", /default-src 'none'/);
  assert.equal(response.headers.get("Access-Control-Allow-Origin"), "https://example.com");
  assert.deepEqual(await response.json(), { ok: true });
});

test("preserves explicit route security headers and response status", () => {
  const response = applySecurityHeaders(new Response(null, { status: 401, headers: { "X-Frame-Options": "SAMEORIGIN" } }));
  assert.equal(response.status, 401);
  assert.equal(response.headers.get("X-Frame-Options"), "SAMEORIGIN");
  assert.equal(response.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
});
