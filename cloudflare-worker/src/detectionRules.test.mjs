import test from "node:test";
import assert from "node:assert/strict";
import { authenticationWindowBounds, isAuthenticationFailureEvent, isAuthenticationSuccessEvent, isPrivilegedGroupName, passwordSprayFinding } from "./detectionRules.mjs";

test("password spray threshold and severity are explicit", () => {
  assert.equal(passwordSprayFinding(4), null);
  assert.deepEqual(passwordSprayFinding(5), { distinctAccountCount: 5, severity: "high", confidence: 88 });
  assert.deepEqual(passwordSprayFinding(9), { distinctAccountCount: 9, severity: "high", confidence: 88 });
  assert.deepEqual(passwordSprayFinding(10), { distinctAccountCount: 10, severity: "critical", confidence: 94 });
});

test("privileged group names are matched without broad generic admin words", () => {
  assert.equal(isPrivilegedGroupName("Domain Admins"), true);
  assert.equal(isPrivilegedGroupName("BUILTIN\\Administrators"), true);
  assert.equal(isPrivilegedGroupName("DNSAdmins"), true);
  assert.equal(isPrivilegedGroupName("Remote Desktop Users"), false);
  assert.equal(isPrivilegedGroupName("Administrator"), false);
});

test("Windows event IDs classify failed and successful logons even when messages are generic", () => {
  assert.equal(isAuthenticationFailureEvent("windows_event_4625", "", "4625"), true);
  assert.equal(isAuthenticationFailureEvent("windows_event_4624", "An account logged on", "4624"), false);
  assert.equal(isAuthenticationFailureEvent("windows_event_4624", "An account failed to log on", "4624"), false);
  assert.equal(isAuthenticationSuccessEvent("windows_event_4624", "", "4624"), true);
  assert.equal(isAuthenticationSuccessEvent("windows_event_4625", "An account failed to log on", "4625"), false);
  assert.equal(isAuthenticationSuccessEvent("windows_event_4625", "An account successfully logged on", "4625"), false);
  assert.equal(isAuthenticationFailureEvent("Authentication failure", "", null), true);
});

test("authentication correlation windows use canonical UTC ISO bounds", () => {
  assert.deepEqual(authenticationWindowBounds("2026-12-07T19:20:00.000Z"), {
    start: "2026-12-07T19:10:00.000Z",
    end: "2026-12-07T19:20:00.000Z"
  });
  assert.equal(authenticationWindowBounds("not-a-date"), null);
});
