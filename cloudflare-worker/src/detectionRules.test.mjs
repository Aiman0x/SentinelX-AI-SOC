import test from "node:test";
import assert from "node:assert/strict";
import { isPrivilegedGroupName, passwordSprayFinding } from "./detectionRules.mjs";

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
