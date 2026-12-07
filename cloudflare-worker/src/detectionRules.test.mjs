import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { AUTH_FAILURE_EVENT_FILTER_SQL, AUTH_SUCCESS_EVENT_FILTER_SQL, authenticationWindowBounds, isAuthenticationFailureEvent, isAuthenticationSuccessEvent, isPrivilegedGroupName, passwordSprayFinding } from "./detectionRules.mjs";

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

test("authentication SQL correlates Windows 4625 and 4624 IDs and uses the composite index", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`CREATE TABLE security_events(
      org_id TEXT, host TEXT, source_ip TEXT, username TEXT,
      observed_at TEXT, event_type TEXT, message TEXT, normalized_json TEXT
    )`);
    db.exec("CREATE INDEX idx_security_events_auth_correlation ON security_events(org_id,host,source_ip,username,observed_at)");
    const insert = db.prepare("INSERT INTO security_events VALUES(?,?,?,?,?,?,?,?)");
    for (let i = 0; i < 5; i++) {
      insert.run("org1", "WIN01", "203.0.113.9", "alice", `2026-12-07T19:0${i}:00.000Z`,
        "windows_event_4625", "An account failed to log on", JSON.stringify({ eventData: { EventID: "4625" } }));
    }
    insert.run("org1", "WIN01", "203.0.113.9", "alice", "2026-12-07T19:05:00.000Z",
      "windows_event_4624", "An account was successfully logged on", JSON.stringify({ eventData: { EventID: "4624" } }));

    const window = authenticationWindowBounds("2026-12-07T19:05:45.000Z");
    const params = ["org1", "WIN01", "203.0.113.9", "alice", window.start, window.end];
    const failureQuery = db.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=? AND ${AUTH_FAILURE_EVENT_FILTER_SQL}`);
    const successQuery = db.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=? AND ${AUTH_SUCCESS_EVENT_FILTER_SQL}`);
    assert.equal(failureQuery.get(...params).n, 5);
    assert.equal(successQuery.get(...params).n, 1);

    insert.run("org1", "WIN01", "203.0.113.9", "alice", "2026-12-07T19:05:30.000Z",
      "windows_event_4624", "An account failed to log on", JSON.stringify({ eventData: { EventID: "4624" } }));
    insert.run("org1", "WIN01", "203.0.113.9", "alice", "2026-12-07T19:05:45.000Z",
      "windows_auth_event", "An account successfully logged on", JSON.stringify({ eventData: { EventID: "4625" } }));
    assert.equal(failureQuery.get(...params).n, 6);
    assert.equal(successQuery.get(...params).n, 2);

    const plan = db.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=?").all(...params);
    assert.ok(plan.some(row => String(row.detail).includes("idx_security_events_auth_correlation")));
  } finally {
    db.close();
  }
});
