import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { matchesWindowsTelemetrySource, WINDOWS_ARCHIVE_EVENT_FILTER_SQL } from "./eventFilters.mjs";

test("classifies only Windows telemetry from Wazuh archive as Windows source", () => {
  assert.equal(matchesWindowsTelemetrySource("windows_security", "security_event"), true);
  assert.equal(matchesWindowsTelemetrySource("sysmon", "sysmon_event_1"), true);
  assert.equal(matchesWindowsTelemetrySource("wazuh", "windows_event_4625"), true);
  assert.equal(matchesWindowsTelemetrySource("wazuh", "wazuh_raw_event"), false);
  assert.equal(matchesWindowsTelemetrySource("wazuh", "linux_auth_failed"), false);
});

test("Windows telemetry SQL filter includes Wazuh Windows events but excludes Linux archive events", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE TABLE security_events(org_id TEXT, source TEXT, event_type TEXT, received_at TEXT)");
    const insert = db.prepare("INSERT INTO security_events VALUES(?,?,?,?)");
    insert.run("org1", "windows_security", "windows_security_event", "2026-12-07T19:10:00.000Z");
    insert.run("org1", "sysmon", "sysmon_event_1", "2026-12-07T19:11:00.000Z");
    insert.run("org1", "wazuh", "windows_event_4625", "2026-12-07T19:12:00.000Z");
    insert.run("org1", "wazuh", "windows_event_5379", "2026-12-07T19:13:00.000Z");
    insert.run("org1", "wazuh", "wazuh_raw_event", "2026-12-07T19:14:00.000Z");
    insert.run("org1", "wazuh", "linux_auth_failed", "2026-12-07T19:15:00.000Z");

    const sql = `SELECT event_type FROM security_events WHERE org_id=? AND (?='all' OR (?='windows' AND (lower(source) IN ('windows_security','sysmon') OR (lower(source)='wazuh' AND ${WINDOWS_ARCHIVE_EVENT_FILTER_SQL}))) OR (?='wazuh_windows' AND lower(source)='wazuh' AND ${WINDOWS_ARCHIVE_EVENT_FILTER_SQL}) OR lower(source)=?) ORDER BY received_at DESC`;
    const get = source => db.prepare(sql).all("org1", source, source, source, source).map(row => row.event_type);

    assert.deepEqual(get("windows"), ["windows_event_5379", "windows_event_4625", "sysmon_event_1", "windows_security_event"]);
    assert.deepEqual(get("wazuh_windows"), ["windows_event_5379", "windows_event_4625"]);
    assert.deepEqual(get("wazuh"), ["linux_auth_failed", "wazuh_raw_event", "windows_event_5379", "windows_event_4625"]);
  } finally {
    db.close();
  }
});
