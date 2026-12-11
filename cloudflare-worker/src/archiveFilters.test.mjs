import test from "node:test";
import assert from "node:assert/strict";
import { shouldIngestWazuhArchiveEvent } from "./archiveFilters.mjs";

test("keeps Wazuh alert documents and non-Wazuh archive sources unchanged", () => {
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_INDEXER_ALERT", severity: "high" }), true);
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WINDOWS_COLLECTOR", eventType: "windows_event_4625" }), true);
});

test("keeps Windows authentication, account, privilege and audit events", () => {
  for (const eventCode of ["4624", "4625", "4672", "4697", "4720", "4728", "4732", "4756", "1102", "4104", "5379", "4798"]) {
    assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "windows_event_" + eventCode, eventData: { EventID: eventCode, channel: "Security" } }), true, eventCode);
  }
});

test("keeps Sysmon security telemetry but drops unrelated Windows archive noise", () => {
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "windows_event_1", eventData: { EventID: "1", channel: "Microsoft-Windows-Sysmon/Operational" } }), true);
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "windows_event_7036", eventData: { EventID: "7036", channel: "System" }, message: "Service entered running state" }), false);
});

test("keeps Linux authentication and audit events but drops routine systemd noise", () => {
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "wazuh_raw_event", message: "sshd: Failed password for invalid user admin from 203.0.113.5" }), true);
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "wazuh_raw_event", message: "sudo: user : TTY=pts/0 ; COMMAND=/usr/bin/id" }), true);
  assert.equal(shouldIngestWazuhArchiveEvent({ dataOrigin: "WAZUH_ARCHIVE", eventType: "wazuh_raw_event", message: "Systemd: Service exited due to a failure." }), false);
});

test("does not filter malformed or legacy events without the archive marker", () => {
  assert.equal(shouldIngestWazuhArchiveEvent(null), true);
  assert.equal(shouldIngestWazuhArchiveEvent({ eventType: "wazuh_raw_event", message: "routine service event" }), true);
});
