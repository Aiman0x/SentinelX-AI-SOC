import test from "node:test";
import assert from "node:assert/strict";
import { buildCorrelationAssessment } from "./correlationAssessment.mjs";

test("classifies a single-source multi-event incident without overstating corroboration", () => {
  const result = buildCorrelationAssessment([
    { source: "wazuh", host: "host-a", observed_at: "2026-12-11T10:00:00Z" },
    { source: "wazuh", host: "host-a", observed_at: "2026-12-11T10:02:00Z" }
  ], [{ verified: true }, { verified: true }]);
  assert.equal(result.correlationLevel, "single_source_multi_event");
  assert.equal(result.sourceCount, 1);
  assert.equal(result.evidenceIntegrity, "verified");
  assert.equal(result.verificationStatus, "integrity_verified");
  assert.equal(result.firstSeen, "2026-12-11T10:00:00Z");
});

test("requires distinct telemetry sources for cross-source corroboration", () => {
  const result = buildCorrelationAssessment([
    { source: "wazuh", host: "host-a" },
    { source: "sysmon", host: "host-a" }
  ], [{ verified: true }]);
  assert.equal(result.correlationLevel, "cross_source");
  assert.deepEqual(result.sources, ["sysmon", "wazuh"]);
});

test("flags missing and tampered evidence explicitly", () => {
  const missing = buildCorrelationAssessment([{ source: "wazuh" }], []);
  assert.equal(missing.evidenceIntegrity, "missing");
  assert.equal(missing.verificationStatus, "evidence_missing");
  const tampered = buildCorrelationAssessment([{ source: "wazuh" }], [{ verified: false }]);
  assert.equal(tampered.evidenceIntegrity, "failed");
  assert.equal(tampered.verificationStatus, "integrity_failed");
  assert.ok(tampered.limitations.some(item => item.includes("originating sensor")));
});

test("deduplicates identity dimensions and ignores missing values", () => {
  const result = buildCorrelationAssessment([
    { source: "wazuh", username: "alice", source_ip: "10.0.0.1" },
    { source: "wazuh", username: "alice", source_ip: "10.0.0.1" },
    { source: "", username: null }
  ], []);
  assert.equal(result.eventCount, 3);
  assert.equal(result.sourceCount, 1);
  assert.equal(result.accountCount, 1);
  assert.equal(result.sourceIpCount, 1);
});

test("source names differing only by case are not treated as independent sensors", () => {
  const result = buildCorrelationAssessment([
    { source: "Wazuh" },
    { source: "wazuh" }
  ], []);
  assert.equal(result.sourceCount, 1);
  assert.equal(result.correlationLevel, "single_source_multi_event");
});
