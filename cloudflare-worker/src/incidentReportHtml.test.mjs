import test from "node:test";
import assert from "node:assert/strict";
import { renderIncidentReportHtml } from "./incidentReportHtml.mjs";

test("renders a printable A4 report with event and evidence sections", () => {
  const html = renderIncidentReportHtml({
    reportId: "report-1", generatedAt: "2026-11-30T10:00:00Z",
    incident: { id: "incident-1", incident_key: "SX-AUTH-002", title: "Failed logins", description: "Login pattern", severity: "high", confidence: 90, status: "open", host: "WS-01", username: "alice", source_ip: "8.8.8.8", first_seen: "2026-11-30T09:00:00Z", last_seen: "2026-11-30T09:02:00Z" },
    detection: { ruleKey: "SX-AUTH-002", riskScore: 82, riskLabel: "high" },
    events: [{ observed_at: "2026-11-30T09:00:00Z", event_type: "windows_failed_login", source: "wazuh", host: "WS-01", username: "alice", source_ip: "8.8.8.8", message: "failed logon" }],
    evidence: [{ id: "ev-1", type: "event", capturedAt: "2026-11-30T09:00:00Z", sha256: "abc123", verified: true }],
    gaps: ["No source hostname resolution"], verifiedEvidenceCount: 1
  });
  assert.match(html, /@page\{size:A4/);
  assert.match(html, /Print \/ Save as PDF/);
  assert.match(html, /windows_failed_login/);
  assert.match(html, /SHA-256/);
});

test("escapes untrusted incident, event and investigation strings", () => {
  const html = renderIncidentReportHtml({
    reportId: "r", generatedAt: "now",
    incident: { id: "i", incident_key: "rule", title: "<script>alert(1)</script>", description: "safe", severity: "high", confidence: 50, status: "open" },
    events: [{ observed_at: "now", event_type: "<img src=x onerror=alert(1)>", message: "x" }],
    agentRun: { conclusion: "<svg onload=alert(1)>", rootCause: { summary: "<script>bad</script>", caveats: ["<iframe src=x>"] }, timeline: [{ time: "now", eventType: "test", source: "wazuh", verified: false }] }
  });
  assert.equal(html.includes("<script>alert(1)</script>"), false);
  assert.equal(html.includes("<img src=x onerror=alert(1)>"), false);
  assert.equal(html.includes("<svg onload=alert(1)>"), false);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /Unverified context/);
});
