import test from "node:test";
import assert from "node:assert/strict";
import { applyEvidenceToState, createInvestigationState, deterministicConclusion, extractInvestigationContext, planNextAction, reviewToolResult, shouldStop } from "./agentEngine.mjs";

const tools = [
  { id: "windows_security", health: "verified", query: { fields: ["limit","host","username","startTime","endTime","sinceMinutes","contains"].map(key => ({ key })) } },
  { id: "wazuh", health: "verified", query: { fields: ["limit","host","username","startTime","endTime","sinceMinutes","contains"].map(key => ({ key })) } },
  { id: "sysmon", health: "verified", query: { fields: ["limit","host","startTime","endTime","sinceMinutes","contains"].map(key => ({ key })) } },
  { id: "virustotal", health: "verified", query: { fields: [{key:"type"},{key:"indicator"}] } },
  { id: "abuseipdb", health: "unverified", query: { fields: [{key:"type"},{key:"indicator"}] } },
  { id: "suricata", health: "failed", query: { fields: [{key:"limit"},{key:"contains"}] } },
  { id: "zeek", health: "verified", query: { fields: [{key:"limit"},{key:"contains"}] } }
];

test("extracts case entities, time bounds, categories and public indicators", () => {
  const context = extractInvestigationContext("Investigate failed logins from 8.8.8.8", JSON.stringify({
    incident: { id: "case-1", title: "Failed logons", severity: "high", risk_score: 82, risk_label: "high", rule_key: "SX-AUTH-001", host: "DESKTOP-01", username: "alice", source_ip: "8.8.8.8", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" },
    linkedEvents: [{ event_id: "evt-1", event_type: "windows_failed_login", source: "windows_security", host: "DESKTOP-01", username: "alice", source_ip: "8.8.8.8", observed_at: "2026-11-30T07:00:00Z" }]
  }));
  assert.equal(context.host, "DESKTOP-01");
  assert.equal(context.username, "alice");
  assert.equal(context.riskScore, 82);
  assert.equal(context.riskLabel, "high");
  assert.equal(context.ruleKey, "SX-AUTH-001");
  assert.equal(context.categories.auth, true);
  assert.equal(context.indicators.find(x => x.value === "8.8.8.8").isPublic, true);
  const privateUrl = extractInvestigationContext("Check http://10.0.0.5/admin?token=secret", "");
  const urlIndicator = privateUrl.indicators.find(x => x.type === "url");
  assert.equal(urlIndicator.isPublic, false);
  assert.equal(urlIndicator.value.includes("token="), false);
  assert.equal(context.startTime, "2026-11-30T06:50:00.000Z");
});

test("planner prefers a verified relevant source and skips failed tools", () => {
  const context = extractInvestigationContext("Investigate password spraying from 8.8.8.8", "");
  context.categories.auth = true;
  context.host = "WS-01";
  const state = createInvestigationState(context);
  const action = planNextAction(state, tools);
  assert.equal(action.tool, "windows_security");
  assert.ok(action.utility > 0);
  assert.equal(planNextAction(state, tools).tool, "windows_security");
  state.visited.add(action.actionKey);
  const next = planNextAction(state, tools);
  assert.notEqual(next.tool, "suricata");
  assert.notEqual(next.tool, "windows_security");
});

test("prefers a different telemetry source than the originating source", () => {
  const context = extractInvestigationContext("Investigate failed logons", JSON.stringify({ linkedEvents: [{ source: "Windows Security", host: "WS-01", event_type: "windows_failed_login" }] }));
  context.categories.auth = true;
  const state = createInvestigationState(context);
  const authTools = tools.filter(tool => ["windows_security", "wazuh"].includes(tool.id));
  const action = planNextAction(state, authTools);
  assert.equal(context.source, "windows_security");
  assert.equal(action.tool, "wazuh");
  assert.ok(action.utilityBreakdown.informationGain > 0);
});

test("replans after high-risk threat intelligence to prioritize network telemetry", () => {
  const context = extractInvestigationContext("Investigate outbound network connection to 8.8.8.8", "");
  context.categories.network = true;
  const state = createInvestigationState(context);
  const intelTools = tools.filter(tool => ["virustotal", "abuseipdb"].includes(tool.id));
  const intelAction = planNextAction(state, intelTools);
  assert.equal(intelAction.tool, "virustotal");
  const review = reviewToolResult(intelAction, { data: { attributes: { last_analysis_stats: { malicious: 7 } } } }, null, context);
  applyEvidenceToState(state, intelAction, review);
  assert.equal(state.flags.highRiskIndicator, true);
  const networkTools = tools.filter(x => ["suricata","zeek"].includes(x.id));
  assert.equal(planNextAction(state, networkTools).tool, "zeek"); // failed source is skipped; verified alternative is selected
});

test("verifies host matches conservatively and records gaps", () => {
  const context = extractInvestigationContext("Investigate DESKTOP-01", JSON.stringify({ incident: { host: "DESKTOP-01", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" } }));
  const action = { tool: "windows_security", input: {}, goal: "cross_source_correlation", rationale: "test", utility: 80, actionKey: "x" };
  const review = reviewToolResult(action, { count: 1, data: [{ host: "DESKTOP-01", event_type: "windows_failed_login", observed_at: "2026-11-30T07:01:00Z" }] }, null, context);
  assert.equal(review.status, "consistent");
  assert.ok(review.gaps.length > 0);
});

test("extracts entities from a manual prompt without a case record", () => {
  const context = extractInvestigationContext("Investigate host WS-01 for user alice from 8.8.8.8", "");
  assert.equal(context.host, "WS-01");
  assert.equal(context.username, "alice");
  assert.equal(context.sourceIp, "8.8.8.8");
  const outbound = extractInvestigationContext("Investigate outbound connection to 1.1.1.1", "");
  assert.equal(outbound.sourceIp, null);
  assert.equal(outbound.destinationIp, "1.1.1.1");
});

test("treats undirected public indicators as network investigation targets without guessing direction", () => {
  const context = extractInvestigationContext("Investigate 8.8.8.8", "");
  assert.equal(context.sourceIp, null);
  assert.equal(context.destinationIp, null);
  assert.equal(context.categories.network, true);
  assert.equal(context.queryContains, "8.8.8.8");
});

test("reuses cached threat intelligence and avoids duplicate provider calls", () => {
  const cached = {
    indicator: "8.8.8.8", status: "complete", expiresAt: new Date(Date.now() + 60_000).toISOString(),
    providers: { assessment: { level: "high_risk_signal" } }
  };
  const context = extractInvestigationContext("Investigate 8.8.8.8", JSON.stringify({ cachedThreatIntelligence: [cached] }));
  const state = createInvestigationState(context);
  assert.equal(state.flags.highRiskIndicator, true);
  assert.equal(state.hypotheses.find(item => item.id === "known_indicator").status, "supported");
  const intelTools = tools.filter(tool => ["virustotal", "abuseipdb"].includes(tool.id));
  assert.equal(planNextAction(state, intelTools), null);
});

test("extracts provider country ASN and network owner without calling them attacker identity", () => {
  const context = extractInvestigationContext("Investigate 8.8.8.8", "");
  const action = { tool: "virustotal", input: { type: "ip", indicator: "8.8.8.8" }, goal: "indicator_enrichment", rationale: "test", utility: 70, actionKey: "vt" };
  const review = reviewToolResult(action, { data: { attributes: { country: "US", asn: 15169, as_owner: "Google LLC", network: "8.8.8.0/24", last_analysis_stats: { malicious: 0, suspicious: 0 } } } }, null, context);
  assert.equal(review.status, "partial");
  assert.equal(review.metadata.country, "US");
  assert.equal(review.metadata.asn, 15169);
  assert.equal(review.metadata.networkOwner, "Google LLC");
  assert.equal(review.threatIntelLevel, "no_strong_negative_signal");
  assert.match(review.gaps.join(" "), /does not establish who operated/i);
});

test("does not mark matching entities as consistent when events are outside the incident window", () => {
  const context = extractInvestigationContext("Investigate DESKTOP-01", JSON.stringify({ incident: { host: "DESKTOP-01", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" } }));
  const action = { tool: "windows_security", input: {}, goal: "cross_source_correlation", rationale: "test", utility: 80, actionKey: "x" };
  const review = reviewToolResult(action, { count: 1, data: [{ host: "DESKTOP-01", event_type: "windows_failed_login", observed_at: "2026-11-30T08:00:00Z" }] }, null, context);
  assert.equal(review.status, "partial");
  assert.match(review.gaps[0], /outside the investigation window/i);
});

test("supports malware hypothesis only when matched telemetry contains a malware finding", () => {
  const context = extractInvestigationContext("Investigate YARA malware finding on host WS-01", JSON.stringify({ incident: { host: "WS-01", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" } }));
  const state = createInvestigationState(context);
  const action = { tool: "yara", input: {}, goal: "malware_telemetry", rationale: "test", utility: 80, actionKey: "yara" };
  const review = reviewToolResult(action, { count: 1, data: [{ host: "WS-01", time: "2026-11-30T07:01:00Z", type: "YARA_MATCH", finding: "Trojan.Win32" }] }, null, context);
  applyEvidenceToState(state, action, review);
  assert.equal(review.signals.malwareFinding, true);
  assert.equal(state.hypotheses.find(item => item.id === "malware_artifact").status, "supported");
});

test("keeps original case events visible but uncorroborated until a connector matches them", () => {
  const context = extractInvestigationContext("Investigate failed login sequence on host WS-01", JSON.stringify({
    linkedEvents: [
      { source: "Windows Security", event_id: "original-fail", event_type: "windows_failed_login", observed_at: "2026-11-30T07:00:00Z", host: "WS-01", username: "alice" },
      { source: "Windows Security", event_id: "original-success", event_type: "windows_successful_login", observed_at: "2026-11-30T07:01:00Z", host: "WS-01", username: "alice" }
    ]
  }));
  const state = createInvestigationState(context);
  assert.equal(state.timeline.length, 2);
  assert.equal(state.timeline[0].verified, false);
  assert.equal(state.attackChain.length, 0);
  assert.equal(state.rootCause.timelineEvents, 0);
  assert.equal(state.hypotheses.find(item => item.id === "account_compromise").status, "unassessed");
});

test("builds a chronological authentication attack chain and qualified root cause", () => {
  const context = extractInvestigationContext("Investigate failed login sequence on host WS-01", JSON.stringify({ incident: { host: "WS-01", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" } }));
  const state = createInvestigationState(context);
  const action = { tool: "windows_security", input: {}, goal: "cross_source_correlation", rationale: "test", utility: 85, utilityBreakdown: {}, actionKey: "auth-sequence" };
  const review = reviewToolResult(action, { count: 2, data: [
    { host: "WS-01", user: "alice", time: "2026-11-30T07:00:30Z", type: "4625", eventId: "evt-fail" },
    { host: "WS-01", user: "alice", time: "2026-11-30T07:01:00Z", type: "4624", eventId: "evt-success" }
  ] }, null, context);
  applyEvidenceToState(state, action, review);
  assert.equal(state.timeline.length, 2);
  assert.equal(state.timeline[0].categories[0], "auth_failure");
  assert.equal(state.flags.accountCompromiseSequence, true);
  assert.equal(state.hypotheses.find(item => item.id === "account_compromise").status, "supported");
  assert.match(state.rootCause.summary, /failed authentication attempts were followed by a successful logon/i);
  assert.deepEqual(state.attackChain.map(item => item.key), ["auth_failure", "auth_success"]);
});

test("does not infer account compromise when successful authentication precedes failures", () => {
  const context = extractInvestigationContext("Investigate failed login sequence on host WS-01", JSON.stringify({ incident: { host: "WS-01", first_seen: "2026-11-30T07:00:00Z", last_seen: "2026-11-30T07:02:00Z" } }));
  const state = createInvestigationState(context);
  const action = { tool: "windows_security", input: {}, goal: "cross_source_correlation", rationale: "test", utility: 85, utilityBreakdown: {}, actionKey: "auth-reversed" };
  const review = reviewToolResult(action, { count: 2, data: [
    { host: "WS-01", user: "alice", time: "2026-11-30T07:00:30Z", type: "4624", eventId: "evt-success" },
    { host: "WS-01", user: "alice", time: "2026-11-30T07:01:00Z", type: "4625", eventId: "evt-fail" }
  ] }, null, context);
  applyEvidenceToState(state, action, review);
  assert.equal(state.flags.accountCompromiseSequence, false);
  assert.equal(state.hypotheses.find(item => item.id === "account_compromise").status, "unassessed");
});

test("stop conditions and deterministic conclusion are explicit", () => {
  const context = extractInvestigationContext("Investigate a suspicious host", "");
  const state = createInvestigationState(context, Date.now() - 50_000);
  assert.equal(shouldStop(state, { maxSteps: 8, maxDurationMs: 45_000 }), "time_budget_reached");
  state.stopReason = "time_budget_reached";
  const conclusion = deterministicConclusion(state);
  assert.match(conclusion, /read-only investigation/i);
  assert.match(conclusion, /No containment, remediation/i);
});
