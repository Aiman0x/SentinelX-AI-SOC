import { isPublicIpAddress, normalizeIpAddress } from "./normalization.mjs";

const stringValue = value => typeof value === "string" && value.trim() ? value.trim() : null;
const safeObject = value => value && typeof value === "object" && !Array.isArray(value) ? value : {};
const asArray = value => Array.isArray(value) ? value : [];
const normalizeText = value => String(value ?? "").toLowerCase();

function parseContext(value) {
  if (value && typeof value === "object") return safeObject(value);
  if (typeof value === "string") {
    try { return safeObject(JSON.parse(value)); } catch { return {}; }
  }
  return {};
}
function extractIpTokens(text) {
  const candidates = String(text ?? "").match(/[0-9a-fA-F:.]{3,45}/g) ?? [];
  return [...new Set(candidates.map(normalizeIpAddress).filter(Boolean))];
}
function extractIndicators(prompt, eventText) {
  const source = String(prompt ?? "");
  const eventSource = String(eventText ?? "");
  const indicators = [];
  for (const ip of extractIpTokens(source + " " + eventSource)) {
    indicators.push({ type: "ip", value: ip, isPublic: isPublicIpAddress(ip) });
  }
  const urls = source.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
  for (const rawUrl of urls.slice(0, 5)) {
    try {
      const parsed = new URL(rawUrl.replace(/[),.;]+$/, ""));
      const hostIp = normalizeIpAddress(parsed.hostname.replace(/^\[|\]$/g, ""));
      const isPublic = hostIp ? isPublicIpAddress(hostIp) : !/(?:localhost|\.local|\.internal)$/i.test(parsed.hostname);
      parsed.search = "";
      parsed.hash = "";
      indicators.push({ type: "url", value: parsed.toString(), isPublic });
    } catch { /* malformed URLs are not sent to providers */ }
  }
  const hashes = source.match(/\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi) ?? [];
  for (const hash of hashes.slice(0, 5)) indicators.push({ type: "hash", value: hash.toLowerCase(), isPublic: true });
  const domains = source.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi) ?? [];
  for (const domain of domains.slice(0, 5)) {
    if (/\.(?:local|internal|lan|corp|test|example|invalid|localhost)$/i.test(domain)) continue;
    if (!indicators.some(item => item.value.toLowerCase() === domain.toLowerCase())) indicators.push({ type: "domain", value: domain.toLowerCase(), isPublic: true });
  }
  const seen = new Set();
  return indicators.filter(item => {
    const key = item.type + ":" + item.value.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 10);
}
function addMinutes(value, minutes) {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? new Date(timestamp + minutes * 60_000).toISOString() : null;
}

function normalizeSourceName(value) {
  const raw = stringValue(value);
  const sourceText = normalizeText(raw);
  if (sourceText.includes("windows")) return "windows_security";
  if (sourceText.includes("wazuh")) return "wazuh";
  if (sourceText.includes("sysmon")) return "sysmon";
  if (sourceText.includes("suricata")) return "suricata";
  if (sourceText.includes("zeek")) return "zeek";
  return raw ?? "case_linked_event";
}

export function extractInvestigationContext(prompt, caseContext) {
  const parsed = parseContext(caseContext);
  const incident = safeObject(parsed.incident);
  const events = asArray(parsed.linkedEvents);
  const firstEvent = safeObject(events[0]);
  const eventText = [parsed.eventType, parsed.rawEvidence, parsed.normalizedAlert, ...events.map(event => {
    const item = safeObject(event);
    return [item.event_type, item.message, item.normalized_json].filter(Boolean).join(" ");
  })].filter(Boolean).join(" ").slice(0, 8000);
  const combined = [prompt, incident.title, incident.description, parsed.title, parsed.source, eventText].filter(Boolean).join(" ");
  const lowered = normalizeText(combined);
  const promptHost = String(prompt ?? "").match(/\b(?:host|computer|endpoint|asset)\s*(?:is|:|=)?\s*([A-Za-z0-9][A-Za-z0-9._-]{2,63})/i)?.[1] ?? null;
  const promptUser = String(prompt ?? "").match(/\b(?:user|account|username)\s*(?:is|:|=)?\s*([A-Za-z0-9._$@-]{1,128})/i)?.[1] ?? null;
  const promptIps = extractIpTokens(prompt);
  const promptSourceIp = String(prompt ?? "").match(/\b(?:source|src|from)\s*(?:ip)?\s*[:=]?\s*([0-9a-fA-F:.]{3,45})/i)?.[1] ?? null;
  const promptDestinationIp = String(prompt ?? "").match(/\b(?:destination|dest|to)\s*(?:ip)?\s*[:=]?\s*([0-9a-fA-F:.]{3,45})/i)?.[1] ?? null;
  const host = stringValue(incident.host) ?? stringValue(firstEvent.host) ?? stringValue(parsed.host) ?? stringValue(promptHost);
  const username = stringValue(incident.username) ?? stringValue(firstEvent.username) ?? stringValue(parsed.username) ?? stringValue(promptUser);
  const sourceIp = normalizeIpAddress(incident.source_ip) ?? normalizeIpAddress(firstEvent.source_ip) ?? normalizeIpAddress(parsed.sourceIp) ?? normalizeIpAddress(parsed.source_ip) ?? normalizeIpAddress(promptSourceIp);
  const destinationIp = normalizeIpAddress(firstEvent.destination_ip) ?? normalizeIpAddress(parsed.destinationIp) ?? normalizeIpAddress(parsed.destination_ip) ?? normalizeIpAddress(promptDestinationIp);
  const eventId = stringValue(firstEvent.event_id) ?? stringValue(parsed.sourceEventId) ?? stringValue(parsed.event_id) ?? String(prompt ?? "").match(/\bevent\s*(?:id|#)\s*[:=]?\s*([A-Za-z0-9_-]{3,100})/i)?.[1] ?? null;
  const firstSeen = stringValue(incident.first_seen) ?? stringValue(firstEvent.observed_at) ?? stringValue(parsed.eventTime) ?? stringValue(parsed.event_time);
  const lastSeen = stringValue(incident.last_seen) ?? stringValue(firstEvent.observed_at) ?? firstSeen;
  const startTime = firstSeen ? addMinutes(firstSeen, -10) : null;
  const endTime = lastSeen ? addMinutes(lastSeen, 10) : null;
  const indicators = extractIndicators(prompt, eventText);
  for (const value of [sourceIp, destinationIp]) {
    if (value && !indicators.some(item => item.type === "ip" && item.value === value)) {
      indicators.unshift({ type: "ip", value, isPublic: isPublicIpAddress(value) });
    }
  }
  const eventTypes = [...new Set(events.map(event => stringValue(safeObject(event).event_type)).filter(Boolean))].slice(0, 10);
  const auth = /auth|logon|login|password|4624|4625|failed_login|brute.force|spray/.test(lowered);
  const process = /process|powershell|command.line|script|sysmon|wscript|cscript|mshta|encodedcommand/.test(lowered);
  const privilege = /privilege|administrator|admin.group|group.membership|4672|4728|4732|4756|4720/.test(lowered);
  const network = /network|connection|dns|suricata|zeek|beacon|outbound|inbound|c2|source.ip|destination.ip/.test(lowered) || Boolean(sourceIp || destinationIp) || indicators.some(item => ["ip", "url", "domain"].includes(item.type));
  const malware = /malware|virus|yara|clamav|file.hash|sha256|sha1|md5|ransomware/.test(lowered) || indicators.some(item => item.type === "hash");
  const source = normalizeSourceName(firstEvent.source ?? incident.source ?? parsed.source);
  const queryContains = process ? "powershell" : privilege ? "group" : auth ? "logon" : network ? (sourceIp ?? destinationIp ?? indicators.find(item => item.type === "ip")?.value ?? indicators.find(item => ["url", "domain"].includes(item.type))?.value ?? null) : null;
  const initialEvents = events.slice(0, 10).map(event => {
    const item = safeObject(event);
    let normalized = {};
    try { normalized = typeof item.normalized_json === "string" ? safeObject(JSON.parse(item.normalized_json)) : safeObject(item.normalized_json); } catch { normalized = {}; }
    const eventType = stringValue(item.event_type) ?? stringValue(item.type) ?? "unknown";
    const sourceName = normalizeSourceName(item.source);
    const eventSignalText = normalizeText([eventType, item.message, item.normalized_json].filter(Boolean).join(" "));
    const categories = [];
    if (/fail|4625|failed_login/.test(eventSignalText)) categories.push("auth_failure");
    if (/success|4624|successful_login/.test(eventSignalText)) categories.push("auth_success");
    if (/powershell|wscript|cscript|mshta|scriptblock|process_create|4688|4104/.test(eventSignalText)) categories.push("suspicious_execution");
    if (/4728|4732|4756|4672|group_member_added|privilege/.test(eventSignalText)) categories.push("privilege_change");
    if (/malware|infected|quarantined|yara|clamav|virus|trojan|ransomware|threat_detected|malicious_file/.test(eventSignalText)) categories.push("malware_finding");
    if (["suricata", "zeek"].includes(sourceName) || item.source_ip || item.destination_ip) categories.push("network_activity");
    const timeValue = item.observed_at ?? item.timestamp ?? item.time;
    const time = Number.isFinite(eventTimestamp(timeValue)) ? new Date(eventTimestamp(timeValue)).toISOString() : null;
    return {
      time, source: sourceName, eventType, eventId: stringValue(item.event_id ?? item.eventId),
      host: stringValue(item.host ?? normalized.host), username: stringValue(item.username ?? normalized.username),
      sourceIp: normalizeIpAddress(item.source_ip ?? normalized.source_ip),
      destinationIp: normalizeIpAddress(item.destination_ip ?? normalized.destination_ip),
      process: stringValue(normalized.process_name ?? normalized.processName ?? normalized.process),
      parentProcess: stringValue(normalized.parent_process_name ?? normalized.parentProcessName ?? normalized.parent_process),
      finding: stringValue(normalized.signature ?? normalized.ruleName ?? normalized.finding),
      categories, verified: false, verificationNote: "Original case-linked event; independent corroboration not yet established."
    };
  });
  const hypotheses = [];
  if (auth) {
    hypotheses.push({ id: "credential_attack", label: "Brute force or password spraying", status: "unassessed", confidence: "low" });
    hypotheses.push({ id: "account_compromise", label: "Successful unauthorized account access", status: "unassessed", confidence: "low" });
  }
  if (process) hypotheses.push({ id: "suspicious_execution", label: "Suspicious script or process execution", status: "unassessed", confidence: "low" });
  if (privilege) hypotheses.push({ id: "privilege_change", label: "Unauthorized privilege or group change", status: "unassessed", confidence: "low" });
  if (malware) hypotheses.push({ id: "malware_artifact", label: "Malicious file or malware artifact", status: "unassessed", confidence: "low" });
  if (network) hypotheses.push({ id: "malicious_network", label: "Suspicious external network activity", status: "unassessed", confidence: "low" });
  if (indicators.length) hypotheses.push({ id: "known_indicator", label: "Indicator has external threat reputation", status: "unassessed", confidence: "low" });
  if (!hypotheses.length) hypotheses.push({ id: "suspicious_activity", label: "The supplied activity represents a security incident", status: "unassessed", confidence: "low" });
  return {
    prompt: String(prompt ?? "").slice(0, 12000),
    caseId: stringValue(incident.id) ?? stringValue(parsed.caseId),
    caseTitle: stringValue(incident.title) ?? stringValue(parsed.title),
    caseDescription: stringValue(incident.description) ?? stringValue(parsed.description),
    severity: stringValue(incident.severity) ?? stringValue(parsed.severity) ?? "unknown",
    riskScore: (incident.risk_score ?? parsed.riskScore) !== null && (incident.risk_score ?? parsed.riskScore) !== undefined && Number.isFinite(Number(incident.risk_score ?? parsed.riskScore)) ? Number(incident.risk_score ?? parsed.riskScore) : null,
    riskLabel: stringValue(incident.risk_label) ?? stringValue(parsed.riskLabel),
    ruleKey: stringValue(incident.rule_key) ?? stringValue(parsed.ruleKey),
    host, username, sourceIp, destinationIp, eventId, source, firstSeen, lastSeen, startTime, endTime,
    eventTypes, eventText, indicators, queryContains, initialEvents,
    cachedThreatIntel: asArray(parsed.cachedThreatIntelligence).filter(item => {
      const payload = safeObject(item);
      const expiresAt = typeof payload.expiresAt === "string" ? Date.parse(payload.expiresAt) : Number.NaN;
      return payload.status === "complete" && Number.isFinite(expiresAt) && expiresAt > Date.now();
    }),
    categories: { auth, process, privilege, network, malware },
    hypotheses,
    originalEventCount: events.length
  };
}
function toolFields(tool) {
  return new Set(asArray(safeObject(tool.query).fields).map(field => safeObject(field).key).filter(value => typeof value === "string"));
}
function makeInput(tool, candidate) {
  const allowed = toolFields(tool);
  const input = {};
  for (const [key, value] of Object.entries(candidate)) {
    if (allowed.has(key) && value !== null && value !== undefined && value !== "") input[key] = value;
  }
  return input;
}
function actionKey(tool, input) {
  return tool + ":" + JSON.stringify(Object.keys(input).sort().reduce((out, key) => { out[key] = input[key]; return out; }, {}));
}
function healthAdjustment(tool) {
  return tool.health === "verified" ? 7 : tool.health === "failed" ? -100 : -7;
}
function scoreUtility(infoGain, riskReduction, uncertaintyReduction, cost, health) {
  return Math.max(0, Math.min(100, Math.round(infoGain * 0.45 + riskReduction * 0.35 + uncertaintyReduction * 0.2 - cost + health)));
}
function hostPriority(id, context, state) {
  let score = 50;
  if (context.categories.auth) score = id === "windows_security" ? 94 : id === "wazuh" ? 88 : 45;
  if (context.categories.privilege) score = Math.max(score, id === "windows_security" ? 92 : id === "wazuh" ? 86 : 42);
  if (context.categories.process) score = Math.max(score, id === "sysmon" ? 95 : id === "windows_security" ? 76 : id === "wazuh" ? 74 : 40);
  if (context.categories.network) score = Math.max(score, id === "suricata" ? 94 : id === "zeek" ? 90 : id === "wazuh" ? 76 : 40);
  if (context.categories.malware) score = Math.max(score, id === "clamav" ? 91 : id === "yara" ? 88 : id === "sysmon" ? 72 : 40);
  if (context.source && context.source === id) score -= 12;
  if (context.source && context.source !== id && ["wazuh", "windows_security", "sysmon", "suricata", "zeek"].includes(id)) score += 5;
  if (context.source === "windows_security" && id === "wazuh") score += 8;
  if (context.source === "wazuh" && id === "windows_security") score += 8;
  if (context.source === "suricata" && id === "zeek") score += 8;
  if (context.source === "zeek" && id === "suricata") score += 8;
  if (state.flags.highRiskIndicator && (id === "suricata" || id === "zeek")) score += 12;
  if (state.flags.processObserved && id === "sysmon") score += 12;
  if (state.flags.authEventsFound && (id === "windows_security" || id === "wazuh")) score += 8;
  return Math.min(100, score);
}

export function createInvestigationState(context, startedAt = Date.now()) {
  const state = {
    context,
    startedAt,
    visited: new Set(),
    evidence: [],
    decisionLog: [],
    timeline: context.initialEvents.slice(0, 10),
    attackChain: [],
    rootCause: { summary: "No root cause established from independently matched telemetry yet.", confidence: "low", corroboratingSources: 0, timelineEvents: 0, caveats: ["Original case-linked events are shown as uncorroborated context until matched by a read-only source."] },
    hypotheses: context.hypotheses.map(item => ({ ...item, evidence: [] })),
    flags: {
      highRiskIndicator: context.cachedThreatIntel.some(item => {
        const assessment = safeObject(safeObject(safeObject(item).providers).assessment);
        return ["high_risk_signal", "suspicious_signal"].includes(String(assessment.level ?? ""));
      }),
      processObserved: false, authEventsFound: false, authSuccessFound: false, accountCompromiseSequence: false,
      privilegeObserved: false, malwareObserved: false, networkEvidenceFound: false
    },
    stopReason: null
  };
  const cachedLevels = context.cachedThreatIntel.map(item => String(safeObject(safeObject(safeObject(item).providers).assessment).level ?? ""));
  const cachedLevel = cachedLevels.includes("high_risk_signal") ? "high_risk_signal"
    : cachedLevels.includes("suspicious_signal") ? "suspicious_signal" : "none";
  if (cachedLevel !== "none") {
    const hypothesis = state.hypotheses.find(item => item.id === "known_indicator");
    if (hypothesis) { hypothesis.status = "supported"; hypothesis.confidence = "moderate"; hypothesis.evidence.push("workspace threat-intelligence cache"); }
  }
  return state;
}

export function planNextAction(state, tools) {
  const context = state.context;
  const candidates = [];
  for (const tool of tools) {
    if (!tool || tool.health === "failed") continue;
    const id = String(tool.id ?? "");
    if (["wazuh", "windows_security", "sysmon", "suricata", "zeek", "clamav", "yara"].includes(id)) {
      const fields = toolFields(tool);
      const hostInput = makeInput(tool, {
        limit: 50,
        host: context.host,
        username: context.username,
        eventType: null,
        eventId: context.eventId && !context.host && !context.username ? context.eventId : null,
        contains: ["suricata", "zeek"].includes(id) ? (context.sourceIp ?? context.destinationIp ?? context.queryContains) : (context.queryContains ?? context.sourceIp ?? context.destinationIp),
        sinceMinutes: context.startTime ? null : 60,
        startTime: context.startTime,
        endTime: context.endTime
      });
      if (!Object.keys(hostInput).length) hostInput.limit = fields.has("limit") ? 50 : undefined;
      if (Object.keys(hostInput).length) {
        const key = actionKey(id, hostInput);
        if (!state.visited.has(key)) {
          const infoGain = Math.min(100, hostPriority(id, context, state) + (state.evidence.some(item => item.tool !== id) ? 0 : 10));
          const riskReduction = context.riskScore !== null && context.riskScore >= 75 ? 90 : /critical|high/i.test(context.severity) ? 85 : 65;
          const uncertaintyReduction = state.evidence.length === 0 ? 85 : 55;
          const cost = id === "wazuh" ? 7 : 5;
          const utilityBreakdown = { informationGain: infoGain, riskReduction, uncertaintyReduction, cost, health: healthAdjustment(tool) };
          const utility = scoreUtility(infoGain, riskReduction, uncertaintyReduction, cost, utilityBreakdown.health);
          const goal = ["suricata", "zeek"].includes(id) ? "network_correlation" : id === "sysmon" ? "process_correlation" : ["clamav", "yara"].includes(id) ? "malware_telemetry" : "cross_source_correlation";
          const rationale = ["suricata", "zeek"].includes(id) ? "Correlate network telemetry with the observed indicator and incident time window."
            : id === "sysmon" ? "Inspect endpoint process telemetry for relevant execution and parent/child context."
            : ["clamav", "yara"].includes(id) ? "Check existing malware scan telemetry for matching host and incident context."
            : "Correlate host/account telemetry around the original incident time using an independent read-only source.";
          candidates.push({ tool: id, input: hostInput, rationale, goal, utility, utilityBreakdown, actionKey: key });
        }
      }
    }
    if (["virustotal", "abuseipdb", "urlscan"].includes(id)) {
      for (const indicator of context.indicators) {
        if (!indicator.isPublic) continue;
        const cached = context.cachedThreatIntel.some(item => {
          const payload = safeObject(item);
          return String(payload.indicator ?? "").toLowerCase() === indicator.value.toLowerCase();
        });
        if (cached) continue;
        if (id === "abuseipdb" && indicator.type !== "ip") continue;
        if (id === "urlscan" && !["ip", "domain", "url"].includes(indicator.type)) continue;
        const input = makeInput(tool, { type: indicator.type, indicator: indicator.value });
        if (!input.type || !input.indicator) continue;
        const key = actionKey(id, input);
        if (state.visited.has(key)) continue;
        const infoGain = id === "virustotal" ? 86 : id === "abuseipdb" ? 82 : 72;
        const riskReduction = state.flags.highRiskIndicator ? 88 : 72;
        const uncertaintyReduction = state.evidence.length === 0 ? 72 : 55;
        const cost = id === "virustotal" ? 12 : id === "abuseipdb" ? 10 : 9;
        const utilityBreakdown = { informationGain: infoGain, riskReduction, uncertaintyReduction, cost, health: healthAdjustment(tool) };
        const utility = scoreUtility(infoGain, riskReduction, uncertaintyReduction, cost, utilityBreakdown.health);
        candidates.push({ tool: id, input, rationale: "Enrich the observed indicator with a configured read-only reputation provider; treat the result as a signal, not proof.", goal: "indicator_enrichment", utility, utilityBreakdown, actionKey: key });
      }
    }
  }
  candidates.sort((a, b) => b.utility - a.utility || a.tool.localeCompare(b.tool));
  return candidates[0] ?? null;
}

function resultRows(result) {
  if (Array.isArray(result)) return result;
  const root = safeObject(result);
  if (Array.isArray(root.data)) return root.data;
  const nested = safeObject(root.data);
  if (Array.isArray(nested.data)) return nested.data;
  if (Array.isArray(safeObject(root.attributes).data)) return safeObject(root.attributes).data;
  return [];
}
function resultCount(result) {
  const root = safeObject(result);
  const count = Number(root.count);
  const rowCount = resultRows(result).length;
  return Number.isFinite(count) ? Math.max(count, rowCount) : rowCount;
}
function threatMetadata(tool, result) {
  const root = safeObject(result);
  const data = safeObject(root.data);
  const attributes = tool === "virustotal" ? safeObject(data.attributes) : data;
  const stats = safeObject(attributes.last_analysis_stats);
  const results = asArray(root.results);
  const first = safeObject(results[0]);
  const page = safeObject(first.page);
  const verdict = safeObject(safeObject(first.verdicts).overall);
  const numericValue = value => {
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
  };
  const stringValueSafe = value => typeof value === "string" && value.trim() ? value.trim().slice(0, 180) : null;
  return {
    country: stringValueSafe(attributes.country ?? attributes.countryCode ?? page.country),
    asn: numericValue(attributes.asn ?? page.asn),
    networkOwner: stringValueSafe(attributes.as_owner ?? attributes.isp ?? page.asnname),
    network: stringValueSafe(attributes.network),
    domain: stringValueSafe(attributes.domain),
    usageType: stringValueSafe(attributes.usageType),
    reputation: numericValue(attributes.reputation),
    abuseConfidenceScore: numericValue(attributes.abuseConfidenceScore),
    totalReports: numericValue(attributes.totalReports),
    distinctReporters: numericValue(attributes.numDistinctUsers),
    hasAnalysisStats: Object.keys(stats).length > 0,
    maliciousCount: numericValue(stats.malicious) ?? 0,
    suspiciousCount: numericValue(stats.suspicious) ?? 0,
    lastAnalysisAt: stringValueSafe(attributes.lastAnalysisAt ?? attributes.last_analysis_date),
    lastReportedAt: stringValueSafe(attributes.lastReportedAt),
    urlscanMalicious: verdict.malicious === true,
    urlscanScore: numericValue(verdict.score),
    urlscanResultCount: results.length
  };
}

export function reviewToolResult(action, result, error, context) {
  if (error) return { status: "unverified", summary: "Read-only connector query failed; no evidence was accepted.", supportedFindings: [], gaps: [String(error).slice(0, 240)], contradictions: [], count: 0 };
  const count = resultCount(result);
  const rows = resultRows(result);
  const serialized = JSON.stringify(result ?? null).slice(0, 12000);
  const isThreat = ["virustotal", "abuseipdb", "urlscan"].includes(action.tool);
  if (isThreat) {
    if (!result || serialized === "{}" || serialized === "null") return { status: "unverified", summary: "The provider returned no usable indicator record.", supportedFindings: [], gaps: ["No provider result was returned for the selected indicator."], contradictions: [], count: 0 };
    const metadata = threatMetadata(action.tool, result);
    const high = (metadata.abuseConfidenceScore ?? 0) >= 75 || metadata.maliciousCount >= 5 || metadata.urlscanMalicious || (metadata.urlscanScore ?? 0) >= 85;
    const suspicious = high || (metadata.abuseConfidenceScore ?? 0) >= 25 || metadata.maliciousCount > 0 || metadata.suspiciousCount > 0 || (metadata.urlscanScore ?? 0) >= 50;
    const hasProviderData = Boolean(metadata.country || metadata.networkOwner || metadata.asn !== null || metadata.reputation !== null || metadata.abuseConfidenceScore !== null || metadata.hasAnalysisStats || metadata.urlscanResultCount > 0);
    const level = high ? "high_risk_signal" : suspicious ? "suspicious_signal" : hasProviderData ? "no_strong_negative_signal" : "insufficient_data";
    const details = [
      metadata.country ? "Provider country: " + metadata.country + " (IP registration/geolocation estimate, not precise attacker location)." : "",
      metadata.networkOwner ? "Network owner/ISP: " + metadata.networkOwner + "." : "",
      metadata.asn !== null ? "ASN: AS" + metadata.asn + "." : "",
      metadata.abuseConfidenceScore !== null ? "AbuseIPDB confidence: " + metadata.abuseConfidenceScore + "/100; reports: " + (metadata.totalReports ?? "not supplied") + "." : "",
      metadata.maliciousCount || metadata.suspiciousCount ? "VirusTotal detections: " + metadata.maliciousCount + " malicious, " + metadata.suspiciousCount + " suspicious." : "",
      metadata.urlscanResultCount ? "URLScan matching results: " + metadata.urlscanResultCount + "." : ""
    ].filter(Boolean);
    return {
      status: "partial",
      summary: "External provider returned reputation metadata; this is not local telemetry or proof of compromise.",
      supportedFindings: [high ? "Provider returned a high-risk reputation signal for " + action.input.indicator + "." : suspicious ? "Provider returned a suspicious reputation signal for " + action.input.indicator + "." : hasProviderData ? "Provider returned metadata without a strong negative reputation signal for " + action.input.indicator + "." : "Provider did not return enough metadata to assess " + action.input.indicator + ".", ...details],
      gaps: ["External reputation does not establish who operated the address or the precise physical location of a person.", "Provider coverage and freshness may be incomplete."],
      contradictions: [],
      count: Math.max(count, metadata.urlscanResultCount),
      threatIntelLevel: level,
      metadata
    };
  }
  if (count <= 0 || !rows.length) {
    return { status: "unverified", summary: "The connector returned no event rows for the selected query.", supportedFindings: [], gaps: ["No event records were returned for the selected query."], contradictions: [], count };
  }
  let matches = 0;
  let entityMatches = 0;
  let outOfWindow = 0;
  let missingTime = 0;
  let authFailures = false;
  let authSuccess = false;
  let processExecution = false;
  let privilegeChange = false;
  let malwareFinding = false;
  const matchedEvents = [];
  for (const row of rows) {
    const item = safeObject(row);
    const hostValue = item.host ?? item.hostname ?? item.computer_name;
    const userValue = item.username ?? item.user ?? item.account;
    const hostMatch = context.host && normalizeText(hostValue) === normalizeText(context.host);
    const userMatch = context.username && normalizeText(userValue) === normalizeText(context.username);
    const rowIps = [item.source_ip, item.destination_ip, item.sourceIp, item.destinationIp, item.src_ip, item.dst_ip, item.ip].map(normalizeIpAddress).filter(Boolean);
    const ipMatch = [context.sourceIp, context.destinationIp].filter(Boolean).some(ip => rowIps.includes(ip));
    if (hostMatch || userMatch || ipMatch) {
      entityMatches++;
      const timeValue = item.observed_at ?? item.observedAt ?? item.timestamp ?? item.time;
      const eventTime = eventTimestamp(timeValue);
      const windowStart = context.startTime ? Date.parse(context.startTime) : Number.NaN;
      const windowEnd = context.endTime ? Date.parse(context.endTime) : Number.NaN;
      if (Number.isFinite(windowStart) && Number.isFinite(windowEnd) && Number.isFinite(eventTime)) {
        if (eventTime < windowStart || eventTime > windowEnd) { outOfWindow++; continue; }
      } else if (Number.isFinite(windowStart) && Number.isFinite(windowEnd)) {
        missingTime++;
        continue;
      }
      matches++;
      const eventText = normalizeText([item.event_type, item.eventType, item.type, item.message, item.event_id, item.eventId, item.process_name, item.processName, item.process, item.parentProcess, item.command_line, item.commandLine, item.finding, item.filePath, item.fileHash].filter(Boolean).join(" "));
      const categories = [];
      if (/fail|4625|failed_login/.test(eventText)) { authFailures = true; categories.push("auth_failure"); }
      if (/success|4624|successful_login/.test(eventText)) { authSuccess = true; categories.push("auth_success"); }
      if (/powershell|wscript|cscript|mshta|scriptblock|process_create|4688|4104/.test(eventText)) { processExecution = true; categories.push("suspicious_execution"); }
      if (/4728|4732|4756|4672|group_member_added|privilege/.test(eventText)) { privilegeChange = true; categories.push("privilege_change"); }
      if (/malware|infected|quarantined|yara|clamav|virus|trojan|ransomware|threat_detected|malicious_file/.test(eventText)) { malwareFinding = true; categories.push("malware_finding"); }
      if (["suricata", "zeek"].includes(action.tool)) categories.push("network_activity");
      matchedEvents.push({
        time: Number.isFinite(eventTime) ? new Date(eventTime).toISOString() : null,
        verified: true,
        verificationNote: "Entity and investigation time-window match established by a read-only connector query.",
        source: stringValue(item.source) ?? action.tool,
        eventType: stringValue(item.event_type ?? item.eventType ?? item.type) ?? "unknown",
        eventId: stringValue(item.event_id ?? item.eventId),
        host: stringValue(hostValue),
        username: stringValue(userValue),
        sourceIp: normalizeIpAddress(item.source_ip ?? item.sourceIp ?? item.src_ip ?? item.ip),
        destinationIp: normalizeIpAddress(item.destination_ip ?? item.destinationIp ?? item.dst_ip),
        process: stringValue(item.process_name ?? item.processName ?? item.process),
        parentProcess: stringValue(item.parentProcess ?? item.parent_process),
        finding: stringValue(item.finding ?? item.signature ?? item.ruleName),
        categories
      });
      if (matchedEvents.length >= 50) break;
    }
  }
  const exact = matches > 0;
  const signals = {
    authFailures: exact && authFailures,
    authSuccess: exact && authSuccess,
    processExecution: exact && processExecution,
    privilegeChange: exact && privilegeChange,
    malwareFinding: exact && malwareFinding,
    networkTelemetry: exact && ["suricata", "zeek"].includes(action.tool)
  };
  const supportedFindings = exact ? [matches + " returned event row(s) matched one or more original incident entities."] : [];
  if (signals.authFailures) supportedFindings.push("Matching telemetry contains failed authentication activity.");
  if (signals.authSuccess) supportedFindings.push("Matching telemetry contains successful authentication activity.");
  if (signals.processExecution) supportedFindings.push("Matching telemetry contains process or script execution indicators.");
  if (signals.privilegeChange) supportedFindings.push("Matching telemetry contains a privilege or group-change indicator.");
  if (signals.malwareFinding) supportedFindings.push("Matching telemetry contains a malware or file-detection indicator.");
  if (signals.networkTelemetry) supportedFindings.push("A network telemetry source returned matching incident context.");
  return {
    status: exact ? "consistent" : "partial",
    summary: exact ? matches + " returned event row(s) match the incident host, account or IP context." : "Connector returned events, but exact incident-entity matching was not established.",
    supportedFindings,
    gaps: exact
      ? ["Source authenticity and the security meaning of each matching event still require analyst validation.", ...(missingTime ? [missingTime + " matching row(s) did not expose a timestamp for window verification."] : [])]
      : outOfWindow ? ["Matching entities were present, but their event timestamps fell outside the investigation window."]
      : missingTime ? ["Matching entities were present, but event timestamps were unavailable for the requested time window."]
      : entityMatches ? ["Matching entities were present, but time-window verification was incomplete."] : ["No exact host, account or IP match was found in returned rows."],
    contradictions: [],
    count,
    signals,
    matchedEvents
  };
}

function eventTimestamp(value) {
  if (typeof value === "number") return Math.abs(value) <= 8.64e15 ? value : Number.NaN;
  if (typeof value === "string") {
    if (/^\d{10}$/.test(value)) return Number(value) * 1000;
    if (/^\d{13}$/.test(value)) return Number(value);
    return Date.parse(value);
  }
  return Number.NaN;
}

function hasFailureThenSuccess(timeline) {
  const failures = timeline.filter(item => item.verified === true && item.categories.includes("auth_failure") && item.username && Number.isFinite(eventTimestamp(item.time)));
  const successes = timeline.filter(item => item.verified === true && item.categories.includes("auth_success") && item.username && Number.isFinite(eventTimestamp(item.time)));
  return successes.some(success => failures.some(failure =>
    normalizeText(failure.username) === normalizeText(success.username) &&
    (!failure.host || !success.host || normalizeText(failure.host) === normalizeText(success.host)) &&
    eventTimestamp(failure.time) < eventTimestamp(success.time)
  ));
}

function buildAttackChain(timeline) {
  const ordered = [...timeline].sort((a, b) => eventTimestamp(a.time) - eventTimestamp(b.time));
  const chain = [];
  const add = (key, label) => { if (!chain.some(item => item.key === key)) chain.push({ key, label }); };
  for (const event of ordered) {
    for (const category of event.categories) {
      if (category === "auth_failure") add(category, "Credential access attempts");
      else if (category === "auth_success") add(category, "Successful authentication");
      else if (category === "privilege_change") add(category, "Privilege or group change");
      else if (category === "suspicious_execution") add(category, "Suspicious process or script execution");
      else if (category === "malware_finding") add(category, "Malware or file detection");
      else if (category === "network_activity") add(category, "Correlated network activity");
    }
  }
  return chain;
}

function deriveRootCause(timeline, evidence) {
  const verifiedTimeline = timeline.filter(item => item.verified === true);
  const categories = new Set(verifiedTimeline.flatMap(item => item.categories));
  const accountSequence = hasFailureThenSuccess(verifiedTimeline);
  const distinctSources = new Set(evidence.filter(item => item.review?.status === "consistent").map(item => item.tool)).size;
  let summary = "A single root cause is not established from the available evidence. Continue collecting independent telemetry and validate the original alert.";
  let confidence = "low";
  if (accountSequence) {
    summary = "Possible credential-based account compromise: failed authentication attempts were followed by a successful logon for the same account. This is a suspicious sequence, not proof that the account was taken over.";
    confidence = distinctSources >= 2 ? "high" : "moderate";
  } else if (categories.has("malware_finding")) {
    summary = "A malware or file-detection finding was observed on the matched host. The initial delivery vector and whether execution succeeded remain unverified.";
    confidence = distinctSources >= 2 ? "moderate" : "low";
  } else if (categories.has("privilege_change")) {
    summary = "A privilege or group-membership change was observed. The authorization context and whether it followed a compromise remain unverified.";
    confidence = distinctSources >= 2 ? "moderate" : "low";
  } else if (categories.has("suspicious_execution")) {
    summary = "Suspicious process or script execution was observed. Review the parent process, command line and initiating account to determine the likely entry point.";
    confidence = distinctSources >= 2 ? "moderate" : "low";
  } else if (categories.has("network_activity")) {
    summary = "A network telemetry source returned activity matching the incident context. Reputation and network ownership can guide triage, but malicious communication is not confirmed.";
    confidence = distinctSources >= 2 ? "moderate" : "low";
  } else if (categories.has("auth_failure")) {
    summary = "Failed authentication activity was observed, but a successful follow-on logon or account compromise was not established.";
    confidence = "low";
  }
  return {
    summary,
    confidence,
    corroboratingSources: distinctSources,
    timelineEvents: verifiedTimeline.length,
    caveats: ["Root-cause confidence is qualitative, not a probability.", "Missing or delayed telemetry can change the interpretation."]
  };
}

export function applyEvidenceToState(state, action, review) {
  state.visited.add(action.actionKey);
  state.evidence.push({ tool: action.tool, goal: action.goal, indicator: action.input?.indicator ?? null, rationale: action.rationale, utility: action.utility, utilityBreakdown: action.utilityBreakdown, review });
  const latest = state.evidence[state.evidence.length - 1];
  const toolId = action.tool;
  for (const event of asArray(review.matchedEvents)) {
    const item = safeObject(event);
    const eventKey = item.eventId ? "id:" + item.source + ":" + item.eventId : [item.time, item.source, item.eventType, item.host, item.username, item.sourceIp, item.destinationIp].join("|");
    const existingIndex = state.timeline.findIndex(existing => (existing.eventId ? "id:" + existing.source + ":" + existing.eventId : [existing.time, existing.source, existing.eventType, existing.host, existing.username, existing.sourceIp, existing.destinationIp].join("|")) === eventKey);
    if (existingIndex < 0) state.timeline.push(item);
    else if (item.verified === true && state.timeline[existingIndex].verified !== true) state.timeline[existingIndex] = { ...state.timeline[existingIndex], ...item };
  }
  state.timeline.sort((a, b) => {
    const left = eventTimestamp(a.time), right = eventTimestamp(b.time);
    if (!Number.isFinite(left) && !Number.isFinite(right)) return 0;
    if (!Number.isFinite(left)) return 1;
    if (!Number.isFinite(right)) return -1;
    return left - right;
  });
  if (state.timeline.length > 100) state.timeline = state.timeline.slice(-100);
  state.attackChain = buildAttackChain(state.timeline.filter(item => item.verified === true));
  state.flags.accountCompromiseSequence = hasFailureThenSuccess(state.timeline);
  state.rootCause = deriveRootCause(state.timeline, state.evidence);
  if (toolId === "virustotal" || toolId === "abuseipdb" || toolId === "urlscan") {
    if (review.threatIntelLevel === "high_risk_signal") state.flags.highRiskIndicator = true;
    if (review.threatIntelLevel === "suspicious_signal") state.flags.highRiskIndicator = true;
  }
  const signals = safeObject(review.signals);
  if (signals.authFailures === true) state.flags.authEventsFound = true;
  if (signals.authSuccess === true) state.flags.authSuccessFound = true;
  if (signals.processExecution === true) state.flags.processObserved = true;
  if (signals.privilegeChange === true) state.flags.privilegeObserved = true;
  if (signals.malwareFinding === true) state.flags.malwareObserved = true;
  if (signals.networkTelemetry === true) state.flags.networkEvidenceFound = true;
  for (const hypothesis of state.hypotheses) {
    if (review.status === "unverified") continue;
    if (hypothesis.id === "known_indicator" && ["high_risk_signal", "suspicious_signal"].includes(review.threatIntelLevel)) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    } else if (hypothesis.id === "credential_attack" && state.flags.authEventsFound) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    } else if (hypothesis.id === "account_compromise" && state.flags.accountCompromiseSequence) {
      hypothesis.status = "supported"; hypothesis.confidence = state.rootCause.confidence || "moderate";
    } else if (hypothesis.id === "suspicious_execution" && state.flags.processObserved) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    } else if (hypothesis.id === "privilege_change" && state.flags.privilegeObserved) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    } else if (hypothesis.id === "malware_artifact" && state.flags.malwareObserved) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    } else if (hypothesis.id === "malicious_network" && state.flags.networkEvidenceFound) {
      hypothesis.status = "supported"; hypothesis.confidence = "moderate";
    }
    if (hypothesis.status === "supported" && !hypothesis.evidence.includes(toolId)) hypothesis.evidence.push(toolId);
  }
  state.decisionLog.push({ step: state.evidence.length, selectedTool: toolId, utility: action.utility, goal: action.goal, rationale: action.rationale, utilityBreakdown: action.utilityBreakdown, resultStatus: review.status, resultCount: review.count });
  return latest;
}

export function shouldStop(state, limits = {}) {
  const maxSteps = Number(limits.maxSteps) || 8;
  const maxDurationMs = Number(limits.maxDurationMs) || 45_000;
  if (state.evidence.length >= maxSteps) return "max_steps_reached";
  if (Date.now() - state.startedAt >= maxDurationMs) return "time_budget_reached";
  return null;
}

export function deterministicConclusion(state) {
  const context = state.context;
  const supported = state.hypotheses.filter(item => item.status === "supported");
  const pending = state.hypotheses.filter(item => item.status !== "supported");
  const toolNames = [...new Set(state.evidence.map(item => item.tool))];
  const lines = [
    "SentinelX completed a code-driven, read-only investigation. This assessment is a triage aid, not proof of compromise.",
    "",
    "Incident context:",
    "- " + (context.caseTitle || context.prompt.slice(0, 180) || "On-demand security investigation"),
    "- Host: " + (context.host || "not identified in supplied context"),
    "- Account: " + (context.username || "not identified in supplied context"),
    "- Severity: " + context.severity,
    ...(context.riskScore !== null ? ["- SentinelX risk score: " + context.riskScore + "/100 (" + (context.riskLabel || "unclassified") + "; heuristic, not a probability)."] : []),
    ...(context.ruleKey ? ["- Detection rule: " + context.ruleKey] : []),
    "- Source IP: " + (context.sourceIp || "not identified in supplied context"),
    "- Destination IP: " + (context.destinationIp || "not identified in supplied context"),
    "- Time window: " + (context.startTime && context.endTime ? context.startTime + " to " + context.endTime : "not specified"),
    "- Event types: " + (context.eventTypes.join(", ") || "not identified"),
    "- Read-only tool queries: " + state.evidence.length + " across " + (toolNames.join(", ") || "no connected tools"),
    "- Cached workspace threat-intelligence results: " + context.cachedThreatIntel.length,
    "",
    "Hypothesis assessment:"
  ];
  for (const item of supported) lines.push("- Supported by retrieved signals (not confirmed): " + item.label + (item.evidence.length ? " [" + item.evidence.join(", ") + "]" : ""));
  for (const item of pending) lines.push("- Not established: " + item.label + ".");
  const providerEvidence = state.evidence.filter(item => item.review?.metadata);
  if (providerEvidence.length) {
    lines.push("", "External indicator intelligence (reputation signal, not proof):");
    for (const item of providerEvidence.slice(0, 6)) {
      const metadata = safeObject(item.review.metadata);
      const details = [
        metadata.country ? "country " + metadata.country + " (registration/geolocation estimate)" : "",
        metadata.networkOwner ? "network owner/ISP " + metadata.networkOwner : "",
        metadata.network ? "network " + metadata.network : "",
        metadata.asn !== null && metadata.asn !== undefined ? "AS" + metadata.asn : "",
        metadata.usageType ? "usage type " + metadata.usageType : "",
        metadata.domain ? "provider domain " + metadata.domain : "",
        metadata.reputation !== null && metadata.reputation !== undefined ? "VirusTotal reputation " + metadata.reputation : "",
        metadata.abuseConfidenceScore !== null && metadata.abuseConfidenceScore !== undefined ? "AbuseIPDB " + metadata.abuseConfidenceScore + "/100" : "",
        metadata.totalReports !== null && metadata.totalReports !== undefined ? "Abuse reports " + metadata.totalReports : "",
        metadata.maliciousCount || metadata.suspiciousCount ? "VirusTotal " + metadata.maliciousCount + " malicious / " + metadata.suspiciousCount + " suspicious detections" : "",
        metadata.urlscanResultCount ? "URLScan " + metadata.urlscanResultCount + " result(s)" : ""
      ].filter(Boolean);
      lines.push("- " + String(item.indicator ?? "indicator") + ": " + (details.join("; ") || "provider metadata returned") + ".");
    }
    lines.push("- Provider country is not the precise physical location of the operator; provider ownership does not identify the attacker.");
  }
  lines.push("", "Root-cause assessment:");
  lines.push("- " + String(state.rootCause?.summary ?? "No root cause established."));
  lines.push("- Qualitative confidence: " + String(state.rootCause?.confidence ?? "low") + "; corroborating sources: " + String(state.rootCause?.corroboratingSources ?? 0) + ".");
  if (state.attackChain.length) {
    lines.push("", "Observed attack progression (ordered by event time where available):");
    state.attackChain.forEach((item, index) => lines.push((index + 1) + ". " + item.label));
  }
  if (state.timeline.length) {
    lines.push("", "Matched event timeline:");
    for (const event of state.timeline.slice(0, 15)) {
      const parts = [
        event.time || "time unavailable",
        event.verified === true ? "matched telemetry" : "original case event; uncorroborated",
        event.source || "source unknown",
        event.eventType || "event",
        event.host ? "host " + event.host : "",
        event.username ? "user " + event.username : "",
        event.sourceIp ? "source IP " + event.sourceIp : "",
        event.destinationIp ? "destination IP " + event.destinationIp : "",
        event.categories?.length ? event.categories.join(", ") : ""
      ].filter(Boolean);
      lines.push("- " + parts.join(" | "));
    }
  }
  lines.push("- Timeline contains matched event summaries only; it does not prove the full attack chain or initial access vector.");
  if (context.cachedThreatIntel.length) {
    lines.push("", "Previously consented workspace threat intelligence:");
    for (const item of context.cachedThreatIntel.slice(0, 5)) {
      const payload = safeObject(item);
      const providers = safeObject(payload.providers);
      const assessment = safeObject(providers.assessment);
      const vt = safeObject(providers.virusTotal);
      const abuse = safeObject(providers.abuseIpDb);
      const stats = safeObject(vt.analysisStats);
      const detail = [
        vt.country || abuse.country ? "country " + (vt.country || abuse.country) + " (estimate)" : "",
        vt.networkOwner || abuse.networkOwner ? "network owner " + (vt.networkOwner || abuse.networkOwner) : "",
        vt.asn ? "AS" + vt.asn : "",
        abuse.abuseConfidenceScore !== null && abuse.abuseConfidenceScore !== undefined ? "AbuseIPDB " + abuse.abuseConfidenceScore + "/100" : "",
        vt.analysisStats && typeof vt.analysisStats === "object" ? "VirusTotal malicious " + (stats.malicious ?? 0) + ", suspicious " + (stats.suspicious ?? 0) : ""
      ].filter(Boolean);
      lines.push("- " + String(payload.indicator ?? "indicator") + ": " + String(assessment.level ?? "provider data available") + (detail.length ? "; " + detail.join("; ") : "") + " (cached; reputation signal only).");
    }
    lines.push("- Provider country is not a precise attacker location; network owner does not establish attacker identity.");
  }
  lines.push("", "Evidence gaps:");
  const gaps = [...new Set(state.evidence.flatMap(item => item.review.gaps ?? []))].slice(0, 8);
  if (!gaps.length) gaps.push("No connected read-only source returned corroborating evidence.");
  for (const gap of gaps) lines.push("- " + gap);
  lines.push("", "Recommended next steps:");
  lines.push("- Validate the matching raw events and affected account/host with the SOC analyst.");
  lines.push("- Correlate any confirmed indicators with independent telemetry and asset criticality.");
  lines.push("- Preserve relevant logs and evidence before any response action.");
  lines.push("- No containment, remediation or configuration change was executed by this agent.");
  lines.push("", "Stop reason: " + (state.stopReason || "no_remaining_actions") + ".");
  return lines.join("\n");
}
