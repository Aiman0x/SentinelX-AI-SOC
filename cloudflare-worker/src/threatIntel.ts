import { currentUser, type AuthEnv } from "./auth";
import { isPublicIpAddress, normalizeIpAddress } from "./normalization.mjs";

type ThreatIntelEnv = AuthEnv & {
  INTEGRATION_CONFIGS: KVNamespace;
  CONFIG_ENCRYPTION_KEY: string;
};
type ThreatIntelActor = { id: string; organization_id: string; role: string };
type ThreatIntelConfig = {
  virusTotalApiKey: string;
  abuseIpDbApiKey: string;
  allowExternalLookups: boolean;
};
type ProviderResult = Record<string, unknown> & { status: string; checkedAt: string };
type EventRow = {
  id: string;
  event_id: string;
  host: string | null;
  observed_at: string;
  source_ip: string | null;
  destination_ip: string | null;
};

const enc = new TextEncoder();
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
});
const configKey = (orgId: string) => orgId + ":threat-intel:shared";
const nowIso = () => new Date().toISOString();
const plusMinutes = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();
const plusHours = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();
const b64 = (value: Uint8Array) => btoa(String.fromCharCode(...value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const unb64 = (value: string) => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));

async function cryptoKey(secret: string, usage: KeyUsage[]) {
  if (!/^[0-9a-f]{64}$/i.test(secret)) throw new Error("Threat-intelligence encryption is not configured.");
  const bytes = Uint8Array.from(secret.match(/.{2}/g)!, part => parseInt(part, 16));
  return crypto.subtle.importKey("raw", bytes, { name: "AES-GCM" }, false, usage);
}
async function seal(value: ThreatIntelConfig, secret: string, aad: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await cryptoKey(secret, ["encrypt"]);
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(value)));
  return JSON.stringify({ iv: b64(iv), data: b64(new Uint8Array(cipher)) });
}
async function unseal(value: string, secret: string, aad: string): Promise<ThreatIntelConfig> {
  const envelope = JSON.parse(value) as { iv: string; data: string };
  const key = await cryptoKey(secret, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(envelope.iv), additionalData: enc.encode(aad) }, key, unb64(envelope.data));
  const parsed = JSON.parse(new TextDecoder().decode(plain)) as Partial<ThreatIntelConfig>;
  return {
    virusTotalApiKey: typeof parsed.virusTotalApiKey === "string" ? parsed.virusTotalApiKey : "",
    abuseIpDbApiKey: typeof parsed.abuseIpDbApiKey === "string" ? parsed.abuseIpDbApiKey : "",
    allowExternalLookups: parsed.allowExternalLookups === true
  };
}
async function loadConfig(env: ThreatIntelEnv, orgId: string): Promise<ThreatIntelConfig | null> {
  const key = configKey(orgId);
  const raw = await env.INTEGRATION_CONFIGS.get(key);
  if (!raw) return null;
  return unseal(raw, env.CONFIG_ENCRYPTION_KEY, key);
}
async function audit(env: ThreatIntelEnv, orgId: string, actorId: string | null, actorType: string, eventType: string, target: string, details: Record<string, unknown>, outcome = "Started") {
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO audit_logs(id,org_id,actor_id,actor_type,event_type,target_id,details,outcome) VALUES(?,?,?,?,?,?,?,?)")
    .bind(id, orgId, actorId, actorType, eventType, target, JSON.stringify(details), outcome).run();
  return id;
}
async function finishAudit(env: ThreatIntelEnv, id: string, orgId: string, outcome: string, details: Record<string, unknown>) {
  await env.DB.prepare("UPDATE audit_logs SET outcome=?,details=? WHERE id=? AND org_id=?")
    .bind(outcome, JSON.stringify(details), id, orgId).run();
}
async function digest(value: string) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(value))), b => b.toString(16).padStart(2, "0")).join("");
}
function text(value: unknown, max = 200): string | null {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const result = String(value).trim().slice(0, max);
  return result || null;
}
function numeric(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
function unixDate(value: unknown): string | null {
  const n = numeric(value);
  if (n === null || n <= 0) return null;
  const date = new Date(n * 1000);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}
async function fetchProvider(url: string, headers: Record<string, string>): Promise<{ status: string; data: any; httpStatus: number | null }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    const response = await fetch(url, { method: "GET", headers, signal: controller.signal, redirect: "manual" });
    if (response.status === 404) return { status: "not_found", data: null, httpStatus: 404 };
    if (response.status === 429) return { status: "rate_limited", data: null, httpStatus: 429 };
    if (!response.ok) return { status: "provider_error", data: null, httpStatus: response.status };
    const raw = await response.text();
    if (raw.length > 1_000_000) return { status: "invalid_response", data: null, httpStatus: response.status };
    try { return { status: "success", data: raw ? JSON.parse(raw) : null, httpStatus: response.status }; }
    catch { return { status: "invalid_response", data: null, httpStatus: response.status }; }
  } catch (error) {
    return { status: error instanceof Error && error.name === "AbortError" ? "timeout" : "network_error", data: null, httpStatus: null };
  } finally {
    clearTimeout(timeout);
  }
}
async function lookupVirusTotal(ip: string, apiKey: string): Promise<ProviderResult> {
  const checkedAt = nowIso();
  const result = await fetchProvider("https://www.virustotal.com/api/v3/ip_addresses/" + encodeURIComponent(ip), {
    "x-apikey": apiKey, Accept: "application/json"
  });
  if (result.status !== "success") return { status: result.status, httpStatus: result.httpStatus, checkedAt };
  const attributes = result.data?.data?.attributes;
  if (!attributes || typeof attributes !== "object") return { status: "invalid_response", checkedAt };
  const stats = attributes.last_analysis_stats && typeof attributes.last_analysis_stats === "object" ? attributes.last_analysis_stats : {};
  return {
    status: "success", checkedAt,
    country: text(attributes.country, 8),
    asn: numeric(attributes.asn),
    networkOwner: text(attributes.as_owner, 180),
    network: text(attributes.network, 80),
    reputation: numeric(attributes.reputation),
    lastAnalysisAt: unixDate(attributes.last_analysis_date),
    analysisStats: {
      malicious: numeric(stats.malicious) ?? 0,
      suspicious: numeric(stats.suspicious) ?? 0,
      harmless: numeric(stats.harmless) ?? 0,
      undetected: numeric(stats.undetected) ?? 0
    }
  };
}
async function lookupAbuseIpDb(ip: string, apiKey: string): Promise<ProviderResult> {
  const checkedAt = nowIso();
  const url = "https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodeURIComponent(ip) + "&maxAgeInDays=90";
  const result = await fetchProvider(url, { Key: apiKey, Accept: "application/json" });
  if (result.status !== "success") return { status: result.status, httpStatus: result.httpStatus, checkedAt };
  const data = result.data?.data;
  if (!data || typeof data !== "object") return { status: "invalid_response", checkedAt };
  return {
    status: "success", checkedAt,
    country: text(data.countryCode, 8),
    networkOwner: text(data.isp, 180),
    domain: text(data.domain, 180),
    usageType: text(data.usageType, 100),
    abuseConfidenceScore: numeric(data.abuseConfidenceScore),
    totalReports: numeric(data.totalReports),
    distinctReporters: numeric(data.numDistinctUsers),
    lastReportedAt: text(data.lastReportedAt, 40),
    isWhitelisted: typeof data.isWhitelisted === "boolean" ? data.isWhitelisted : null
  };
}
function assess(vt: ProviderResult, abuse: ProviderResult) {
  const vtStats = vt.analysisStats && typeof vt.analysisStats === "object" ? vt.analysisStats as Record<string, unknown> : {};
  const malicious = numeric(vtStats.malicious) ?? 0;
  const suspicious = numeric(vtStats.suspicious) ?? 0;
  const abuseScore = numeric(abuse.abuseConfidenceScore) ?? 0;
  const successes = Number(vt.status === "success") + Number(abuse.status === "success");
  const signals: string[] = [];
  if (abuse.status === "success" && abuseScore >= 75) signals.push("AbuseIPDB reports a high abuse-confidence score.");
  else if (abuse.status === "success" && abuseScore >= 25) signals.push("AbuseIPDB reports a moderate abuse-confidence score.");
  if (vt.status === "success" && malicious > 0) signals.push("VirusTotal reports malicious detections in its latest analysis.");
  if (vt.status === "success" && suspicious > 0) signals.push("VirusTotal reports suspicious detections in its latest analysis.");
  const level = abuseScore >= 75 || malicious >= 5 ? "high_risk_signal"
    : abuseScore >= 25 || malicious > 0 || suspicious > 0 ? "suspicious_signal"
    : successes > 0 ? "no_strong_negative_signal" : "insufficient_data";
  return {
    level,
    confidence: successes === 2 ? "two_provider_responses" : successes === 1 ? "single_provider_response" : "no_provider_response",
    signals,
    caveat: "Provider reputation is an external signal, not proof of malicious activity or attacker identity."
  };
}
async function queryProviderPair(config: ThreatIntelConfig, ip: string) {
  const [vt, abuse] = await Promise.all([
    config.virusTotalApiKey ? lookupVirusTotal(ip, config.virusTotalApiKey) : Promise.resolve({ status: "not_configured", checkedAt: nowIso() } as ProviderResult),
    config.abuseIpDbApiKey ? lookupAbuseIpDb(ip, config.abuseIpDbApiKey) : Promise.resolve({ status: "not_configured", checkedAt: nowIso() } as ProviderResult)
  ]);
  return { virusTotal: vt, abuseIpDb: abuse, assessment: assess(vt, abuse) };
}
function parsePayload(value: string): Record<string, unknown> {
  try { const parsed = JSON.parse(value); return parsed && typeof parsed === "object" ? parsed : {}; }
  catch { return {}; }
}

export async function handleThreatIntelRoute(request: Request, env: ThreatIntelEnv, path: string): Promise<Response | null> {
  if (!path.startsWith("/api/threat-intel/")) return null;
  const actor = await currentUser(request, env) as ThreatIntelActor | null;
  if (!actor) return json({ error: "Authentication required" }, 401);
  const canManage = actor.role === "owner" || actor.role === "admin";

  if (path === "/api/threat-intel/config" && request.method === "GET") {
    if (!env.CONFIG_ENCRYPTION_KEY || !env.INTEGRATION_CONFIGS) return json({ error: "Encrypted integration storage is not configured." }, 503);
    try {
      const config = await loadConfig(env, actor.organization_id);
      return json({
        configured: Boolean(config && (config.virusTotalApiKey || config.abuseIpDbApiKey)),
        virusTotalConfigured: Boolean(config?.virusTotalApiKey),
        abuseIpDbConfigured: Boolean(config?.abuseIpDbApiKey),
        allowExternalLookups: config?.allowExternalLookups === true,
        enabled: Boolean(config && config.allowExternalLookups && (config.virusTotalApiKey || config.abuseIpDbApiKey)),
        canManage
      });
    } catch { return json({ error: "Threat-intelligence settings could not be decrypted." }, 500); }
  }

  if (path === "/api/threat-intel/config" && request.method === "POST") {
    if (!canManage) return json({ error: "Workspace owner/admin permission required." }, 403);
    if (!env.CONFIG_ENCRYPTION_KEY || !env.INTEGRATION_CONFIGS) return json({ error: "Encrypted integration storage is not configured." }, 503);
    const contentLength = Number(request.headers.get("Content-Length"));
    if (Number.isFinite(contentLength) && contentLength > 4096) return json({ error: "Threat-intelligence settings payload is too large." }, 413);
    let body: Record<string, unknown>;
    try { body = await request.json() as Record<string, unknown>; } catch { return json({ error: "Invalid JSON." }, 400); }
    const suppliedVirusTotal = typeof body.virusTotalApiKey === "string" ? body.virusTotalApiKey.trim() : "";
    const suppliedAbuse = typeof body.abuseIpDbApiKey === "string" ? body.abuseIpDbApiKey.trim() : "";
    if (suppliedVirusTotal && (suppliedVirusTotal.length < 8 || suppliedVirusTotal.length > 512 || !/^[A-Za-z0-9._-]+$/.test(suppliedVirusTotal))) return json({ error: "VirusTotal API key format or length is invalid." }, 400);
    if (suppliedAbuse && (suppliedAbuse.length < 8 || suppliedAbuse.length > 512 || !/^[A-Za-z0-9._-]+$/.test(suppliedAbuse))) return json({ error: "AbuseIPDB API key format or length is invalid." }, 400);
    const key = configKey(actor.organization_id);
    let previous: ThreatIntelConfig = { virusTotalApiKey: "", abuseIpDbApiKey: "", allowExternalLookups: false };
    try { previous = await loadConfig(env, actor.organization_id) || previous; }
    catch { return json({ error: "Existing threat-intelligence settings could not be decrypted." }, 500); }
    const next: ThreatIntelConfig = {
      virusTotalApiKey: body.clearVirusTotal === true ? "" : suppliedVirusTotal || previous.virusTotalApiKey,
      abuseIpDbApiKey: body.clearAbuseIpDb === true ? "" : suppliedAbuse || previous.abuseIpDbApiKey,
      allowExternalLookups: body.allowExternalLookups === true
    };
    if (next.allowExternalLookups && !next.virusTotalApiKey && !next.abuseIpDbApiKey) return json({ error: "Connect at least one threat-intelligence provider before enabling external lookups." }, 400);
    let auditId: string;
    try {
      auditId = await audit(env, actor.organization_id, actor.id, "Workspace Administrator", "threat_intel_config_update", "workspace-threat-intel", {
        virusTotalKeyUpdated: Boolean(suppliedVirusTotal || body.clearVirusTotal === true),
        abuseIpDbKeyUpdated: Boolean(suppliedAbuse || body.clearAbuseIpDb === true),
        allowExternalLookups: next.allowExternalLookups
      });
    } catch { return json({ error: "Security audit could not be recorded; settings were not changed." }, 503); }
    try {
      await env.INTEGRATION_CONFIGS.put(key, await seal(next, env.CONFIG_ENCRYPTION_KEY, key));
      await finishAudit(env, auditId, actor.organization_id, "Success", {
        virusTotalConfigured: Boolean(next.virusTotalApiKey),
        abuseIpDbConfigured: Boolean(next.abuseIpDbApiKey),
        allowExternalLookups: next.allowExternalLookups
      });
      return json({ saved: true, configured: Boolean(next.virusTotalApiKey || next.abuseIpDbApiKey), virusTotalConfigured: Boolean(next.virusTotalApiKey), abuseIpDbConfigured: Boolean(next.abuseIpDbApiKey), allowExternalLookups: next.allowExternalLookups });
    } catch {
      await finishAudit(env, auditId, actor.organization_id, "Failure", { reason: "Encrypted configuration storage failed" }).catch(() => undefined);
      return json({ error: "Threat-intelligence settings could not be saved." }, 500);
    }
  }

  if (path === "/api/threat-intel/test" && request.method === "POST") {
    if (!canManage) return json({ error: "Workspace owner/admin permission required." }, 403);
    let config: ThreatIntelConfig | null;
    try { config = await loadConfig(env, actor.organization_id); }
    catch { return json({ error: "Threat-intelligence settings could not be decrypted." }, 500); }
    if (!config || (!config.virusTotalApiKey && !config.abuseIpDbApiKey)) return json({ error: "Connect at least one provider first." }, 400);
    let auditId: string;
    try { auditId = await audit(env, actor.organization_id, actor.id, "Workspace Administrator", "threat_intel_connection_test", "8.8.8.8", { indicator: "public_test_ip", providers: [config.virusTotalApiKey ? "VirusTotal" : null, config.abuseIpDbApiKey ? "AbuseIPDB" : null].filter(Boolean) }); }
    catch { return json({ error: "Security audit could not be recorded; provider test was not run." }, 503); }
    const results = await queryProviderPair(config, "8.8.8.8");
    const ok = results.virusTotal.status === "success" || results.abuseIpDb.status === "success";
    await finishAudit(env, auditId, actor.organization_id, ok ? "Success" : "Failure", {
      indicator: "public_test_ip",
      virusTotalStatus: results.virusTotal.status,
      abuseIpDbStatus: results.abuseIpDb.status
    }).catch(() => undefined);
    return json({ ok, message: ok ? "At least one configured provider returned a valid response for the public test IP 8.8.8.8." : "No configured provider completed the test successfully.", results });
  }

  if (path === "/api/threat-intel/enrichments" && request.method === "GET") {
    const limit = Math.max(1, Math.min(100, Number(new URL(request.url).searchParams.get("limit")) || 25));
    const rows = await env.DB.prepare("SELECT id,payload_json,created_at,updated_at FROM soc_records WHERE org_id=? AND entity_type='threat_intel_enrichment' AND source_table='indicator_cache' ORDER BY updated_at DESC LIMIT ?")
      .bind(actor.organization_id, limit).all<{ id: string; payload_json: string; created_at: string; updated_at: string }>();
    const data = rows.results.map(row => ({ id: row.id, ...parsePayload(row.payload_json), createdAt: row.created_at, updatedAt: row.updated_at }));
    return json({ data, count: data.length });
  }

  return json({ error: "Method not allowed" }, 405);
}

export async function runScheduledThreatIntelEnrichment(env: ThreatIntelEnv): Promise<void> {
  if (!env.CONFIG_ENCRYPTION_KEY || !env.INTEGRATION_CONFIGS) return;
  const organizations = await env.DB.prepare("SELECT id FROM organizations WHERE is_active=1").all<{ id: string }>();
  for (const organization of organizations.results) {
    const orgId = organization.id;
    let config: ThreatIntelConfig | null = null;
    try { config = await loadConfig(env, orgId); } catch { continue; }
    if (!config?.allowExternalLookups || (!config.virusTotalApiKey && !config.abuseIpDbApiKey)) continue;

    let dailyLookups = 0;
    try {
      const usage = await env.DB.prepare("SELECT COUNT(*) AS total FROM audit_logs WHERE org_id=? AND actor_type='Automation' AND event_type='threat_intel_lookup' AND occurred_at>=strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours')")
        .bind(orgId).first<{ total: number }>();
      dailyLookups = Number(usage?.total ?? 0);
    } catch { continue; }
    if (dailyLookups >= 400) continue;
    const dailyRemaining = 400 - dailyLookups;

    let events: EventRow[];
    try {
      const result = await env.DB.prepare(
        "SELECT id,event_id,host,observed_at,source_ip,destination_ip FROM security_events " +
        "WHERE org_id=? AND received_at>=strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours') " +
        "AND (source_ip IS NOT NULL OR destination_ip IS NOT NULL) ORDER BY received_at DESC LIMIT 200"
      ).bind(orgId).all<EventRow>();
      events = result.results;
    } catch { continue; }

    const indicators = new Map<string, { eventCount: number; eventIds: string[]; eventIdSet: Set<string>; hosts: string[]; fields: string[]; firstObservedAt: string; lastObservedAt: string }>();
    for (const event of events) {
      for (const [field, raw] of [["source_ip", event.source_ip], ["destination_ip", event.destination_ip]] as Array<[string, string | null]>) {
        const ip = normalizeIpAddress(raw);
        if (!ip || !isPublicIpAddress(ip)) continue;
        const existing = indicators.get(ip);
        if (existing) {
          if (!existing.eventIdSet.has(event.event_id)) {
            existing.eventCount++;
            existing.eventIdSet.add(event.event_id);
            if (existing.eventIds.length < 20) existing.eventIds.push(event.event_id);
          }
          if (event.host && existing.hosts.length < 10 && !existing.hosts.includes(event.host)) existing.hosts.push(event.host);
          if (!existing.fields.includes(field)) existing.fields.push(field);
          if (event.observed_at < existing.firstObservedAt) existing.firstObservedAt = event.observed_at;
          if (event.observed_at > existing.lastObservedAt) existing.lastObservedAt = event.observed_at;
        } else {
          indicators.set(ip, {
            eventCount: 1, eventIds: [event.event_id], eventIdSet: new Set([event.event_id]), hosts: event.host ? [event.host] : [], fields: [field],
            firstObservedAt: event.observed_at, lastObservedAt: event.observed_at
          });
        }
      }
    }

    let processed = 0;
    const perRunLimit = Math.min(3, dailyRemaining);
    for (const [ip, context] of indicators) {
      if (processed >= perRunLimit) break;
      const now = nowIso();
      const leaseUntil = plusMinutes(5);
      const claimId = crypto.randomUUID();
      const initial = JSON.stringify({
        indicator: ip, type: "ip", status: "processing", leaseExpiresAt: leaseUntil,
        lookupStartedAt: now, expiresAt: leaseUntil
      });
      let claim;
      try {
        claim = await env.DB.prepare(
          "INSERT INTO soc_records(id,org_id,entity_type,source_table,source_record_id,case_id,payload_json) " +
          "VALUES(?,?, 'threat_intel_enrichment','indicator_cache',?,NULL,?) " +
          "ON CONFLICT(org_id,entity_type,source_table,source_record_id) DO UPDATE SET " +
          "id=excluded.id,payload_json=excluded.payload_json,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') " +
          "WHERE (json_extract(soc_records.payload_json,'$.status')='complete' AND json_extract(soc_records.payload_json,'$.expiresAt')<=?) " +
          "OR (json_extract(soc_records.payload_json,'$.status')='failed' AND json_extract(soc_records.payload_json,'$.retryAfter')<=?) " +
          "OR (json_extract(soc_records.payload_json,'$.status')='processing' AND json_extract(soc_records.payload_json,'$.leaseExpiresAt')<=?)"
        ).bind(claimId, orgId, ip, initial, now, now, now).run();
      } catch { continue; }
      if ((claim.meta?.changes ?? 0) !== 1) continue;
      processed++;

      const indicatorHash = await digest(ip);
      let auditId: string;
      try {
        auditId = await audit(env, orgId, null, "Automation", "threat_intel_lookup", indicatorHash, {
          indicatorHash, providers: [config.virusTotalApiKey ? "VirusTotal" : null, config.abuseIpDbApiKey ? "AbuseIPDB" : null].filter(Boolean),
          accessMode: "read_only", externalLookupAuthorized: true
        });
      } catch {
        const failed = JSON.stringify({ indicator: ip, type: "ip", status: "failed", error: "audit_unavailable", retryAfter: plusMinutes(10), expiresAt: plusMinutes(10) });
        await env.DB.prepare("UPDATE soc_records SET payload_json=?,updated_at=? WHERE id=? AND org_id=?")
          .bind(failed, nowIso(), claimId, orgId).run().catch(() => undefined);
        continue;
      }

      const results = await queryProviderPair(config, ip);
      const successes = Number(results.virusTotal.status === "success") + Number(results.abuseIpDb.status === "success");
      const providerFailure =
        (Boolean(config.virusTotalApiKey) && !["success", "not_found"].includes(results.virusTotal.status)) ||
        (Boolean(config.abuseIpDbApiKey) && !["success", "not_found"].includes(results.abuseIpDb.status));
      const payload = {
        indicator: ip, type: "ip", classification: "public",
        status: successes > 0 ? "complete" : "failed",
        context: {
          eventCount: context.eventCount, eventIds: context.eventIds,
          hosts: context.hosts, fields: context.fields,
          firstObservedAt: context.firstObservedAt, lastObservedAt: context.lastObservedAt
        },
        providers: results,
        enrichedAt: nowIso(),
        expiresAt: successes > 0 && !providerFailure ? plusHours(24) : plusMinutes(10),
        ...(successes > 0 ? {} : { retryAfter: plusMinutes(10), error: "no_provider_response" })
      };
      try {
        await env.DB.prepare("UPDATE soc_records SET payload_json=?,updated_at=? WHERE id=? AND org_id=? AND json_extract(payload_json,'$.status')='processing'")
          .bind(JSON.stringify(payload), nowIso(), claimId, orgId).run();
        await finishAudit(env, auditId, orgId, successes > 0 ? "Success" : "Failure", {
          indicatorHash, virusTotalStatus: results.virusTotal.status, abuseIpDbStatus: results.abuseIpDb.status,
          accessMode: "read_only", resultStored: true
        });
      } catch {
        await finishAudit(env, auditId, orgId, "Failure", { indicatorHash, reason: "result_persistence_failed" }).catch(() => undefined);
      }
    }
  }
}
