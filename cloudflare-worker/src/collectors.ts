import { currentUser } from "./auth";

interface CollectorEnv {
  DB: D1Database;
  INTEGRATION_CONFIGS: KVNamespace;
  ALLOWED_ORIGIN: string;
  CONFIG_ENCRYPTION_KEY: string;
}
type CollectorActor = { id: string; role: string; organization_id: string };
const supported = new Set(["sysmon", "clamav", "yara", "suricata", "zeek", "wazuh"]);
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
});
const id = () => crypto.randomUUID();
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const sha = async (value: string) => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
const allowedOrigin = (req: Request, env: CollectorEnv) => {
  const origin = req.headers.get("Origin") || "";
  return !origin || env.ALLOWED_ORIGIN.split(",").map(x => x.trim()).includes(origin);
};
async function readJson(req: Request, max = 32768): Promise<Record<string, unknown> | null> {
  const length = Number(req.headers.get("Content-Length"));
  if (Number.isFinite(length) && length > max) return null;
  const text = await req.text();
  if (text.length > max) return null;
  try { const value = JSON.parse(text); return value && typeof value === "object" && !Array.isArray(value) ? value : null; }
  catch { return null; }
}
async function admin(req: Request, env: CollectorEnv): Promise<CollectorActor | null> {
  const actor = await currentUser(req, env as Parameters<typeof currentUser>[1]);
  return actor && (actor.role === "owner" || actor.role === "admin") ? actor as CollectorActor : null;
}
async function createCollector(req: Request, env: CollectorEnv) {
  const actor = await admin(req, env);
  if (!actor) return json({ error: "Authentication required or admin permission missing" }, 403);
  const body = await readJson(req, 4096);
  const name = typeof body?.name === "string" ? body.name.trim().slice(0, 80) : "";
  const platform = typeof body?.platform === "string" ? body.platform : "";
  if (name.length < 2 || !["windows", "linux", "macos", "other"].includes(platform)) return json({ error: "A collector name and supported platform are required." }, 400);
  const collectorId = id();
  const token = "sxcol_" + collectorId.replace(/-/g, "") + "_" + b64(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO host_collectors(id,org_id,name,platform,token_hash) VALUES(?,?,?,?,?)")
    .bind(collectorId, actor.organization_id, name, platform, await sha(token)).run();
  return json({ created: true, collector: { id: collectorId, name, platform, createdAt: new Date().toISOString(), lastSeenAt: null, status: "pending" }, token, warning: "Copy this token now. It will not be shown again." }, 201);
}
async function listCollectors(req: Request, env: CollectorEnv) {
  const actor = await currentUser(req, env as Parameters<typeof currentUser>[1]);
  if (!actor) return json({ error: "Authentication required" }, 401);
  // Remove legacy revoked rows left by earlier versions so the list stays clean.
  const legacy = await env.DB.prepare("SELECT id FROM host_collectors WHERE org_id=? AND revoked_at IS NOT NULL")
    .bind(actor.organization_id).all<{id:string}>();
  for (const row of legacy.results) await removeCollector(env, row.id, actor.organization_id);
  const rows = await env.DB.prepare("SELECT id,name,platform,created_at,last_seen_at,is_paused FROM host_collectors WHERE org_id=? AND revoked_at IS NULL ORDER BY created_at DESC")
    .bind(actor.organization_id).all<{id:string;name:string;platform:string;created_at:string;last_seen_at:string|null;is_paused:number}>();
  return json({ collectors: rows.results.map(row => ({ id: row.id, name: row.name, platform: row.platform, createdAt: row.created_at, lastSeenAt: row.last_seen_at, status: row.is_paused ? "paused" : row.last_seen_at && Date.now() - Date.parse(row.last_seen_at) < 10 * 60_000 ? "online" : row.last_seen_at ? "stale" : "pending" })) });
}
async function removeCollector(env: CollectorEnv, collectorId: string, organizationId: string): Promise<boolean> {
  const row = await env.DB.prepare("SELECT id FROM host_collectors WHERE id=? AND org_id=?")
    .bind(collectorId, organizationId).first<{id:string}>();
  if (!row) return false;
  // Remove only health snapshots produced by this collector; leave other hosts' data intact.
  for (const integrationId of supported) {
    const key = organizationId + ":" + integrationId + ":health";
    const raw = await env.INTEGRATION_CONFIGS.get(key);
    if (!raw) continue;
    try {
      const health = JSON.parse(raw) as { sensorId?: string };
      if (health.sensorId === collectorId) await env.INTEGRATION_CONFIGS.delete(key);
    } catch { /* Ignore malformed health cache entries. */ }
  }
  await env.DB.prepare("DELETE FROM collector_integration_health WHERE collector_id=? AND org_id=?")
    .bind(collectorId, organizationId).run();
  await env.DB.prepare("DELETE FROM host_collectors WHERE id=? AND org_id=?")
    .bind(collectorId, organizationId).run();
  return true;
}
async function revokeCollector(req: Request, env: CollectorEnv, collectorId: string) {
  const actor = await admin(req, env);
  if (!actor) return json({ error: "Authentication required or admin permission missing" }, 403);
  const removed = await removeCollector(env, collectorId, actor.organization_id);
  return removed ? json({ removed: true }) : json({ error: "Collector not found" }, 404);
}
async function stopCollector(req: Request, env: CollectorEnv) {
  const authorization = req.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token.length < 40 || token.length > 256) return json({ error: "Collector authentication required" }, 401);
  const row = await env.DB.prepare("SELECT id,org_id FROM host_collectors WHERE token_hash=? AND revoked_at IS NULL")
    .bind(await sha(token)).first<{id:string;org_id:string}>();
  if (!row) return json({ error: "Invalid or already removed collector token" }, 401);
  await removeCollector(env, row.id, row.org_id);
  return json({ stopped: true, removed: true });
}
async function setCollectorPaused(req: Request, env: CollectorEnv, collectorId: string, paused: boolean) {
  const actor = await admin(req, env);
  if (!actor) return json({ error: "Authentication required or admin permission missing" }, 403);
  const result = await env.DB.prepare("UPDATE host_collectors SET is_paused=? WHERE id=? AND org_id=? AND revoked_at IS NULL")
    .bind(paused ? 1 : 0, collectorId, actor.organization_id).run();
  return result.meta.changes ? json({ paused }) : json({ error: "Collector not found or revoked" }, 404);
}

function decode64(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
}
async function decryptValues(envelopeText: string, secret: string, aad: string): Promise<Record<string, string>> {
  if (!/^[0-9a-fA-F]{64}$/.test(secret)) throw new Error("Encryption key unavailable");
  const keyBytes = Uint8Array.from(secret.match(/.{2}/g)!, x => parseInt(x, 16));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const envelope = JSON.parse(envelopeText) as { iv: string; data: string };
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decode64(envelope.iv), additionalData: new TextEncoder().encode(aad) }, key, decode64(envelope.data));
  return JSON.parse(new TextDecoder().decode(plain)) as Record<string, string>;
}
async function collectorContext(req: Request, env: CollectorEnv) {
  const authorization = req.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token.length < 40 || token.length > 256) return json({ error: "Collector authentication required" }, 401);
  const row = await env.DB.prepare("SELECT id,org_id,is_paused FROM host_collectors WHERE token_hash=? AND revoked_at IS NULL")
    .bind(await sha(token)).first<{id:string;org_id:string;is_paused:number}>();
  if (!row) return json({ error: "Invalid or revoked collector token" }, 401);
  return json({ organizationId: row.org_id, collectorId: row.id, paused: !!row.is_paused, scopes: ["telemetry:ingest"] });
}

async function collectorConfig(req: Request, env: CollectorEnv) {
  const authorization = req.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token.length < 40 || token.length > 256) return json({ error: "Collector authentication required" }, 401);
  const row = await env.DB.prepare("SELECT id,org_id,is_paused FROM host_collectors WHERE token_hash=? AND revoked_at IS NULL")
    .bind(await sha(token)).first<{id:string;org_id:string;is_paused:number}>();
  if (!row) return json({ error: "Invalid or revoked collector token" }, 401);
  if (!env.CONFIG_ENCRYPTION_KEY) return json({ error: "Secure configuration is unavailable" }, 503);
  const config: Record<string, Record<string, string>> = {};
  for (const integrationId of supported) {
    const storageKey = row.org_id + ":" + integrationId;
    const encrypted = await env.INTEGRATION_CONFIGS.get(storageKey);
    if (!encrypted) continue;
    try {
      const values = await decryptValues(encrypted, env.CONFIG_ENCRYPTION_KEY, storageKey);
      const safe = Object.fromEntries(Object.entries(values).filter(([key]) => !/(password|secret|token|api.?key|private.?key|credential)/i.test(key)));
      config[integrationId] = safe;
    } catch { /* Ignore an unreadable config; do not leak its contents. */ }
  }
  return json({ config, paused: !!row.is_paused, fetchedAt: new Date().toISOString() });
}

async function receiveHeartbeat(req: Request, env: CollectorEnv) {
  const authorization = req.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token.length < 40 || token.length > 256) return json({ error: "Collector authentication required" }, 401);
  const row = await env.DB.prepare("SELECT id,org_id,is_paused FROM host_collectors WHERE token_hash=? AND revoked_at IS NULL")
    .bind(await sha(token)).first<{id:string;org_id:string;is_paused:number}>();
  if (!row) return json({ error: "Invalid or revoked collector token" }, 401);
  if (row.is_paused) return json({ error: "Collector is paused", paused: true }, 423);
  const body = await readJson(req, 32768);
  if (!body || !Array.isArray(body.results) || body.results.length > 10) return json({ error: "Invalid heartbeat payload" }, 400);
  const observedAt = typeof body.observedAt === "string" && Number.isFinite(Date.parse(body.observedAt)) ? new Date(body.observedAt).toISOString() : new Date().toISOString();
  const accepted: string[] = [];
  for (const item of body.results) {
    if (!item || typeof item !== "object") continue;
    const result = item as Record<string, unknown>;
    const integrationId = typeof result.integrationId === "string" ? result.integrationId : "";
    if (!supported.has(integrationId)) continue;
    const status = ["healthy", "degraded", "unhealthy", "not_installed", "unknown"].includes(String(result.status)) ? String(result.status) : "unknown";
    const checks = Array.isArray(result.checks) ? result.checks.slice(0, 12).map(check => {
      const c = check && typeof check === "object" ? check as Record<string, unknown> : {};
      return { name: String(c.name || "check").slice(0, 60), status: ["pass","fail","warn","unknown"].includes(String(c.status)) ? String(c.status) : "unknown", detail: String(c.detail || "").slice(0, 240) };
    }) : [];
    const health = { ok: status === "healthy", status, message: "Host collector reported " + status + ".", checkedAt: observedAt, sensorId: row.id, checks, version: typeof result.version === "string" ? result.version.slice(0, 80) : null, metrics: result.metrics && typeof result.metrics === "object" ? result.metrics : {} };
    // Heartbeat health is telemetry, not configuration: keep it in D1 rather
    // than spending a KV put on every collector poll.
    await env.DB.prepare(
      "INSERT INTO collector_integration_health(org_id,collector_id,integration_id,health_json,checked_at) VALUES(?,?,?,?,?) " +
      "ON CONFLICT(org_id,collector_id,integration_id) DO UPDATE SET health_json=excluded.health_json,checked_at=excluded.checked_at"
    ).bind(row.org_id, row.id, integrationId, JSON.stringify(health), observedAt).run();
    accepted.push(integrationId);
  }
  await env.DB.prepare("UPDATE host_collectors SET last_seen_at=? WHERE id=?").bind(new Date().toISOString(), row.id).run();
  return json({ accepted, collectorId: row.id, receivedAt: new Date().toISOString() });
}
export async function handleCollectorRoute(req: Request, env: CollectorEnv, path: string): Promise<Response | null> {
  if (!path.startsWith("/api/collectors") && path !== "/api/collector/heartbeat" && path !== "/api/collector/config" && path !== "/api/collector/events" && path !== "/api/collector/context" && path !== "/api/collector/stop") return null;
  if (!allowedOrigin(req, env)) return json({ error: "Origin not allowed" }, 403);
  if (path === "/api/collector/context" && req.method === "GET") return collectorContext(req, env);
  if (path === "/api/collector/stop" && req.method === "POST") return stopCollector(req, env);
  if (path === "/api/collectors" && req.method === "POST") return createCollector(req, env);
  if (path === "/api/collectors" && req.method === "GET") return listCollectors(req, env);
  if (path === "/api/collector/heartbeat" && req.method === "POST") return receiveHeartbeat(req, env);
  if (path === "/api/collector/config" && req.method === "GET") return collectorConfig(req, env);
  const pauseMatch = path.match(/^\/api\/collectors\/([0-9a-f-]+)\/(pause|resume)$/);
  if (pauseMatch && req.method === "POST") return setCollectorPaused(req, env, pauseMatch[1], pauseMatch[2] === "pause");
  const match = path.match(/^\/api\/collectors\/([0-9a-f-]+)$/);
  if (match && req.method === "DELETE") return revokeCollector(req, env, match[1]);
  return json({ error: "Not found" }, 404);
}
