import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "../components/layout/PageHeader";
import { EmptyState, ErrorState, LoadingState } from "../components/common/EmptyState";
import { apiGet, apiPost, isBackendConfigured } from "../services/apiClient";
import { formatDateTime } from "../utils/formatDate";

type Enrichment = {
  id: string; indicator?: string; type?: string; status?: string; classification?: string;
  context?: { eventCount?: number; hosts?: string[]; fields?: string[]; firstObservedAt?: string; lastObservedAt?: string };
  providers?: { virusTotal?: { status?: string; data?: Record<string, unknown> }; abuseIpDb?: { status?: string; data?: Record<string, unknown> } };
  enrichedAt?: string; expiresAt?: string; error?: string; updatedAt?: string;
};
type Config = { configured: boolean; virusTotalConfigured: boolean; abuseIpDbConfigured: boolean; allowExternalLookups: boolean; enabled: boolean; canManage: boolean };
type TestResult = { ok: boolean; message: string; results?: Record<string, { status?: string; error?: string }> };
type LookupResult = { data: unknown; queriedAt: string };

export default function ThreatIntel() {
  const [items, setItems] = useState<Enrichment[]>([]);
  const [config, setConfig] = useState<Config | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [test, setTest] = useState<TestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [provider, setProvider] = useState("virustotal");
  const [indicatorType, setIndicatorType] = useState("ip");
  const [indicator, setIndicator] = useState("");
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState("");
  const [lookup, setLookup] = useState<LookupResult | null>(null);

  const load = useCallback(async () => {
    if (!isBackendConfigured) return;
    setLoading(true); setError("");
    try {
      const [cfg, result] = await Promise.all([
        apiGet<Config>("/api/threat-intel/config"),
        apiGet<{ data?: Enrichment[] }>("/api/threat-intel/enrichments?limit=50"),
      ]);
      setConfig(cfg); setItems(result.data ?? []);
    } catch (e) { setError(e instanceof Error ? e.message : "Threat intelligence data could not be loaded."); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const testProviders = async () => {
    setTesting(true); setTest(null); setError("");
    try { setTest(await apiPost<TestResult>("/api/threat-intel/test", {})); }
    catch (e) { setError(e instanceof Error ? e.message : "Provider test failed."); }
    finally { setTesting(false); }
  };
  const runLookup = async () => {
    setLookupBusy(true); setLookupError(""); setLookup(null);
    try {
      const result = await apiPost<LookupResult>(`/api/integrations/${provider}/query`, { type: indicatorType, indicator });
      setLookup(result);
    } catch (e) { setLookupError(e instanceof Error ? e.message : "Indicator lookup failed."); }
    finally { setLookupBusy(false); }
  };

  return <>
    <PageHeader title="Threat Intelligence" subtitle="Review public-IP enrichment, provider health and cached reputation evidence." />
    {!isBackendConfigured ? <div className="panel p-4 text-xs text-sx-warn">Configure the SentinelX backend to view workspace threat intelligence.</div> : <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel p-3"><div className="label">External lookups</div><strong className="text-sm">{config?.enabled ? "Enabled" : "Disabled"}</strong></div>
        <div className="panel p-3"><div className="label">VirusTotal</div><strong className="text-sm">{config?.virusTotalConfigured ? "Configured" : "Not configured"}</strong></div>
        <div className="panel p-3"><div className="label">AbuseIPDB</div><strong className="text-sm">{config?.abuseIpDbConfigured ? "Configured" : "Not configured"}</strong></div>
        <div className="panel p-3"><div className="label">Cached indicators</div><strong className="text-sm">{items.length}</strong></div>
      </div>
      <section className="panel mt-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div><h2 className="text-sm font-semibold">Provider status</h2><p className="mt-1 text-[11px] text-sx-mute">Test uses the public documentation test IP 8.8.8.8. API credentials are never displayed.</p></div>
          <div className="flex gap-2"><button className="btn btn-secondary btn-sm" onClick={() => void load()} disabled={loading}>Refresh</button><button className="btn btn-gold btn-sm" onClick={() => void testProviders()} disabled={!config?.canManage || !config.configured || testing}>{testing ? "Testing…" : "Test providers"}</button></div>
        </div>
        {test && <div className={`mt-3 rounded border p-3 text-xs ${test.ok ? "border-sx-ok/40 text-sx-ok" : "border-sx-warn/40 text-sx-warn"}`}>{test.message}<div className="mt-2 flex flex-wrap gap-3 text-[10px]">{Object.entries(test.results ?? {}).map(([name, value]) => <span key={name}>{name}: {value.status || "unknown"}</span>)}</div></div>}
        {!config?.enabled && <p className="mt-3 text-xs text-sx-warn">External lookups are disabled or no provider is configured. Configure keys and consent in Connect your tools → Threat Intelligence.</p>}
      </section>
      <section className="panel mt-4 space-y-3 p-4">
        <div><h2 className="text-sm font-semibold">On-demand indicator lookup</h2><p className="mt-1 text-[11px] text-sx-mute">Run an audited, read-only lookup using a connector you have already configured. Private, loopback and reserved IP addresses are blocked before external requests.</p></div>
        <div className="grid gap-3 sm:grid-cols-4">
          <label className="block text-xs text-sx-mute">Provider<select className="input mt-1 w-full" value={provider} onChange={e=>setProvider(e.target.value)}><option value="virustotal">VirusTotal</option><option value="abuseipdb">AbuseIPDB</option><option value="urlscan">URLScan</option></select></label>
          <label className="block text-xs text-sx-mute">Indicator type<select className="input mt-1 w-full" value={indicatorType} onChange={e=>setIndicatorType(e.target.value)}><option value="ip">IP address</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">File hash</option></select></label>
          <label className="block text-xs text-sx-mute sm:col-span-2">Indicator value<input className="input mt-1 w-full" value={indicator} onChange={e=>setIndicator(e.target.value)} maxLength={2048} placeholder="8.8.8.8 / example.com / SHA-256" /></label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-[10px] text-sx-mute">AbuseIPDB supports IP addresses only. Connector keys are read from encrypted backend storage.</span><button className="btn btn-primary btn-sm" disabled={lookupBusy || !indicator.trim()} onClick={()=>void runLookup()}>{lookupBusy ? "Looking up…" : "Run lookup"}</button></div>
        {lookupError && <p role="alert" className="text-xs text-sx-red">{lookupError}</p>}
        {lookup && <div className="rounded border border-sx-line bg-black/20 p-3"><div className="mb-2 flex flex-wrap justify-between gap-2 text-[10px] text-sx-mute"><span>Provider response · {provider}</span><span>{formatDateTime(lookup.queriedAt)}</span></div><pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words text-[11px]">{JSON.stringify(lookup.data,null,2)}</pre></div>}
      </section>
      <section className="mt-4 space-y-3">
        <div className="flex items-end justify-between gap-3"><div><h2 className="text-sm font-semibold">Recent indicator enrichments</h2><p className="text-[11px] text-sx-mute">Scheduled lookups of public IPs observed in this workspace's telemetry. Private and loopback addresses are not externally queried.</p></div><span className="mono text-[10px] text-sx-mute">{items.length} records</span></div>
        {loading ? <div className="panel"><LoadingState label="Loading threat-intelligence records…" /></div> : error ? <div className="panel"><ErrorState message={error} onRetry={() => void load()} /></div> : items.length === 0 ? <div className="panel"><EmptyState title="No enrichment records" description="No public-IP enrichment records are available. Enable authorized external lookups and wait for scheduled enrichment of observed telemetry." /></div> : (
          <div className="space-y-2">{items.map(item => <article key={item.id} className="panel p-4">
            <div className="flex flex-wrap items-start justify-between gap-2"><div><div className="mono text-sm text-sx-gold">{item.indicator || "Unknown indicator"}</div><div className="mt-1 text-[10px] text-sx-mute">{item.type || "IP"} · {item.classification || "unclassified"} · updated {formatDateTime(item.updatedAt || item.enrichedAt)}</div></div><span className={`rounded border px-2 py-1 text-[10px] ${item.status === "complete" ? "border-sx-ok/40 text-sx-ok" : item.status === "failed" ? "border-sx-red/40 text-sx-red" : "border-sx-line text-sx-mute"}`}>{item.status || "unknown"}</span></div>
            <div className="mt-3 grid gap-3 text-xs sm:grid-cols-3"><div><div className="label">Observed events</div>{item.context?.eventCount ?? 0}</div><div><div className="label">Hosts</div>{item.context?.hosts?.join(", ") || "—"}</div><div><div className="label">Observed fields</div>{item.context?.fields?.join(", ") || "—"}</div></div>
            <div className="mt-3 flex flex-wrap gap-2 text-[10px]"><span className="rounded border border-sx-line px-2 py-1">VirusTotal: {item.providers?.virusTotal?.status || "not queried"}</span><span className="rounded border border-sx-line px-2 py-1">AbuseIPDB: {item.providers?.abuseIpDb?.status || "not queried"}</span>{item.expiresAt && <span className="text-sx-mute">Cache expires {formatDateTime(item.expiresAt)}</span>}</div>
            {item.error && <p className="mt-2 text-[11px] text-sx-warn">Provider status: {item.error}</p>}
          </article>)}</div>
        )}
      </section>
    </>}
  </>;
}
