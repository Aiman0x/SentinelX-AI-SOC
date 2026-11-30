import { useEffect, useState, type FormEvent } from "react";
import { apiGet, apiPost, isBackendConfigured } from "../../services/apiClient";

type ConfigResponse = {
  configured: boolean;
  virusTotalConfigured: boolean;
  abuseIpDbConfigured: boolean;
  allowExternalLookups: boolean;
  enabled: boolean;
  canManage: boolean;
};
type Provider = {
  status: string;
  country?: string | null;
  asn?: number | null;
  networkOwner?: string | null;
  reputation?: number | null;
  abuseConfidenceScore?: number | null;
  totalReports?: number | null;
};
type Enrichment = {
  indicator: string;
  status: string;
  providers?: { virusTotal?: Provider; abuseIpDb?: Provider };
  assessment?: { level?: string; confidence?: string };
  updatedAt: string;
};
type TestResponse = {
  ok: boolean;
  message: string;
  results?: { virusTotal?: Provider; abuseIpDb?: Provider };
};

const providerStatus = (provider?: Provider) => provider?.status ?? "not_checked";
const statusText = (value: string) => value.replace(/_/g, " ");

export function ThreatIntelSettings() {
  const [config, setConfig] = useState<ConfigResponse | null>(null);
  const [virusTotalApiKey, setVirusTotalApiKey] = useState("");
  const [abuseIpDbApiKey, setAbuseIpDbApiKey] = useState("");
  const [clearVirusTotal, setClearVirusTotal] = useState(false);
  const [clearAbuseIpDb, setClearAbuseIpDb] = useState(false);
  const [allowExternalLookups, setAllowExternalLookups] = useState(false);
  const [enrichments, setEnrichments] = useState<Enrichment[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [testResult, setTestResult] = useState<TestResponse | null>(null);

  const load = async () => {
    if (!isBackendConfigured) return;
    const [settings, recent] = await Promise.all([
      apiGet<ConfigResponse>("/api/threat-intel/config"),
      apiGet<{ data: Enrichment[] }>("/api/threat-intel/enrichments?limit=5")
    ]);
    setConfig(settings);
    setAllowExternalLookups(settings.allowExternalLookups);
    setEnrichments(recent.data ?? []);
  };

  useEffect(() => {
    load().catch(e => setError(e instanceof Error ? e.message : "Could not load threat-intelligence settings."));
  }, []);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true); setError(""); setMessage(""); setTestResult(null);
    try {
      const result = await apiPost<ConfigResponse & { saved: boolean }>("/api/threat-intel/config", {
        virusTotalApiKey,
        abuseIpDbApiKey,
        allowExternalLookups,
        clearVirusTotal,
        clearAbuseIpDb
      });
      setConfig(result);
      setVirusTotalApiKey(""); setAbuseIpDbApiKey("");
      setClearVirusTotal(false); setClearAbuseIpDb(false);
      setMessage("Workspace threat-intelligence settings were encrypted and saved.");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not save threat-intelligence settings."); }
    finally { setBusy(false); }
  };

  const test = async () => {
    setBusy(true); setError(""); setMessage(""); setTestResult(null);
    try {
      const result = await apiPost<TestResponse>("/api/threat-intel/test", {});
      setTestResult(result);
      if (!result.ok) setError(result.message);
      else setMessage(result.message);
    } catch (e) { setError(e instanceof Error ? e.message : "Provider test failed."); }
    finally { setBusy(false); }
  };

  return <section className="rounded-lg border border-sx-line bg-sx-bg p-4 space-y-3">
    <div>
      <h3 className="text-sm font-semibold text-sx-ink">Workspace Threat Intelligence</h3>
      <p className="mt-1 text-[11px] text-sx-mute">Optional shared, read-only enrichment for public IP indicators using VirusTotal and AbuseIPDB.</p>
    </div>
    {!isBackendConfigured && <p className="text-xs text-sx-warn">Connect the SentinelX backend to configure threat intelligence.</p>}
    {config && <div className="space-y-2">
      <div className="grid gap-2 sm:grid-cols-2">
        <div className="rounded-lg border border-sx-line p-3">
          <div className="text-xs font-medium">VirusTotal</div>
          <div className="mt-1 text-[11px] text-sx-mute">{config.virusTotalConfigured ? "API key stored · hidden" : "Not configured"}</div>
        </div>
        <div className="rounded-lg border border-sx-line p-3">
          <div className="text-xs font-medium">AbuseIPDB</div>
          <div className="mt-1 text-[11px] text-sx-mute">{config.abuseIpDbConfigured ? "API key stored · hidden" : "Not configured"}</div>
        </div>
      </div>
      <p className="text-[11px] text-sx-mute">{config.enabled ? "Automatic external enrichment is enabled for this workspace." : "Automatic external enrichment is currently disabled."}</p>
    </div>}
    {config?.canManage ? <form onSubmit={save} className="space-y-3">
      <label className="block text-xs text-sx-mute">VirusTotal API key
        <input className="input mt-1" type="password" autoComplete="new-password" value={virusTotalApiKey} onChange={e => setVirusTotalApiKey(e.target.value)} placeholder={config.virusTotalConfigured ? "Saved key hidden — leave blank to keep it" : "Paste workspace VirusTotal API key"} disabled={busy} />
      </label>
      <label className="block text-xs text-sx-mute">AbuseIPDB API key
        <input className="input mt-1" type="password" autoComplete="new-password" value={abuseIpDbApiKey} onChange={e => setAbuseIpDbApiKey(e.target.value)} placeholder={config.abuseIpDbConfigured ? "Saved key hidden — leave blank to keep it" : "Paste workspace AbuseIPDB API key"} disabled={busy} />
      </label>
      <label className="flex items-start gap-2 rounded-lg border border-sx-line p-3 text-[11px] text-sx-mute">
        <input type="checkbox" className="mt-0.5" checked={allowExternalLookups} onChange={e => setAllowExternalLookups(e.target.checked)} disabled={busy} />
        <span><strong className="text-sx-ink">Authorize automatic external lookups.</strong> SentinelX may send syntactically valid, globally routable public IP addresses from this workspace's security events to the providers whose keys are configured. Private, loopback, link-local and documentation IPs are excluded. Do not enable this if your organization's policy prohibits third-party indicator sharing.</span>
      </label>
      <p className="text-[10px] text-sx-mute">Keys are encrypted server-side with AES-GCM and shared only within this workspace. The scheduled service processes up to three distinct public IPs per minute, with a conservative 400-indicator rolling 24-hour workspace cap, and caches successful results for 24 hours. Provider results are reputation signals, not proof of compromise or attacker identity.</p>
      {error && <p role="alert" className="text-xs text-sx-red">{error}</p>}
      {message && <p role="status" className="text-xs text-sx-gold break-words">{message}</p>}
      <div className="flex flex-wrap gap-2">
        <button className="btn btn-primary btn-sm" type="submit" disabled={!isBackendConfigured || busy}>{busy ? "Working…" : "Save workspace settings"}</button>
        <button className="btn btn-sm" type="button" onClick={test} disabled={!isBackendConfigured || busy || !config.configured}>Test providers using 8.8.8.8</button>
      </div>
    </form> : <p className="text-[11px] text-sx-mute">Only workspace owners and administrators can configure shared threat-intelligence credentials and authorize external lookups.</p>}
    {testResult?.results && <div className="rounded-lg border border-sx-line p-3 text-[11px] space-y-1">
      <div className="font-semibold">Provider test results</div>
      <div>VirusTotal: {statusText(providerStatus(testResult.results.virusTotal))}</div>
      <div>AbuseIPDB: {statusText(providerStatus(testResult.results.abuseIpDb))}</div>
    </div>}
    {enrichments.length > 0 && <div className="space-y-2 border-t border-sx-line pt-3">
      <div className="text-xs font-semibold">Recent enriched indicators</div>
      {enrichments.map(item => {
        const vt = item.providers?.virusTotal;
        const abuse = item.providers?.abuseIpDb;
        return <div key={item.indicator} className="rounded-lg border border-sx-line p-2 text-[11px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="mono text-sx-ink">{item.indicator}</span>
            <span className="text-sx-mute">{statusText(item.assessment?.level ?? item.status)}</span>
          </div>
          <div className="mt-1 text-sx-mute">
            {[vt?.country || abuse?.country, vt?.networkOwner || abuse?.networkOwner, vt?.asn ? "AS" + vt.asn : null, abuse?.abuseConfidenceScore !== null && abuse?.abuseConfidenceScore !== undefined ? "Abuse score " + abuse.abuseConfidenceScore + "%" : null].filter(Boolean).join(" · ") || "No provider details available"}
          </div>
        </div>;
      })}
    </div>}
  </section>;
}
