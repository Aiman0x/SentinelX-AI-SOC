import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiGet, isBackendConfigured } from "../../services/apiClient";
import { formatDateTime } from "../../utils/formatDate";

type AgentRun = {
  runId: string;
  caseId?: string | null;
  generatedAt: string;
  status?: string;
  conclusion?: string;
  toolCalls?: number;
  provider?: string;
  model?: string;
  engineMode?: string;
  rootCause?: { summary?: string; confidence?: string };
  evidenceAssessment?: { consistent?: number; partial?: number; unverified?: number };
};

export function AgentActivityPanel() {
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!isBackendConfigured) return;
    setLoading(true); setError("");
    try {
      const result = await apiGet<{ data?: AgentRun[] }>("/api/ai/agent/runs");
      setRuns(result.data ?? []);
    } catch (e) { setError(e instanceof Error ? e.message : "Agent activity could not be loaded."); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { void load(); }, [load]);

  return <section className="panel p-4">
    <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
      <div><h2 className="text-sm font-semibold">Autonomous Agent Activity</h2><p className="mt-1 text-[11px] text-sx-mute">Recent saved investigations, tool activity and evidence assessments.</p></div>
      <button className="btn btn-secondary btn-sm" disabled={!isBackendConfigured || loading} onClick={() => void load()}>{loading ? "Refreshing…" : "Refresh"}</button>
    </div>
    {!isBackendConfigured ? <p className="text-xs text-sx-warn">Connect the live backend to view saved agent runs.</p> : error ? <p role="alert" className="text-xs text-sx-red">{error}</p> : runs.length === 0 && !loading ? <p className="text-xs text-sx-mute">No saved agent runs are available yet. Start an investigation to populate this activity feed.</p> : (
      <div className="space-y-2">
        {runs.slice(0, 6).map(run => <article key={run.runId} className="rounded-lg border border-sx-line bg-sx-elev/30 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0"><div className="mono break-all text-[10px] text-sx-gold">{run.runId}</div><div className="mt-1 text-[10px] text-sx-mute">{formatDateTime(run.generatedAt)} · {run.engineMode || "code-first"}</div></div>
            <span className={`rounded border px-2 py-1 text-[10px] ${run.status === "completed" ? "border-sx-ok/40 text-sx-ok" : run.status === "failed" ? "border-sx-red/40 text-sx-red" : "border-sx-line text-sx-mute"}`}>{run.status || "saved"}</span>
          </div>
          <p className="mt-2 line-clamp-2 text-xs leading-5">{run.rootCause?.summary || run.conclusion || "No conclusion was stored."}</p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-[10px] text-sx-mute">
            <span>{run.toolCalls ?? 0} tool calls</span><span>{run.provider || "Deterministic engine"}</span><span>{run.evidenceAssessment?.consistent ?? 0} consistent · {run.evidenceAssessment?.partial ?? 0} partial · {run.evidenceAssessment?.unverified ?? 0} unverified</span>
            {run.caseId && <Link className="text-sx-gold hover:underline" to={`/investigation?case=${encodeURIComponent(run.caseId)}`}>Open investigation</Link>}
          </div>
        </article>)}
      </div>
    )}
  </section>;
}
