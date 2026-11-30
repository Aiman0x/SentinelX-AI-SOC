import { useEffect, useState } from "react";
import { apiGet, apiPost, isBackendConfigured } from "../../services/apiClient";
import { Panel, Select } from "../common/Controls";

type Disposition = "TRUE_POSITIVE" | "FALSE_POSITIVE" | "BENIGN_EXPECTED" | "NEEDS_MORE_DATA";
type Feedback = { id: string; rule_key: string; disposition: Disposition; notes: string; analyst_name: string; actor_id: string; updated_at: string };
type RuleMetric = { rule_key: string; labeled_incidents: number; reviewed_incidents: number; true_positive: number; false_positive: number; conflicting: number; false_positive_rate: number | null; precision_estimate: number | null; review_recommended: boolean; metric_note: string };

const OPTIONS = [
  { value: "TRUE_POSITIVE", label: "True positive — suspicious activity confirmed" },
  { value: "FALSE_POSITIVE", label: "False positive — detection was incorrect" },
  { value: "BENIGN_EXPECTED", label: "Benign / expected activity" },
  { value: "NEEDS_MORE_DATA", label: "Needs more evidence" },
];

export function IncidentFeedback({ incidentId }: { incidentId: string }) {
  const [disposition, setDisposition] = useState<Disposition>("NEEDS_MORE_DATA");
  const [notes, setNotes] = useState("");
  const [feedback, setFeedback] = useState<Feedback[]>([]);
  const [metric, setMetric] = useState<RuleMetric | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);

  const reload = async () => {
    const [result, metrics] = await Promise.all([
      apiGet<{ data?: Feedback[]; mine?: Feedback | null }>(`/api/incidents/${encodeURIComponent(incidentId)}/feedback`),
      apiGet<{ data?: RuleMetric[] }>("/api/detections/feedback/summary"),
    ]);
    const items = result.data ?? [];
    setFeedback(items);
    if (result.mine) {
      setDisposition(result.mine.disposition);
      setNotes(result.mine.notes || "");
    }
    const ruleKey = items[0] ? (metrics.data ?? []).find(item => item.rule_key === (items[0] as any).rule_key)?.rule_key : undefined;
    setMetric(ruleKey ? (metrics.data ?? []).find(item => item.rule_key === ruleKey) ?? null : null);
    setLoaded(true);
  };

  useEffect(() => {
    if (!isBackendConfigured) return;
    let active = true;
    Promise.all([
      apiGet<{ data?: Feedback[]; mine?: Feedback | null }>(`/api/incidents/${encodeURIComponent(incidentId)}/feedback`),
      apiGet<{ data?: RuleMetric[] }>("/api/detections/feedback/summary"),
    ]).then(([result, metrics]) => {
      if (!active) return;
      const items = result.data ?? [];
      setFeedback(items);
      if (result.mine) { setDisposition(result.mine.disposition); setNotes(result.mine.notes || ""); }
      const matched = items[0] ? (metrics.data ?? []).find(item => item.rule_key === (items[0] as any).rule_key) : undefined;
      setMetric(matched ?? null);
      setLoaded(true);
    }).catch(e => { if (active) setError(e instanceof Error ? e.message : "Could not load analyst feedback."); });
    return () => { active = false; };
  }, [incidentId]);

  const save = async () => {
    setBusy(true); setError("");
    try {
      await apiPost(`/api/incidents/${encodeURIComponent(incidentId)}/feedback`, { disposition, notes });
      await reload();
    } catch (e) { setError(e instanceof Error ? e.message : "Could not save analyst feedback."); }
    finally { setBusy(false); }
  };

  if (!isBackendConfigured) return null;
  return (
    <Panel title="Analyst feedback & detection learning" bodyClass="space-y-3 p-4">
      <p className="text-xs text-sx-mute">Label this detection after reviewing its evidence. Feedback is tenant-scoped, auditable and used for transparent rule-quality metrics; it does not automatically disable or rewrite detection rules.</p>
      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <div>
          <span className="label">Your disposition</span>
          <Select label="Analyst disposition" value={disposition} onChange={value => setDisposition(value as Disposition)} options={OPTIONS} />
        </div>
        <label className="block text-xs text-sx-mute">Evidence / rationale (optional)
          <textarea className="input mt-1 min-h-[64px] w-full" value={notes} onChange={e => setNotes(e.target.value)} maxLength={2000} placeholder="What evidence supports this label? What should be checked next?" />
        </label>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[10px] text-sx-mute">{feedback.length} analyst submission(s) · {loaded ? "Feedback loaded" : "Loading…"}</span>
        <button className="btn btn-gold btn-sm" disabled={busy || !loaded} onClick={() => void save()}>{busy ? "Saving…" : "Save feedback"}</button>
      </div>
      {metric && <div className="grid grid-cols-2 gap-2 rounded border border-sx-line p-3 text-xs sm:grid-cols-4">
        <div><div className="label">Labelled incidents</div><strong>{metric.labeled_incidents}</strong></div>
        <div><div className="label">Reviewed TP / FP</div><strong>{metric.true_positive} / {metric.false_positive}</strong></div>
        <div><div className="label">FP rate</div><strong>{metric.false_positive_rate === null ? "—" : `${(metric.false_positive_rate * 100).toFixed(1)}%`}</strong></div>
        <div><div className="label">Conflicting labels</div><strong>{metric.conflicting}</strong></div>
      </div>}
      {metric?.review_recommended && <p className="text-xs text-sx-warn">This rule has enough analyst labels to recommend a human review of its false-positive rate. No automatic tuning has been applied.</p>}
      {feedback.length > 0 && <div className="space-y-1 border-t border-sx-line pt-2">
        <h4 className="label">Recent analyst labels</h4>
        {feedback.slice(0, 5).map(item => <div key={item.id} className="flex flex-wrap justify-between gap-2 text-[11px]"><span>{item.analyst_name}: {OPTIONS.find(option => option.value === item.disposition)?.label ?? item.disposition}{item.notes ? ` — ${item.notes}` : ""}</span><span className="text-sx-mute">{new Date(item.updated_at).toLocaleString()}</span></div>)}
      </div>}
      {error && <p role="alert" className="text-xs text-sx-red">{error}</p>}
    </Panel>
  );
}
