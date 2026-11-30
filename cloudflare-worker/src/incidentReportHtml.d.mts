export function renderIncidentReportHtml(input: {
  reportId: string;
  incident: {
    id: string; incident_key: string; title: string; description: string; severity: string; confidence: number; status: string;
    host: string | null; username: string | null; source_ip: string | null; first_seen: string; last_seen: string;
  };
  generatedAt: string;
  detection?: Record<string, unknown>;
  mitre?: Array<{ id?: string; name?: string }>;
  events?: Array<{ observed_at: string; event_type: string; source: string; host: string | null; username: string | null; source_ip: string | null; message: string }>;
  evidence?: Array<{ id: string; ruleKey: string; type: string; capturedAt: string; sha256: string; verified: boolean }>;
  gaps?: string[];
  agentRun?: Record<string, any> | null;
  verifiedEvidenceCount?: number;
}): string;
