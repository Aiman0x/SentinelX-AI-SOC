export function renderIncidentReportHtml(input: {
  reportId: string;
  incident: Record<string, unknown>;
  generatedAt: string;
  detection?: Record<string, unknown>;
  mitre?: Array<{ id?: string; name?: string }>;
  events?: Array<Record<string, unknown>>;
  evidence?: Array<{ id: string; ruleKey: string; type: string; capturedAt: string; sha256: string; verified: boolean }>;
  gaps?: string[];
  agentRun?: Record<string, any> | null;
  verifiedEvidenceCount?: number;
}): string;
