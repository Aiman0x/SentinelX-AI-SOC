export type AgentTool = { id: string; name?: string; description?: string; health?: "verified" | "unverified" | "failed"; query: { fields: Array<{ key: string }> } };
export type InvestigationContext = {
  prompt: string; caseId: string | null; caseTitle: string | null; caseDescription: string | null; severity: string;
  host: string | null; username: string | null; sourceIp: string | null; destinationIp: string | null; eventId: string | null; source: string | null; riskScore: number | null; riskLabel: string | null; ruleKey: string | null;
  firstSeen: string | null; lastSeen: string | null; startTime: string | null; endTime: string | null;
  eventTypes: string[]; eventText: string; indicators: Array<{ type: string; value: string; isPublic: boolean }>; cachedThreatIntel: Array<Record<string, unknown>>;
  initialEvents: Array<{ time: string | null; source: string; eventType: string; eventId: string | null; host: string | null; username: string | null; sourceIp: string | null; destinationIp: string | null; process: string | null; parentProcess: string | null; finding: string | null; categories: string[]; verified: boolean; verificationNote: string }>;
  queryContains: string | null; categories: Record<string, boolean>; hypotheses: Array<{ id: string; label: string; status: string; confidence: string }>; originalEventCount: number;
};
export type InvestigationState = {
  context: InvestigationContext; startedAt: number; visited: Set<string>;
  evidence: Array<{ tool: string; goal: string; indicator?: string | null; rationale: string; utility: number; utilityBreakdown: Record<string, number>; review: any }>;
  decisionLog: Array<Record<string, unknown>>; hypotheses: Array<{ id: string; label: string; status: string; confidence: string; evidence: string[] }>;
  timeline: Array<{ time: string | null; source: string; eventType: string; eventId: string | null; host: string | null; username: string | null; sourceIp: string | null; destinationIp: string | null; process: string | null; parentProcess: string | null; finding: string | null; categories: string[]; verified: boolean; verificationNote?: string }>;
  attackChain: Array<{ key: string; label: string }>;
  rootCause: { summary: string; confidence: string; corroboratingSources: number; timelineEvents: number; caveats: string[] };
  flags: Record<string, boolean>; stopReason: string | null;
};
export function extractInvestigationContext(prompt: string, caseContext: string | Record<string, unknown> | null): InvestigationContext;
export function createInvestigationState(context: InvestigationContext, startedAt?: number): InvestigationState;
export function planNextAction(state: InvestigationState, tools: AgentTool[]): { tool: string; input: Record<string, unknown>; rationale: string; goal: string; utility: number; utilityBreakdown: Record<string, number>; actionKey: string } | null;
export function reviewToolResult(action: any, result: unknown, error: string | null, context: InvestigationContext): any;
export function applyEvidenceToState(state: InvestigationState, action: any, review: any): any;
export function shouldStop(state: InvestigationState, limits?: { maxSteps?: number; maxDurationMs?: number }): string | null;
export function deterministicConclusion(state: InvestigationState): string;
