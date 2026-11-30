export type IncidentRiskInput = {
  severity: string;
  confidence: number;
  eventCount: number;
  sourceCount: number;
  threatIntelLevel?: string;
};
export type IncidentRiskFactor = { key: string; contribution: number; reason: string };
export function calculateIncidentRisk(input: IncidentRiskInput): {
  score: number;
  label: "critical" | "high" | "medium" | "low";
  modelVersion: "heuristic-v1";
  isProbability: false;
  factors: IncidentRiskFactor[];
};
