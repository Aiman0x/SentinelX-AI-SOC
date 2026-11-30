const SEVERITY_BASE = { info: 10, low: 25, medium: 45, high: 70, critical: 85 };

export function calculateIncidentRisk(input) {
  const severity = String(input.severity ?? "info").toLowerCase();
  const confidence = Math.max(0, Math.min(100, Number(input.confidence) || 0));
  const eventCount = Math.max(1, Math.floor(Number(input.eventCount) || 1));
  const sourceCount = Math.max(1, Math.floor(Number(input.sourceCount) || 1));
  const intelLevel = String(input.threatIntelLevel ?? "none");

  const severityContribution = Math.round((SEVERITY_BASE[severity] ?? SEVERITY_BASE.info) * 0.7);
  const confidenceContribution = Math.round(confidence * 0.3);
  const eventContribution = Math.min(12, Math.max(0, eventCount - 1) * 2);
  const sourceContribution = sourceCount > 1 ? 8 : 0;
  const threatIntelContribution = intelLevel === "high_risk_signal" ? 15
    : intelLevel === "suspicious_signal" ? 8 : 0;
  const score = Math.min(100, severityContribution + confidenceContribution + eventContribution + sourceContribution + threatIntelContribution);
  const label = score >= 85 ? "critical" : score >= 70 ? "high" : score >= 45 ? "medium" : "low";

  const factors = [
    { key: "severity", contribution: severityContribution, reason: "Base weight from the detection severity." },
    { key: "detection_confidence", contribution: confidenceContribution, reason: "Weighted heuristic confidence assigned by the detection rule; not a probability." },
    { key: "event_corroboration", contribution: eventContribution, reason: eventCount > 1 ? eventCount + " correlated events support this incident." : "Only one correlated event is currently linked." },
    { key: "source_diversity", contribution: sourceContribution, reason: sourceCount > 1 ? sourceCount + " distinct telemetry sources corroborate the incident." : "No cross-source corroboration is currently available." },
    ...(threatIntelContribution ? [{ key: "threat_intelligence", contribution: threatIntelContribution, reason: intelLevel === "high_risk_signal" ? "A configured provider returned a high-risk reputation signal." : "A configured provider returned a suspicious reputation signal." }] : [])
  ];

  return { score, label, modelVersion: "heuristic-v1", isProbability: false, factors };
}
