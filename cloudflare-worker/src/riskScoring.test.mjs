import test from "node:test";
import assert from "node:assert/strict";
import { calculateIncidentRisk } from "./riskScoring.mjs";

test("returns a transparent heuristic score and never a probability", () => {
  const risk = calculateIncidentRisk({ severity: "high", confidence: 80, eventCount: 1, sourceCount: 1 });
  assert.equal(risk.modelVersion, "heuristic-v1");
  assert.equal(risk.isProbability, false);
  assert.equal(risk.score, 73);
  assert.equal(risk.label, "high");
  assert.ok(risk.factors.some(factor => factor.key === "detection_confidence"));
});

test("corroboration and cross-source evidence increase risk", () => {
  const single = calculateIncidentRisk({ severity: "medium", confidence: 70, eventCount: 1, sourceCount: 1 });
  const corroborated = calculateIncidentRisk({ severity: "medium", confidence: 70, eventCount: 5, sourceCount: 2 });
  assert.ok(corroborated.score > single.score);
  assert.ok(corroborated.factors.some(factor => factor.key === "source_diversity" && factor.contribution === 8));
});

test("threat-intelligence signals increase but clean/no-data results do not reduce risk", () => {
  const base = calculateIncidentRisk({ severity: "high", confidence: 80, eventCount: 1, sourceCount: 1 });
  const high = calculateIncidentRisk({ severity: "high", confidence: 80, eventCount: 1, sourceCount: 1, threatIntelLevel: "high_risk_signal" });
  const suspicious = calculateIncidentRisk({ severity: "high", confidence: 80, eventCount: 1, sourceCount: 1, threatIntelLevel: "suspicious_signal" });
  const noSignal = calculateIncidentRisk({ severity: "high", confidence: 80, eventCount: 1, sourceCount: 1, threatIntelLevel: "no_strong_negative_signal" });
  assert.equal(high.score, base.score + 15);
  assert.equal(suspicious.score, base.score + 8);
  assert.equal(noSignal.score, base.score);
});

test("clamps malformed inputs to safe bounded scores", () => {
  const risk = calculateIncidentRisk({ severity: "unknown", confidence: 500, eventCount: 1000, sourceCount: 20, threatIntelLevel: "high_risk_signal" });
  assert.ok(risk.score >= 0 && risk.score <= 100);
  assert.equal(risk.label, "high");
  assert.ok(risk.factors.every(factor => factor.contribution >= 0));
});
