import test from "node:test";
import assert from "node:assert/strict";
import { evaluateDetections, evaluateEvidenceCoverage, evaluateInvestigationLatency } from "./socEvaluation.mjs";

test("calculates confusion matrix, precision, recall, F1 and false-positive rate", () => {
  const result = evaluateDetections(
    [{scenarioId:"bf",malicious:true},{scenarioId:"spray",malicious:true},{scenarioId:"powershell",malicious:true},{scenarioId:"benign",malicious:false},{scenarioId:"admin",malicious:false}],
    [{scenarioId:"bf",detected:true},{scenarioId:"spray",detected:true},{scenarioId:"powershell",detected:false},{scenarioId:"benign",detected:true},{scenarioId:"admin",detected:false}]
  );
  assert.equal(result.truePositive,2);
  assert.equal(result.falsePositive,1);
  assert.equal(result.trueNegative,1);
  assert.equal(result.falseNegative,1);
  assert.equal(result.precision,2/3);
  assert.equal(result.recall,2/3);
  assert.equal(result.f1,2/3);
  assert.equal(result.falsePositiveRate,0.5);
});

test("counts unknown prediction IDs as false positives and rejects duplicate ground truth", () => {
  const result = evaluateDetections([{scenarioId:"a",malicious:false}],[{scenarioId:"not-in-suite",detected:true}]);
  assert.equal(result.falsePositive,1);
  assert.deepEqual(result.unmatchedPredictions,["not-in-suite"]);
  assert.throws(()=>evaluateDetections([{scenarioId:"a",malicious:true},{scenarioId:"a",malicious:false}],[]),/unique/i);
});

test("returns null metrics when the relevant class has no denominator", () => {
  const result = evaluateDetections([],[]);
  assert.equal(result.precision,null);
  assert.equal(result.recall,null);
  assert.equal(result.falsePositiveRate,null);
  assert.equal(result.accuracy,null);
});

test("measures expected evidence coverage separately from verified corroboration", () => {
  const result = evaluateEvidenceCoverage(["auth","process","network"],[
    {type:"auth",verified:true,integrityChecked:true,integrityValid:true},
    {type:"process",verified:false,integrityChecked:true,integrityValid:false}
  ]);
  assert.equal(result.coverage,2/3);
  assert.equal(result.corroborationCoverage,1/3);
  assert.equal(result.integrityPassRate,0.5);
  assert.deepEqual(result.missingEvidence,["network"]);
});

test("calculates investigation duration and rejects reversed or invalid timestamps", () => {
  assert.deepEqual(evaluateInvestigationLatency("2026-11-30T10:00:00Z","2026-11-30T10:01:30Z"),{valid:true,durationMs:90000,durationSeconds:90});
  assert.equal(evaluateInvestigationLatency("2026-11-30T10:02:00Z","2026-11-30T10:01:00Z").valid,false);
  assert.equal(evaluateInvestigationLatency("invalid","now").durationMs,null);
});

import { readFileSync } from "node:fs";

test("ships the documented offline scenario matrix without tenant database seeding", () => {
  const suite = JSON.parse(readFileSync(new URL("../test-fixtures/soc-evaluation-scenarios.json", import.meta.url), "utf8"));
  assert.equal(suite.suiteVersion, "1.0");
  assert.match(suite.note, /not inserted into any tenant database/i);
  assert.equal(suite.scenarios.length, 8);
  assert.equal(new Set(suite.scenarios.map(item => item.scenarioId)).size, 8);
  assert.ok(suite.scenarios.every(item => Array.isArray(item.expectedEvidence) && item.expectedEvidence.length > 0));
});
