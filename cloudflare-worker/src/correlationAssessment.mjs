export function buildCorrelationAssessment(events = [], evidence = []) {
  const rows = Array.isArray(events) ? events : [];
  const checks = Array.isArray(evidence) ? evidence : [];
  const unique = (field) => [...new Set(rows.map(row => String(row?.[field] ?? "").trim()).filter(Boolean))].sort();
  const sources = [...new Set(unique("source").map(value => value.toLowerCase()))].sort();
  const hosts = unique("host");
  const accounts = unique("username");
  const sourceIps = unique("source_ip");
  const timestamps = rows.map(row => String(row?.observed_at ?? "")).filter(value => Number.isFinite(Date.parse(value))).sort();
  const verifiedEvidenceCount = checks.filter(item => item?.verified === true).length;
  const failedEvidenceCount = checks.filter(item => item?.verified === false).length;
  const evidenceIntegrity = checks.length === 0 ? "missing"
    : failedEvidenceCount > 0 ? "failed" : "verified";
  const correlationLevel = sources.length > 1 ? "cross_source"
    : rows.length > 1 ? "single_source_multi_event" : rows.length === 1 ? "single_event" : "no_linked_events";
  return {
    eventCount: rows.length,
    sourceCount: sources.length,
    sources,
    hostCount: hosts.length,
    hosts,
    accountCount: accounts.length,
    accounts,
    sourceIpCount: sourceIps.length,
    sourceIps,
    firstSeen: timestamps[0] ?? null,
    lastSeen: timestamps.at(-1) ?? null,
    correlationLevel,
    evidenceCount: checks.length,
    verifiedEvidenceCount,
    failedEvidenceCount,
    evidenceIntegrity,
    verificationStatus: failedEvidenceCount > 0 ? "integrity_failed"
      : checks.length === 0 ? "evidence_missing" : "integrity_verified",
    limitations: [
      ...(sources.length < 2 ? ["No independent second telemetry source is linked; cross-source corroboration is not established."] : []),
      ...(rows.length < 2 ? ["Only one or no event is linked; sequence-based corroboration is limited."] : []),
      ...(checks.length === 0 ? ["No immutable evidence snapshots are linked to this incident."] : []),
      ...(failedEvidenceCount > 0 ? ["At least one evidence snapshot does not match its stored SHA-256 digest."] : []),
      "A valid evidence hash confirms stored-payload integrity, not that the originating sensor or event is truthful."
    ]
  };
}
