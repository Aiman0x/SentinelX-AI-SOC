-- Store recurring collector health snapshots in D1 instead of KV.
-- KV is reserved for encrypted connector configuration and low-frequency metadata.
CREATE TABLE IF NOT EXISTS collector_integration_health (
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  collector_id TEXT NOT NULL REFERENCES host_collectors(id) ON DELETE CASCADE,
  integration_id TEXT NOT NULL,
  health_json TEXT NOT NULL,
  checked_at TEXT NOT NULL,
  PRIMARY KEY (org_id, collector_id, integration_id)
);

CREATE INDEX IF NOT EXISTS idx_collector_integration_health_latest
  ON collector_integration_health(org_id, integration_id, checked_at DESC);
