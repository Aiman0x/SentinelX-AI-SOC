-- Analyst feedback is tenant-scoped and tied to a real detection incident.
CREATE TABLE IF NOT EXISTS incident_feedback (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL REFERENCES security_incidents(id) ON DELETE CASCADE,
  rule_key TEXT NOT NULL,
  actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  disposition TEXT NOT NULL CHECK (disposition IN ('TRUE_POSITIVE','FALSE_POSITIVE','BENIGN_EXPECTED','NEEDS_MORE_DATA')),
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(org_id, incident_id, actor_id)
);
CREATE INDEX IF NOT EXISTS idx_incident_feedback_org_rule
  ON incident_feedback(org_id, rule_key, disposition, updated_at);
CREATE INDEX IF NOT EXISTS idx_incident_feedback_org_incident
  ON incident_feedback(org_id, incident_id, updated_at DESC);
