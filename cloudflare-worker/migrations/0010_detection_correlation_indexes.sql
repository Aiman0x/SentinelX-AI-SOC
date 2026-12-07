-- Support tenant-scoped authentication correlation look-backs.
-- The event timestamps are normalized to canonical UTC ISO-8601 before persistence.
CREATE INDEX IF NOT EXISTS idx_security_events_auth_correlation
  ON security_events(org_id, host, source_ip, username, observed_at);

CREATE INDEX IF NOT EXISTS idx_security_events_ip_correlation
  ON security_events(org_id, source_ip, observed_at, username);
