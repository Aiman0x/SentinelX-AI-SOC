-- Durable lease and retry state for idempotent detection processing.
ALTER TABLE security_events ADD COLUMN detection_status TEXT NOT NULL DEFAULT 'PENDING'
  CHECK (detection_status IN ('PENDING','PROCESSING','COMPLETED','FAILED'));
ALTER TABLE security_events ADD COLUMN detection_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_events ADD COLUMN detection_started_at TEXT;
ALTER TABLE security_events ADD COLUMN detection_last_error TEXT;

UPDATE security_events
SET detection_status='COMPLETED'
WHERE detection_processed_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_detection_lease
  ON security_events(org_id,detection_status,detection_started_at,received_at);

-- Reclaim abandoned monitor work while keeping retries bounded.
CREATE INDEX IF NOT EXISTS idx_monitoring_processed_lease
  ON monitoring_processed(org_id,status,updated_at,attempts);
