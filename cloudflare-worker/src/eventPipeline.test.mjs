import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";

test("stale PROCESSING leases are reclaimed using matching UTC ISO timestamps", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE TABLE security_events(id TEXT PRIMARY KEY,org_id TEXT,detection_status TEXT,detection_attempts INTEGER,detection_started_at TEXT,detection_last_error TEXT)");
    const now = Date.now();
    const insert = db.prepare("INSERT INTO security_events VALUES(?,?,?,?,?,NULL)");
    insert.run("stale", "org1", "PROCESSING", 1, new Date(now - 5 * 60_000).toISOString());
    insert.run("recent", "org1", "PROCESSING", 1, new Date(now - 30_000).toISOString());
    insert.run("missing-lease", "org1", "PROCESSING", 1, null);
    insert.run("exhausted", "org1", "PROCESSING", 5, new Date(now - 5 * 60_000).toISOString());

    const claim = db.prepare("UPDATE security_events SET detection_status='PROCESSING',detection_attempts=detection_attempts+1,detection_started_at=?,detection_last_error=NULL WHERE id=? AND org_id=? AND detection_attempts<? AND (detection_status='PENDING' OR detection_status='FAILED' OR (detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?)))");
    const claimedAt = new Date(now).toISOString();
    const staleBefore = new Date(now - 2 * 60_000).toISOString();

    assert.equal(claim.run(claimedAt, "stale", "org1", 5, staleBefore).changes, 1);
    assert.equal(claim.run(claimedAt, "recent", "org1", 5, staleBefore).changes, 0);
    assert.equal(claim.run(claimedAt, "missing-lease", "org1", 5, staleBefore).changes, 1);
    assert.equal(claim.run(claimedAt, "exhausted", "org1", 5, staleBefore).changes, 0);
    assert.equal(db.prepare("SELECT detection_attempts FROM security_events WHERE id='stale'").get().detection_attempts, 2);
  } finally {
    db.close();
  }
});
