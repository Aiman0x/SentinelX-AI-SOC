import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";

test("scheduled recovery selects pending, failed and stale processing rows only", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE TABLE security_events(id TEXT PRIMARY KEY,org_id TEXT,detection_status TEXT,detection_attempts INTEGER,detection_started_at TEXT,received_at TEXT)");
    const now = Date.now();
    const insert = db.prepare("INSERT INTO security_events VALUES(?,?,?,?,?,?)");
    insert.run("pending", "org1", "PENDING", 0, null, "2026-12-09T00:00:00.000Z");
    insert.run("failed", "org1", "FAILED", 2, null, "2026-12-09T00:01:00.000Z");
    insert.run("stale", "org1", "PROCESSING", 1, new Date(now - 5 * 60_000).toISOString(), "2026-12-09T00:02:00.000Z");
    insert.run("recent", "org1", "PROCESSING", 1, new Date(now - 30_000).toISOString(), "2026-12-09T00:03:00.000Z");
    insert.run("completed", "org1", "COMPLETED", 1, null, "2026-12-09T00:04:00.000Z");
    insert.run("exhausted", "org1", "FAILED", 5, null, "2026-12-09T00:05:00.000Z");

    const staleBefore = new Date(now - 2 * 60_000).toISOString();
    const sql = "SELECT id FROM security_events WHERE org_id=? AND detection_attempts<? AND (" +
      "detection_status IN ('PENDING','FAILED') OR " +
      "(detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?))) " +
      "ORDER BY received_at ASC LIMIT 20";
    const selected = db.prepare(sql).all("org1", 5, staleBefore).map(row => row.id);
    assert.deepEqual(selected, ["pending", "failed", "stale"]);
  } finally {
    db.close();
  }
});

test("recovery claims only eligible rows and increments the attempt once", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE TABLE security_events(id TEXT PRIMARY KEY,org_id TEXT,detection_status TEXT,detection_attempts INTEGER,detection_started_at TEXT,detection_last_error TEXT)");
    const now = Date.now();
    const staleBefore = new Date(now - 2 * 60_000).toISOString();
    const insert = db.prepare("INSERT INTO security_events VALUES(?,?,?,?,?,?)");
    insert.run("pending", "org1", "PENDING", 0, null, null);
    insert.run("active", "org1", "PROCESSING", 1, new Date(now - 30_000).toISOString(), null);
    insert.run("stale", "org1", "PROCESSING", 1, new Date(now - 5 * 60_000).toISOString(), null);
    insert.run("completed", "org1", "COMPLETED", 1, null, null);
    insert.run("exhausted", "org1", "FAILED", 5, null, null);

    const claimSql = "UPDATE security_events SET detection_status='PROCESSING',detection_attempts=detection_attempts+1,detection_started_at=?,detection_last_error=NULL " +
      "WHERE id=? AND org_id=? AND detection_attempts<? AND (" +
      "detection_status IN ('PENDING','FAILED') OR " +
      "(detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?)))";
    const claim = db.prepare(claimSql);
    const claimRow = id => claim.run(new Date(now).toISOString(), id, "org1", 5, staleBefore).changes;

    assert.equal(claimRow("pending"), 1);
    assert.equal(claimRow("pending"), 0, "fresh PROCESSING lease cannot be claimed twice");
    assert.equal(claimRow("active"), 0);
    assert.equal(claimRow("stale"), 1);
    assert.equal(claimRow("completed"), 0);
    assert.equal(claimRow("exhausted"), 0);

    const pending = db.prepare("SELECT detection_status,detection_attempts FROM security_events WHERE id='pending'").get();
    assert.equal(pending.detection_status, "PROCESSING");
    assert.equal(pending.detection_attempts, 1);
  } finally {
    db.close();
  }
});
