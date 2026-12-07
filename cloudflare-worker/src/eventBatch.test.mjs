import test from "node:test";
import assert from "node:assert/strict";
import { decodeEventBatch, encodeEventBatches } from "./eventBatch.mjs";

test("compresses and restores a collector batch without changing event data", async () => {
  const events = Array.from({ length: 25 }, (_, index) => ({
    organizationId: "org1",
    eventId: `event-${index}`,
    eventType: "windows_event_5379",
    message: "Repeated credential manager event data ".repeat(30),
    raw: { EventID: 5379, Computer: "WIN01" }
  }));
  const batches = await encodeEventBatches(events);
  assert.equal(batches.length, 1);
  assert.equal(batches[0].count, 25);
  assert.ok(batches[0].payload.length < 110 * 1024);
  assert.deepEqual(await decodeEventBatch(batches[0]), events);
});

test("splits compressed payloads before the Queue message size limit", async () => {
  const events = Array.from({ length: 8 }, (_, index) => ({
    eventId: `large-${index}`,
    raw: Array.from({ length: 2000 }, (_, part) => (((index + 1) * 2654435761) ^ (part * 2246822519)) >>> 0).map(value => value.toString(36)).join("|")
  }));
  const batches = await encodeEventBatches(events, 20 * 1024);
  assert.ok(batches.length > 1);
  const restored = [];
  for (const batch of batches) restored.push(...await decodeEventBatch(batch));
  assert.deepEqual(restored, events);
});

test("continues to accept legacy single-event and uncompressed batch messages", async () => {
  const single = { organizationId: "org1", eventId: "legacy-1" };
  assert.deepEqual(await decodeEventBatch(single), [single]);
  const batch = { kind: "sentinelx.event_batch.v1", events: [single] };
  assert.deepEqual(await decodeEventBatch(batch), [single]);
});
