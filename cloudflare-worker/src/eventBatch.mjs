const EVENT_BATCH_KIND = "sentinelx.event_batch.v1";
const DEFAULT_MAX_PAYLOAD_BYTES = 110 * 1024;

function toBase64(bytes) {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

async function compressEvents(events) {
  const stream = new Blob([JSON.stringify(events)]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function encodeEventBatches(events, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES) {
  if (!Array.isArray(events) || events.length < 1) throw new Error("At least one event is required.");
  if (!Number.isFinite(maxPayloadBytes) || maxPayloadBytes < 256) throw new Error("Invalid compressed event batch size limit.");

  async function encode(items) {
    const compressed = await compressEvents(items);
    const payload = toBase64(compressed);
    if (payload.length <= maxPayloadBytes) {
      return [{ kind: EVENT_BATCH_KIND, encoding: "gzip+base64", count: items.length, payload }];
    }
    if (items.length === 1) throw new Error("A single compressed event exceeds the Queue message size limit.");
    const middle = Math.ceil(items.length / 2);
    return [...await encode(items.slice(0, middle)), ...await encode(items.slice(middle))];
  }

  return encode(events);
}

export async function decodeEventBatch(value) {
  if (!value || typeof value !== "object") throw new Error("Malformed event queue message.");
  if (value.kind !== EVENT_BATCH_KIND || value.encoding !== "gzip+base64") {
    if (Array.isArray(value.events)) return value.events;
    return [value];
  }
  if (typeof value.payload !== "string" || !value.payload) throw new Error("Compressed event batch payload is missing.");
  const compressed = fromBase64(value.payload);
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("gzip"));
  const events = JSON.parse(await new Response(stream).text());
  if (!Array.isArray(events) || events.length < 1) throw new Error("Compressed event batch did not contain an event array.");
  if (Number.isFinite(value.count) && value.count !== events.length) throw new Error("Compressed event batch count did not match its payload.");
  return events;
}
