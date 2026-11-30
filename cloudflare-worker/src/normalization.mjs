const INVALID_IPS = new Set(["", "-", "unknown", "n/a", "null", "undefined"]);

/**
 * Normalize a literal IPv4/IPv6 address. This intentionally rejects hostnames,
 * CIDRs, ports and zone-scoped IPv6 values: callers can retain the original
 * event in the scrubbed raw payload without treating an ambiguous string as an IP.
 */
export function normalizeIpAddress(value) {
  if (typeof value !== "string" && typeof value !== "number") return null;
  let input = String(value).trim();
  if (INVALID_IPS.has(input.toLowerCase())) return null;
  if (input.startsWith("[") && input.endsWith("]")) input = input.slice(1, -1);
  if (input.includes("%")) return null;

  const ipv4 = parseIPv4(input);
  if (ipv4) return ipv4.join(".");

  const words = parseIPv6(input);
  if (!words) return null;
  return formatIPv6(words);
}

/**
 * Conservative public-routability check. Private, loopback, link-local,
 * carrier-grade NAT, documentation, benchmark, multicast and reserved ranges
 * are excluded so they are never sent to external threat-intelligence APIs.
 */
export function isPublicIpAddress(value) {
  const normalized = normalizeIpAddress(value);
  if (!normalized) return false;
  if (!normalized.includes(":")) return isPublicIPv4(parseIPv4(normalized));

  const words = parseIPv6(normalized);
  if (!words) return false;
  const mapped = words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff;
  if (mapped) {
    const v4 = [words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255];
    return isPublicIPv4(v4);
  }

  // Only global-unicast 2000::/3 is eligible for external lookups.
  if ((words[0] & 0xe000) !== 0x2000) return false;
  if (words[0] === 0x2000 && words[1] <= 0x01ff) return false; // protocol assignments
  if (words[0] === 0x2001 && words[1] === 0x0db8) return false; // documentation
  if (words[0] === 0x2001 && words[1] === 0x0000) return false; // Teredo
  if (words[0] === 0x2001 && words[1] === 0x0002 && words[2] === 0) return false; // benchmarking
  if (words[0] === 0x2001 && words[1] >= 0x0010 && words[1] <= 0x001f) return false; // ORCHID v1
  if (words[0] === 0x2001 && words[1] >= 0x0020 && words[1] <= 0x002f) return false; // ORCHID v2
  if (words[0] === 0x2002) return false; // 6to4
  if (words[0] === 0x3fff && (words[1] & 0xfff0) === 0) return false; // documentation
  return true;
}

function isPublicIPv4(octets) {
  if (!octets) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && c === 0) return false;
  if (a === 192 && b === 0 && c === 2) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 31 && c === 196) return false;
  if (a === 192 && b === 52 && c === 193) return false;
  if (a === 192 && b === 175 && c === 48) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function parseIPv4(input) {
  const parts = input.split(".");
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function parseIPv6(input) {
  if (!input.includes(":")) return null;
  let address = input.toLowerCase();

  if (address.includes(".")) {
    const lastColon = address.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = parseIPv4(address.slice(lastColon + 1));
    if (!ipv4) return null;
    const high = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const low = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    address = address.slice(0, lastColon + 1) + high + ":" + low;
  }

  const doubleColon = address.indexOf("::");
  if (doubleColon !== -1 && address.indexOf("::", doubleColon + 2) !== -1) return null;

  const leftText = doubleColon === -1 ? address : address.slice(0, doubleColon);
  const rightText = doubleColon === -1 ? "" : address.slice(doubleColon + 2);
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const parseWords = parts => {
    const result = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      result.push(parseInt(part, 16));
    }
    return result;
  };
  const leftWords = parseWords(left);
  const rightWords = parseWords(right);
  if (!leftWords || !rightWords) return null;

  if (doubleColon === -1) {
    if (leftWords.length !== 8) return null;
    return leftWords;
  }

  const zeros = 8 - leftWords.length - rightWords.length;
  if (zeros < 1) return null;
  return [...leftWords, ...Array(zeros).fill(0), ...rightWords];
}

function formatIPv6(words) {
  let bestStart = -1;
  let bestLength = 1;
  for (let i = 0; i < words.length;) {
    if (words[i] !== 0) { i++; continue; }
    let end = i;
    while (end < words.length && words[end] === 0) end++;
    if (end - i > bestLength) {
      bestStart = i;
      bestLength = end - i;
    }
    i = end;
  }
  const hex = words.map(word => word.toString(16));
  if (bestStart === -1) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLength).join(":");
  if (!left && !right) return "::";
  if (!left) return "::" + right;
  if (!right) return left + "::";
  return left + "::" + right;
}

/**
 * Convert ISO timestamps and Unix epoch seconds/milliseconds to UTC ISO-8601.
 * Missing timestamps use ingestion time and are explicitly marked as such.
 */
export function normalizeEventTimestamp(value, fallbackMs = Date.now()) {
  const missing = value === null || value === undefined || value === "";
  let milliseconds;

  if (missing) {
    milliseconds = fallbackMs;
  } else if (typeof value === "number" && Number.isFinite(value)) {
    milliseconds = Math.abs(value) < 1e12 ? value * 1000 : value;
  } else {
    const text = String(value).trim();
    if (/^\d{10}$/.test(text)) milliseconds = Number(text) * 1000;
    else if (/^\d{13}$/.test(text)) milliseconds = Number(text);
    else milliseconds = Date.parse(text);
  }

  if (!Number.isFinite(milliseconds) || Math.abs(milliseconds) > 8.64e15) {
    throw new Error("Event timestamp must be a valid date/time.");
  }
  const date = new Date(milliseconds);
  if (!Number.isFinite(date.getTime())) throw new Error("Event timestamp must be a valid date/time.");
  return { iso: date.toISOString(), source: missing ? "ingest_time" : "event" };
}
