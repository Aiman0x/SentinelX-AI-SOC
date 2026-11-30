import { isPublicIpAddress, normalizeIpAddress } from "./normalization.mjs";

const isLocalHostname = hostname => {
  const host = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  return !host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
    host.endsWith(".internal") || host.endsWith(".test") || host.endsWith(".invalid") ||
    host.endsWith(".example") || host === "metadata.google.internal";
};

export function validateIndicator(input) {
  const type = String(input?.type ?? "").toLowerCase().trim();
  const raw = typeof input?.indicator === "string" ? input.indicator.trim() : "";
  if (!raw || raw.length > 2048) throw new Error("Provide an indicator (public IP, domain, URL, or file hash).");

  if (type === "ip") {
    const value = normalizeIpAddress(raw);
    if (!value) throw new Error("Enter a valid IP address.");
    if (!isPublicIpAddress(value)) throw new Error("External threat-intelligence lookups are limited to public IP addresses; private, loopback and reserved IPs are blocked.");
    return { type, value };
  }

  if (type === "domain") {
    if (!/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(raw)) throw new Error("Enter a valid domain.");
    if (isLocalHostname(raw)) throw new Error("Local and reserved hostnames cannot be sent to external threat-intelligence providers.");
    return { type, value: raw.toLowerCase() };
  }

  if (type === "hash") {
    if (!/^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/.test(raw)) throw new Error("Enter a valid MD5, SHA-1 or SHA-256 hash.");
    return { type, value: raw.toLowerCase() };
  }

  if (type === "url") {
    let url;
    try { url = new URL(raw); } catch { throw new Error("Enter a valid URL."); }
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Only HTTP/HTTPS URLs without embedded credentials are supported.");
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const hostIp = normalizeIpAddress(host);
    if (hostIp && !isPublicIpAddress(hostIp)) throw new Error("URLs containing private, loopback or reserved IP addresses cannot be sent to external providers.");
    if (!hostIp && isLocalHostname(host)) throw new Error("Local and reserved hostnames cannot be sent to external threat-intelligence providers.");
    return { type, value: url.toString() };
  }

  throw new Error("Choose indicator type: ip, domain, url or hash.");
}
