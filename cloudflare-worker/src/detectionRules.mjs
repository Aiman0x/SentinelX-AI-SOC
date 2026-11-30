export function passwordSprayFinding(distinctAccountCount) {
  const count = Math.max(0, Math.floor(Number(distinctAccountCount) || 0));
  if (count < 5) return null;
  return {
    distinctAccountCount: count,
    severity: count >= 10 ? "critical" : "high",
    confidence: count >= 10 ? 94 : 88
  };
}

export function isPrivilegedGroupName(value) {
  if (typeof value !== "string") return false;
  return /(?:domain admins|enterprise admins|schema admins|administrators|account operators|server operators|backup operators|dnsadmins)/i.test(value);
}
