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

export function isAuthenticationFailureEvent(eventType, message, eventCode) {
  const code = String(eventCode ?? "");
  if (code === "4625") return true;
  if (code === "4624") return false;
  const text = [eventType, message].map(value => String(value ?? "")).join(" ");
  return /4625|fail(?:ed|ure)?|authentication failure/i.test(text);
}

export function isAuthenticationSuccessEvent(eventType, message, eventCode) {
  const code = String(eventCode ?? "");
  if (code === "4624") return true;
  if (code === "4625") return false;
  const text = [eventType, message].map(value => String(value ?? "")).join(" ");
  return /4624|success/i.test(text);
}

export function authenticationWindowBounds(observedAt, minutes = 10) {
  const endMs = Date.parse(String(observedAt ?? ""));
  const duration = Math.max(1, Math.min(60, Number(minutes) || 10)) * 60_000;
  if (!Number.isFinite(endMs)) return null;
  return {
    start: new Date(endMs - duration).toISOString(),
    end: new Date(endMs).toISOString()
  };
}

export const AUTH_FAILURE_EVENT_FILTER_SQL = "(lower(event_type) LIKE '%fail%' OR lower(event_type)='windows_failed_login' OR lower(event_type)='windows_event_4625' OR json_extract(normalized_json,'$.eventCode')='4625' OR json_extract(normalized_json,'$.eventData.EventID')='4625' OR json_extract(normalized_json,'$.eventData.eventID')='4625' OR (lower(message) LIKE '%failed to log on%' AND COALESCE(json_extract(normalized_json,'$.eventCode'),json_extract(normalized_json,'$.eventData.EventID'),json_extract(normalized_json,'$.eventData.eventID'),'')<>'4624'))";

export const AUTH_SUCCESS_EVENT_FILTER_SQL = "(lower(event_type) LIKE '%success%' OR lower(event_type)='windows_successful_login' OR lower(event_type)='windows_event_4624' OR json_extract(normalized_json,'$.eventCode')='4624' OR json_extract(normalized_json,'$.eventData.EventID')='4624' OR json_extract(normalized_json,'$.eventData.eventID')='4624' OR (lower(message) LIKE '%successfully logged on%' AND COALESCE(json_extract(normalized_json,'$.eventCode'),json_extract(normalized_json,'$.eventData.EventID'),json_extract(normalized_json,'$.eventData.eventID'),'')<>'4625'))";
