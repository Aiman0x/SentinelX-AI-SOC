export const WINDOWS_ARCHIVE_EVENT_FILTER_SQL = "lower(event_type) LIKE 'windows_event_%'";

export function matchesWindowsTelemetrySource(source, eventType) {
  const normalizedSource = String(source ?? "").toLowerCase();
  if (normalizedSource === "windows_security" || normalizedSource === "sysmon") return true;
  return normalizedSource === "wazuh" && /^windows_event_/i.test(String(eventType ?? ""));
}
