const WINDOWS_SECURITY_IDS = new Set([
  "1102", "4624", "4625", "4648", "4672", "4688", "4697", "4698", "4702",
  "4719", "4720", "4728", "4732", "4738", "4740", "4756", "4765", "4767",
  "4768", "4769", "4771", "4776", "4778", "4779", "4798", "4799", "5140",
  "5145", "5379", "4104", "4657", "4663"
]);
const SYSMON_IDS = new Set(["1", "3", "7", "8", "10", "11", "12", "13", "14", "15", "22", "23", "25", "26"]);
const LINUX_SECURITY_ACTIVITY = /(?:sshd.*(?:failed|invalid|accepted|authentication|disconnect)|failed password|invalid user|accepted (?:password|publickey)|pam_unix.*(?:authentication failure|session opened|session closed)|sudo:|\bsu:|\b(?:useradd|usermod|userdel|groupadd|groupmod|groupdel)\b|authentication failure|account locked|audit.*(?:denied|failed)|avc: denied|polkit.*(?:denied|authentication)|(?:iptables|nftables|ufw).*(?:block|drop|deny))/i;

/**
 * Reduce routine Wazuh raw-archive noise before queueing. Wazuh alert documents
 * and events from every other source are preserved unchanged.
 */
export function shouldIngestWazuhArchiveEvent(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return true;
  const event = value.payload && typeof value.payload === "object" && !Array.isArray(value.payload)
    ? { ...value, ...value.payload } : value;
  if (String(event.dataOrigin ?? event.data_origin ?? "").toUpperCase() !== "WAZUH_ARCHIVE") return true;

  const eventType = String(event.eventType ?? event.event_type ?? "").toLowerCase();
  const eventData = event.eventData && typeof event.eventData === "object" ? event.eventData : {};
  const eventCode = String(eventData.EventID ?? eventData.eventID ?? eventData.eventId ?? event.eventCode ?? "");
  const channel = String(eventData.channel ?? eventData.Channel ?? "").toLowerCase();
  const provider = String(eventData.providerName ?? eventData.ProviderName ?? "").toLowerCase();
  if (eventType.startsWith("windows_event_") || channel.includes("windows")) {
    if (WINDOWS_SECURITY_IDS.has(eventCode)) return true;
    return channel.includes("sysmon") && SYSMON_IDS.has(eventCode) ||
      provider.includes("sysmon") && SYSMON_IDS.has(eventCode);
  }

  const message = [
    event.message,
    eventData.fullLog,
    eventData.full_log,
    eventData.message
  ].filter(x => typeof x === "string").join(" ");
  return LINUX_SECURITY_ACTIVITY.test(message);
}
