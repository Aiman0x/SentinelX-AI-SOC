# SentinelX Customer Onboarding Guide

## 1. Create a workspace

1. Open the SentinelX URL provided by your workspace administrator.
2. Sign in using your organization account.
3. Ask the workspace owner to invite the required analysts and assign the least-privilege role.
4. Confirm the organization and role shown in the user menu before connecting data sources.

## 2. Enroll host collectors

1. Open **Integrations → Host Collectors**.
2. Create a collector for each authorized Windows or Linux endpoint.
3. Copy the enrollment token once and store it in the host's protected secret store.
4. Install the appropriate collector/poller using the versioned setup guide.
5. Verify that the collector reports a fresh heartbeat before expecting telemetry.

Collector tokens are credentials. Do not commit them to source control, share them in chat, or place them in screenshots. Revoke a lost token and enroll a replacement.

## 3. Connect security tools

Open **Connect your tools** and configure only the integrations your organization uses. Depending on the connector, this may include Wazuh, Sysmon, Windows Security, Suricata, Zeek, ClamAV, YARA, VirusTotal, AbuseIPDB, URLScan and ActivePieces.

- Use dedicated least-privilege API keys.
- Credentials are stored encrypted by the SentinelX backend and are not displayed again.
- A saved connector is not considered healthy until its live test succeeds.
- External threat-intelligence queries are read-only. Avoid submitting confidential or personal indicators to third-party providers and review their terms.
- Local/private IPs are blocked from external threat-intelligence lookups.

## 4. Validate telemetry

1. Open **Windows Telemetry** or **Security Alerts**.
2. Confirm source, timestamp, host, account and event type.
3. Open **Incidents & Cases** and check whether correlated activity created an incident.
4. Review evidence before accepting a detection conclusion.
5. If the expected telemetry is absent, verify the collector, permissions, event channels and network path before changing detection rules.

## 5. Investigate an incident

1. Open an incident and start the autonomous investigation.
2. Review the agent's plan, read-only tool calls, evidence verification, hypotheses, timeline and confidence.
3. Treat uncorroborated source context as unverified until an independent connector confirms it.
4. Use the **Analyst feedback** panel to label a result after reviewing the evidence.
5. Generate the professional incident report and use the browser's Print → Save as PDF action if a PDF copy is required.

SentinelX does not automatically isolate hosts, disable accounts or block network traffic. Any response action must follow the separately configured approval workflow.

## 6. Workspace responsibilities

- Review connector health and agent activity regularly.
- Keep collector tokens and provider API keys private.
- Review false-positive and conflicting analyst feedback; feedback metrics are advisory and do not automatically modify rules.
- Confirm evidence retention and export requirements with the workspace owner.
- Use a separate lab workspace for attack simulations and test events; do not seed synthetic records into production incidents.
