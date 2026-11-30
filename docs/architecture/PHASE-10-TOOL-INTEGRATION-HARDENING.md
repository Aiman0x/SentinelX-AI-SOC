# Phase 10 — Tool Integration and Response Framework

## Read-only connector layer

The existing connector framework provides user/organization-configured adapters for:
- Wazuh alert stream and enrolled endpoint collectors
- Windows Security and Sysmon telemetry
- Suricata and Zeek network telemetry
- ClamAV and YARA scan results
- VirusTotal, AbuseIPDB and URLScan threat intelligence
- ActivePieces workflow bridge

Connector credentials are encrypted in tenant/user-scoped KV storage. The AI tool catalog exposes only adapters whose query capability is explicitly enabled and configured. The Cloudflare Response connector is action-only and is excluded from the read-only AI tool catalog.

## Indicator safety hardening

- External IP lookups now require a valid, globally public IPv4/IPv6 address.
- Private, loopback, link-local, carrier-grade NAT, documentation, reserved and multicast ranges are blocked before calling a threat-intelligence provider.
- Domain and URL validation rejects localhost, local/internal/test/example/reserved hostnames, non-HTTP(S) protocols and embedded credentials.
- File hash lookups accept only MD5, SHA-1 or SHA-256 lengths.
- The same validation is applied to VirusTotal, AbuseIPDB and URLScan queries.

## Analyst workflow

The Threat Intelligence workspace supports audited on-demand lookups through already-configured providers. Provider keys remain server-side; results are displayed as returned and are not silently interpreted as proof of compromise.

## Response safety

- Read-only agent tools remain separate from action-only connectors.
- Cloudflare IP blocking requires an owner/admin approval workflow, a configured zone and a bound action target.
- Tool execution records an audit start event before running and records success/failure afterward.
- No automatic host isolation, account disablement or firewall change is enabled by the AI agent.

## Validation

Unit tests cover public/private IP handling, reserved domains, URL protocols/credentials and supported hash lengths. CI validates the frontend, Worker bundle and existing poller scripts.
