# Phase 1 — Event Intelligence and Normalization

**Release commit:** `b5df861189fa73dcfa45650febd23cb213072da7`  
**Pull request:** [#57 — Phase 0 audit + Phase 1 event normalization](https://github.com/Aiman0x/SentinelX-AI-SOC/pull/57)  
**Production Worker version:** `109` (`2bac24c8-20d5-4a68-b30e-27e555c6a4ba`), 100% traffic  
**Deployment:** 2026-11-30 07:47:14 UTC  
**Status:** Code and build deployed; live telemetry smoke test pending fresh collector heartbeat.

## Delivered

1. Added deterministic IPv4/IPv6 literal parsing and canonicalization in `cloudflare-worker/src/normalization.mjs`.
2. Normalized IPv4 octets and compressed IPv6 notation, including IPv4-mapped IPv6 values.
3. Rejected malformed values, hostnames, address-with-port strings, and zone-scoped IPv6 strings from normalized IP fields. The original event remains available in the existing scrubbed raw payload.
4. Added timestamp parsing for ISO-8601, Unix epoch seconds and Unix epoch milliseconds.
5. Added explicit `observedAtSource` metadata: `event` when the source event contains a valid timestamp, or `ingest_time` when ingestion time is used as a fallback.
6. Added `sourceIpStatus` and `destinationIpStatus` metadata (`valid`, `invalid`, `missing`) so downstream enrichment can distinguish missing indicators from malformed values.
7. Advanced normalized event metadata from schema version `1.0` to `1.1`; the top-level event/queue contract remains backward-compatible.

## Validation

- Four Node built-in regression tests cover IPv4, IPv6, malformed addresses, ISO timestamps, epoch seconds/milliseconds, ingestion-time fallback and invalid timestamps.
- Local Node 22 execution: 4 passed, 0 failed.
- PR validation run `46376232566`: frontend typecheck/build passed; normalization tests passed; Wrangler Worker dry-run passed; Wazuh poller Python and shell checks passed.
- Additional feature-branch validation run `46376232537`: frontend build and Worker dry-run passed.
- Production deployment run `46376347551`: completed successfully.
- Cloudflare metadata confirms Worker version 109 is active at 100%.

## Production smoke-test limitation

A read-only D1 query after deployment found no new event rows after 2026-11-30 07:47:14 UTC, so no live event had yet exercised schema version 1.1 in production. The latest stored Wazuh event and Linux collector heartbeat were both at approximately 07:06 UTC. Windows Security telemetry was last seen on 2026-11-14. Therefore:
- The code is deployed and its unit/build/bundle checks pass.
- The current production Wazuh collector heartbeat is stale and must be restored/verified before a live post-release ingestion test can be marked passed.
- Do not fabricate a successful end-to-end event test or mark the new schema observed until a real authorized event is received.

## Contract example

```json
{
  "schemaVersion": "1.1",
  "observedAt": "2026-11-30T07:00:00.000Z",
  "observedAtSource": "event",
  "sourceIp": "2001:db8::1",
  "sourceIpStatus": "valid",
  "destinationIp": null,
  "destinationIpStatus": "missing"
}
```

This example documents the normalized metadata shape; it is not a claim that this exact event was received in production.

## Next phase dependencies

- Threat-intelligence enrichment must only query syntactically valid, globally routable external IPs/domains/hashes.
- GeoIP is approximate network geolocation, never proof of an attacker's physical identity.
- Enrichment must record provider, lookup time, cache age, confidence, errors and data provenance.
- Customer indicators must not be transmitted to a third-party provider without an authorized tenant integration and clear configuration.
- API keys must be tenant-scoped, encrypted and never copied into model prompts or logs.
