# Phase 9 — SOC Console and Analyst Experience

## Console additions

- The Overview dashboard now includes a recent autonomous-agent activity feed, showing saved run status, time, engine mode, tool-call count, evidence assessment and a link back to the case investigation.
- A dedicated Threat Intelligence workspace shows configured provider status, cached public-IP enrichments, the event/host context that triggered each lookup, provider response states and cache expiry.
- Authorized workspace owners/admins can test configured VirusTotal/AbuseIPDB providers using the existing fixed public test indicator. The UI never reveals stored API keys.
- Threat Intelligence is now a first-class navigation destination.

## Existing console capabilities retained

The current console already contains live security alerts, Windows telemetry, incident/case handling, the autonomous investigation workspace, agent run history, evidence references, assets, connector configuration, detection rules, response playbooks, audit logs and user administration.

## Data and safety

- All new views use authenticated backend APIs; no synthetic events or placeholder threat-intelligence data are introduced.
- Threat-intelligence lookups shown here are scheduled public-IP enrichments already stored for the current workspace. This page does not claim to perform arbitrary on-demand IOC searches.
- Provider testing uses only the fixed public test IP 8.8.8.8.
- Credentials remain server-side in encrypted storage.
- Agent activity is read-only and does not expose secret values or permit response actions.

## Validation

The existing CI suite typechecks/builds the frontend and validates the Cloudflare Worker bundle. Manual UI acceptance should confirm navigation, empty/error/loading states, provider test authorization and case deep-links.
