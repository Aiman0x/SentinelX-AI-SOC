# Phase 4 — SentinelX Autonomous Agent Core

**Branch:** `phase-4/autonomous-agent-core`  
**Status:** Implementation and validation in progress.

## Architecture

The investigation planner is code-first. An LLM is not required to choose actions, execute tools, verify results or decide when to stop. If a workspace has an LLM configured, it is used only as an optional final explanation layer. The deterministic conclusion remains separate and is always retained.

### Agent behavior

1. **Observe / model the case:** extract host, account, source/destination IP, event IDs, event types and bounded event-time window from the case or analyst prompt.
2. **Set goals and hypotheses:** create hypotheses for credential attacks, account compromise, suspicious process execution, privilege changes, malicious network activity and known indicators as supported by the supplied context.
3. **Plan by utility:** score candidate read-only tools using 45% expected information gain, 35% expected risk reduction, 20% uncertainty reduction, minus estimated tool cost, adjusted for connector health and source diversity.
4. **Act:** execute one bounded, schema-validated connector query at a time. Failed-health tools are skipped; private/internal IPs and private-IP URLs are not sent to external reputation tools.
5. **Verify:** compare returned host/account/IP fields and event timestamps with the investigation window. External reputation results remain partial signals, never local proof.
6. **Re-plan:** update hypotheses and utility flags after every result, then choose the next action. A high-risk indicator raises the utility of network telemetry; matching process or authentication evidence raises the utility of relevant independent sources.
7. **Stop:** stop at the configured maximum (1–8 tool calls), 45-second time budget, or when no remaining eligible actions exist. Retry at most one transient connector failure.
8. **Persist:** save a running investigation record before tool execution and checkpoint after each result. Mark completed or failed at the end.

## Safety and trust boundaries

- Connector catalog only exposes read-only tools; the agent cannot contain hosts, disable accounts, change firewall rules or perform other destructive actions.
- Tool parameters are limited to the selected connector's declared query fields and bounded string lengths.
- Event logs, prompts and connector responses are untrusted data, not instructions.
- Sensitive values are masked before evidence persistence and optional LLM explanation.
- IP reputation lookups require a public/global IP. Private, loopback, link-local and reserved IPs are excluded.
- URLs are only considered when explicitly included in the analyst prompt; query strings and fragments are removed before provider lookup. Private-IP and local URLs are excluded.
- Domain and file-hash lookups are only considered when explicitly supplied in the analyst prompt, not automatically copied from event text.
- Existing workspace threat-intelligence cache is reused without repeat provider calls. Provider metadata can include country, ASN, network owner/ISP, abuse reports and reputation detections.
- Country/ASN/network-owner data describes provider-reported network registration or geolocation context; it does not identify the person operating an IP or establish a precise physical attacker location.
- A deterministic evidence review distinguishes consistent, partial and unverified results. "Consistent" means entity and time-window matching only; it does not authenticate the source or prove compromise.
- Optional LLM narrative is returned separately from the deterministic conclusion and cannot change the tool plan or execution history.

## Limits and next work

- This phase supplies the agent loop and bounded investigation. Phase 5 adds richer investigation chains, root-cause reasoning and case lifecycle decisions.
- The agent does not learn from analyst feedback yet; Phase 7 owns feedback and adaptive detection.
- Progress is checkpointed, but automatic resume after a Worker interruption is not implemented yet.
- Tool coverage depends on customer-configured connectors and their health.
- The current utility weights are initial heuristics and must be tuned against real labelled investigations.
