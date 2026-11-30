# Phase 5 — Autonomous Investigation Engine

**Branch:** `phase-5-investigation-engine`  
**Status:** Implementation and validation in progress.

## Investigation targets

The agent accepts a case ID or an analyst prompt describing a host, account, source/destination IP, event ID, URL, domain or file hash. Entity extraction is conservative: an IP is labelled source or destination only when the case data or prompt explicitly establishes that direction. An undirected indicator remains an indicator, not a guessed source address.

## Evidence and timeline

- Every exact, time-window-matched telemetry row is reduced to a bounded event summary: time, source, event type/ID, host, account, IPs, process, finding and event categories.
- Original case-linked events are shown as uncorroborated context until an independent read-only connector matches them.
- Duplicate events are removed using source + event ID, or a composite event key; a later connector match upgrades the original event to corroborated.
- Timeline is ordered by event time where timestamps exist; events without reliable time are kept but not used to claim chronology.
- The timeline is capped at 100 entries per run and individual connector evidence at 50 matched rows.
- Authentication, process execution, privilege changes, malware findings and network telemetry are represented as explicit event categories.

## Attack-chain and root-cause reasoning

The deterministic engine derives a cautious progression from independently matched event categories; original alert rows alone do not support a root-cause conclusion. It only supports an account-compromise sequence when failed authentication is followed by a successful authentication for the same account, on the same host when both host values are available, with valid timestamps.

Root-cause statements are qualitative hypotheses, not proof. Confidence increases only when independent consistent telemetry sources corroborate the sequence. Missing timestamps, source authenticity, unknown parent processes and absent telemetry remain explicit caveats.

## UI and persistence

- Investigation records now persist the structured timeline, attack chain and root-cause assessment alongside evidence and hypotheses.
- The investigation panel displays the root-cause summary, qualitative confidence, observed progression and matched event timeline.
- The deterministic assessment remains primary; optional LLM narrative remains separate.

## Limits

- This phase provides on-demand case/entity investigation. Continuous alert-triggered execution and queue-based orchestration are Phase 6.
- The current root-cause engine is deterministic and rule-based; analyst feedback and learned baselines are Phase 7.
- Timeline summaries are based only on returned, matched connector rows; they do not reconstruct missing events or prove an entire attack chain.
