# ADR 0002: A hand-written agent loop on the Messages API

- Status: accepted
- Date: 2026-12

## Context

The agent calls tools over several turns. The options are the SDK's beta tool runner, a manual
loop on the Messages API, or a hosted agent platform (Claude Managed Agents).

## Options considered

| Option | Pros | Cons |
|---|---|---|
| Managed Agents | Anthropic hosts the loop and a sandbox; versioned agent configs | The tools need local data (inventory, intel); the project is meant to show the loop itself; adds session cost and stored session history |
| SDK tool runner | Least code; validates tool inputs | Beta; stop reasons such as `schema_enforcement_failed` and the audit trail need hooks anyway |
| **Manual loop** | Every stop reason explicit; audit trail; easy to test with a scripted fake | ~100 lines to maintain |

## Decision

A manual loop behind a small `ModelClient` interface. Rules it enforces:

- tools run only when `stop_reason` is `tool_use`; a turn that ended on `refusal` or `max_tokens`
  never runs its tool calls (a cut-off input can look valid);
- all tool results of a turn go back in one user message;
- `schema_enforcement_failed` discards the response and resends once; an invalid final JSON gets
  one corrective message; then the incident is marked failed and the report says "handle manually";
- at most 8 turns per incident.

## Consequences

- Six unit tests drive the loop with scripted responses, including every failure path.
- If the project needed long-running, multi-hour investigations or a sandbox to run commands,
  Managed Agents would be the better fit and this decision should be revisited.
