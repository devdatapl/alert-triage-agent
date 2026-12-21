# ADR 0003: Read-only tools, containment stays with humans

- Status: accepted
- Date: 2026-12

## Context

An agent that can block IPs or isolate hosts would close the loop faster. It would also give an
attacker who controls alert content (a URL, a DNS name) a path to make the agent act, e.g. block
the company's own payment provider.

## Decision

Every tool is a lookup. Proposed containment is part of the structured result, and code forces
`requires_human_approval = true` on every action regardless of what the model returns.

## Alternatives considered

- Write tools behind a human-approval prompt in the loop. Workable, but it mixes an interactive
  step into a batch job and still exposes the action surface to injected text.
- Allow-listed automatic actions (e.g. block only IPs with malicious reputation). Reasonable next
  step once the eval shows a low false-positive rate; out of scope for now.

## Consequences

- The worst outcome of a successful injection is a wrong verdict, which the guardrail and the
  human review are designed to catch, not an action in the network.
