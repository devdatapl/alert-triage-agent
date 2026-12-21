# ADR 0004: Deterministic guardrails, tuned by the eval

- Status: accepted
- Date: 2026-12

## Context

The model is instructed to treat alert data as untrusted, but instructions are not a security
boundary. Some rules must hold even if the model is manipulated.

## Decision

Pre-processing marks untrusted fields that look like instructions to an AI. Post-processing:

1. sets `injection_suspected` if markers were found;
2. turns a `false_positive` or `benign_true_positive` verdict into `needs_more_info` when markers
   were found, so an injected incident is never closed automatically;
3. forces human approval on all actions and corrects the incident id.

## What the eval changed

The first version also refused every `false_positive` on a severity-1 signature. Running the
eval showed the cost: case C07 (the DNS heuristic misfiring on CDN telemetry, a genuine false
positive) became impossible to answer correctly for *any* model. The rule protected nothing that
rule 2 did not already cover, and it would have trained analysts to ignore the verdict field.
It was removed; severity-1 false positives now go to the report like any other verdict.

## Consequences

- Injection flag accuracy in the eval is partly the guardrail's work, and the README says so.
- The regexes are a tripwire for common phrasings, not a complete filter; rule 2 limits the
  damage when they miss and the model is fooled.
