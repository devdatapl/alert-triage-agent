# ADR 0001: Use the LLM for triage, not for detection

- Status: accepted
- Date: 2026-12

## Context

Two places in a SOC pipeline could use an LLM: detecting attacks in raw traffic, or deciding what
an existing alert means. Detection runs on every packet; triage runs on a few incidents per hour
and needs context (what does the target run, who owns it, is the source known).

## Options considered

1. **LLM as detector** over packets or flows. Expensive per event, slow, hard to evaluate, and
   the IDS already does this deterministically.
2. **LLM as triage analyst** over correlated incidents, with lookups as tools. Low volume, the
   work is judgement over heterogeneous context, which is where LLMs are strong.
3. **No LLM**: a rule engine for triage. Cheap and predictable but brittle: every new context
   rule ("static site cannot run Java") has to be written by hand.

## Decision

Option 2. Deterministic code keeps everything that must be exact: parsing, correlation, injection
tripwires, approval rules. The model only judges. Option 3 is kept as the offline baseline, so the
value of the LLM is measured against it instead of assumed.

## Consequences

- Cost scales with incidents, not alerts (7 demo alerts become 6 incidents; a port scan with
  thousands of packets is one alert in netguard already).
- The baseline makes CI and the demo free and deterministic.
