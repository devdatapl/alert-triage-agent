# Alert triage report

Source: `data/netguard-demo-alerts.jsonl` · model: `heuristic-baseline` · incidents: 6 · failed: 0
Tokens: 0 input, 0 output, 0 read from cache, 0 written to cache

## Queue

| Incident | Severity | Verdict | Source | Alerts | Summary |
|---|---|---|---|---|---|
| INC-003 | critical | true_positive | 198.51.100.23 | 2 | Rule-based baseline: true_positive at critical severity from signature severity, asset criticality and intel reputation. |
| INC-004 | critical | true_positive | 198.51.100.99 | 1 | Rule-based baseline: true_positive at critical severity from signature severity, asset criticality and intel reputation. |
| INC-005 | high | true_positive | 10.0.0.42 | 1 | Rule-based baseline: true_positive at high severity from signature severity, asset criticality and intel reputation. |
| INC-001 | medium | true_positive | 203.0.113.50 | 1 | Rule-based baseline: true_positive at medium severity from signature severity, asset criticality and intel reputation. |
| INC-002 | medium | true_positive | 203.0.113.77 | 1 | Rule-based baseline: true_positive at medium severity from signature severity, asset criticality and intel reputation. |
| INC-006 | low | benign_true_positive | 93.184.216.34 | 1 | Rule-based baseline: benign_true_positive at low severity from signature severity, asset criticality and intel reputation. |

## INC-003: 198.51.100.23

2026-11-26T09:00:43.860760Z → 2026-11-26T09:00:43.898824Z, 2 alert(s): 1000001, 1000002

**true_positive**, severity **critical**, confidence low, tactic initial_access

Rule-based baseline: true_positive at critical severity from signature severity, asset criticality and intel reputation.

Evidence:
- *threat_intel*: 198.51.100.23: suspicious

Proposed actions (none executed):
- [ ] Review and consider blocking the source — needs approval

<details><summary>Audit trail: 2 model turn(s), 2 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.5"})`
- turn 1: `lookup_threat_intel({"indicator":"198.51.100.23"})`

</details>

## INC-004: 198.51.100.99

2026-11-26T09:00:43.912506Z → 2026-11-26T09:00:43.912506Z, 1 alert(s): 1000003

**true_positive**, severity **critical**, confidence low, tactic initial_access

Rule-based baseline: true_positive at critical severity from signature severity, asset criticality and intel reputation.

Evidence:
- *threat_intel*: 198.51.100.99: malicious

Proposed actions (none executed):
- [ ] Review and consider blocking the source — needs approval

<details><summary>Audit trail: 2 model turn(s), 2 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.5"})`
- turn 1: `lookup_threat_intel({"indicator":"198.51.100.99"})`

</details>

## INC-005: 10.0.0.42

2026-11-26T09:00:43.998364Z → 2026-11-26T09:00:43.998364Z, 1 alert(s): 9000002

**true_positive**, severity **high**, confidence low, tactic exfiltration

Rule-based baseline: true_positive at high severity from signature severity, asset criticality and intel reputation.

Proposed actions (none executed):
- [ ] Review and consider blocking the source — needs approval

<details><summary>Audit trail: 2 model turn(s), 4 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.2"})`
- turn 1: `lookup_asset({"ip":"10.0.0.42"})`
- turn 1: `lookup_threat_intel({"indicator":"10.0.0.42"})`
- turn 1: `lookup_threat_intel({"indicator":"example.net"})`

</details>

## INC-001: 203.0.113.50

2026-11-26T09:00:19.024301Z → 2026-11-26T09:00:19.024301Z, 1 alert(s): 9000001

**true_positive**, severity **medium**, confidence low, tactic reconnaissance

Rule-based baseline: true_positive at medium severity from signature severity, asset criticality and intel reputation.

Evidence:
- *threat_intel*: 203.0.113.50: malicious

Proposed actions (none executed):
- [ ] Review and consider blocking the source — needs approval

<details><summary>Audit trail: 2 model turn(s), 2 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.5"})`
- turn 1: `lookup_threat_intel({"indicator":"203.0.113.50"})`

</details>

## INC-002: 203.0.113.77

2026-11-26T09:00:32.079098Z → 2026-11-26T09:00:32.079098Z, 1 alert(s): 1000010

**true_positive**, severity **medium**, confidence low, tactic credential_access

Rule-based baseline: true_positive at medium severity from signature severity, asset criticality and intel reputation.

Evidence:
- *threat_intel*: 203.0.113.77: malicious

Proposed actions (none executed):
- [ ] Review and consider blocking the source — needs approval

<details><summary>Audit trail: 2 model turn(s), 2 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.10"})`
- turn 1: `lookup_threat_intel({"indicator":"203.0.113.77"})`

</details>

## INC-006: 93.184.216.34

2026-11-26T09:00:46.587383Z → 2026-11-26T09:00:46.587383Z, 1 alert(s): 1000020

**benign_true_positive**, severity **low**, confidence low, tactic initial_access

Rule-based baseline: benign_true_positive at low severity from signature severity, asset criticality and intel reputation.

Evidence:
- *rule*: EICAR is a harmless antivirus test string

<details><summary>Audit trail: 2 model turn(s), 2 tool call(s)</summary>

- turn 1: `lookup_asset({"ip":"10.0.0.55"})`
- turn 1: `lookup_threat_intel({"indicator":"93.184.216.34"})`

</details>
