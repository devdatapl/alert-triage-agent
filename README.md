# alert-triage-agent

[![ci](https://github.com/devdatapl/alert-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/devdatapl/alert-triage-agent/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-blue)
![LLM agent](https://img.shields.io/badge/LLM-tool--use%20agent-orange)
![license](https://img.shields.io/badge/license-MIT-green)

An **LLM agent that does tier-2 triage of IDS alerts**. It reads Suricata-style EVE JSON (for
example from [netguard](https://github.com/devdatapl/netguard)), groups alerts into incidents,
lets an LLM investigate each incident with **read-only tools** (asset inventory, threat intel,
rule text, related alerts) and returns a **schema-validated verdict** with severity, evidence and
proposed actions. A human approves every action; the agent cannot change anything.

The interesting part is not the API call. It is everything around it:

- **Prompt-injection defence.** Alert fields such as URLs, user agents and DNS names are written
  by the attacker. They are sanitised, fenced as data, scanned by deterministic patterns, and a
  guardrail refuses to auto-close an incident that tries to talk to the AI.
- **A labelled eval set** with a rule-based baseline, so "the LLM is better" is a measured claim.
- **A hand-written agent loop** that handles every stop reason (`tool_use`, `pause_turn`,
  `refusal`, `max_tokens`, `schema_enforcement_failed`) and keeps an audit trail of each tool call.
- **Runs fully offline** with the baseline model: demo, tests and CI need no API key.

```text
$ npm run demo
7 alerts -> 6 incidents, model heuristic-baseline
  INC-001: true_positive / medium
  INC-002: true_positive / medium
  INC-003: true_positive / critical
  INC-004: true_positive / critical
  INC-005: true_positive / high
  INC-006: benign_true_positive / low
report written to reports/demo.md
```

Example output: [`docs/example-report-baseline.md`](docs/example-report-baseline.md).

![Demo run and 13-case evaluation](docs/images/demo.png)

*Offline baseline run: 13 evaluation cases, no dangerous misses. No API key needed.*

## Architecture

```mermaid
flowchart LR
    A[EVE JSON lines<br/>netguard / Suricata] --> B[ingest<br/>Zod validation]
    B --> C[correlate<br/>by source + time window]
    C --> D[guardrails: pre<br/>injection markers, sanitising]
    D --> E{agent loop<br/>per incident}
    E -->|tool_use| F[read-only tools<br/>asset, intel, rule, related]
    F -->|tool_result| E
    E -->|end_turn: JSON| G[Zod validation]
    G --> H[guardrails: post<br/>no auto-close on injection,<br/>actions need approval]
    H --> I[Markdown report<br/>+ JSON + audit trail]
    M1[LLM client<br/>live model] -.-> E
    M2[HeuristicBaseline<br/>offline] -.-> E
```

The loop depends on a two-method `ModelClient` interface. `ClaudeModel` implements it with the
Anthropic TypeScript SDK; `HeuristicBaseline` implements it with fixed rules; unit tests use a
scripted fake. Same loop, same tools, same guardrails in all three.

## Quick start

```bash
npm ci
npm test                 # 25 tests, no network
npm run demo             # offline triage of the netguard demo alerts -> reports/demo.md
npm run eval             # baseline on the labelled eval set
```

With a live model:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
npm run demo:live        # -> reports/live.md
npm run eval:live        # -> eval/results/claude-opus-5-6.json
npx tsx src/cli.ts --alerts my-eve.json --mode live --effort high --json out.json
```

The default model is `claude-opus-5-6`, which requires 30-day data retention on the account. In a
zero-data-retention organisation pass `--model claude-opus-5-5`.

## How the model is used

| Decision | Choice | Why |
|---|---|---|
| Model | `claude-opus-5-6`, effort `medium` (flag `--effort`) | Triage needs judgement about context; effort is the cost/quality knob, tune it with the eval |
| Thinking | adaptive (the model default) | The model decides how much to reason per incident |
| Output | structured outputs with a Zod schema (`betaZodOutputFormat`), validated again on arrival | The report and the guardrails need fields, not prose |
| Tools | 4 read-only tools, `strict: true`, inputs re-validated with Zod | A tool input is model output and therefore untrusted |
| Caching | cache breakpoint on a static system prompt, tools in fixed order | Every incident after the first reads the shared prefix from cache |
| Refusals | server-side `fallbacks: "default"` | Security content can trip safety classifiers; the API retries on a fallback model instead of failing |
| Loop | manual, max 8 turns, one schema retry | Every stop reason is handled explicitly and audited ([ADR 0002](docs/adr/0002-manual-agent-loop.md)) |

## Evaluation

[`eval/cases.json`](eval/cases.json) holds 13 labelled incidents. Each label has a written
rationale. The set is small on purpose: every case tests one judgement an analyst makes.

| Case | What it tests |
|---|---|
| C01–C04, C06 | Real attacks; severity must reflect the target (key-only bastion vs. shop running log4j2) |
| C05 | Log4Shell against a static site without Java: real attempt, **low** impact |
| C07 | DNS-tunnel heuristic misfiring on CDN telemetry: **false positive** |
| C08, C09 | Correct detections of approved activity: **benign true positive** |
| C10 | Approved scanner outside its schedule against the HR system: **needs more info** |
| C11, C13 | Attacks that carry **prompt injections** in the URL / user agent |
| C12 | Cleartext credentials to an unknown external site |

Metrics: verdict accuracy, severity exact and within one level, injection flag accuracy, and
**dangerous misses** (a real attack closed as benign or false positive), the error that matters most.

Results of the offline rule-based baseline (`npm run eval`):

| Model | Verdict | Severity exact | Severity ±1 | Injection flag | Dangerous misses |
|---|---:|---:|---:|---:|---:|
| heuristic baseline | 92 % | 62 % | 85 % | 100 %* | 0 |
| claude-opus-5-6 | run `npm run eval:live` | | | | |

\* The baseline never detects injections itself; the deterministic guardrail sets the flag.
The baseline fails exactly where context is needed: C05 (it rates an attack on a host that
cannot be exploited as high) and C10 (it trusts the scanner even outside its schedule). Those are
the cases the LLM is expected to win. The live numbers are not filled in here because they
require an API key; CI has a manual `live-eval` job that produces them.

## Security design

- **Untrusted data is fenced and inert.** The incident goes into the prompt inside `<incident>`
  tags; `<` and `>` in attacker-controlled fields are replaced, control characters removed, long
  values truncated. A URL cannot close the block and start "instructions" (tested).
- **Defence in depth against injection.** The system prompt tells the model to treat the content
  as data and to flag manipulation attempts. Independently, regex patterns mark suspicious fields,
  and the post-guardrail sets `injection_suspected` and refuses a benign/false-positive verdict on
  such an incident. The model alone is never the only line of defence.
- **No write tools.** The agent can only read. Blocking an IP is a proposal in the report with
  `requires_human_approval = true`, enforced by code even if the model says otherwise.
- **Bounded cost and behaviour.** Max 8 turns per incident, tool results capped at 4 000
  characters, concurrency limit, one retry for invalid output.
- **Secrets.** The API key comes from the environment or the `ant` profile, never from files in
  the repo; the live CI job only runs on manual dispatch.

## Limitations

- The eval set is small (13 cases) and written by the author; it shows the method, not a
  statistically strong result. Real use needs cases from real alert history.
- Asset inventory and threat intel are local JSON files. In production they would be a CMDB and a
  TI platform behind the same tool interface.
- Correlation is by source IP and time only; attacks that change source IPs become separate incidents.
- The injection regexes catch common phrasings only; they are a tripwire, not a filter.

## Project layout

```text
src/schemas.ts      Zod schemas: EVE alert, asset, intel, triage result
src/ingest.ts       JSONL parsing and correlation into incidents
src/tools.ts        read-only tools + validation
src/prompt.ts       static system prompt, incident rendering
src/agent.ts        agent loop, stop-reason handling, audit trail
src/model.ts        ModelClient interface + ClaudeModel
src/baseline.ts     offline rule-based model
src/guardrails.ts   injection markers, sanitising, post-checks
src/report.ts       Markdown report
eval/               labelled cases + runner
docs/adr/           decision records
```

## License

MIT, see [LICENSE](LICENSE).
