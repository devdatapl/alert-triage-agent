#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { parseArgs } from "node:util";
import { triageAll } from "./agent.js";
import { HeuristicBaseline } from "./baseline.js";
import { loadAssets, loadIntel, loadRules } from "./context.js";
import { correlate, loadEve } from "./ingest.js";
import { ClaudeModel, type Effort, type ModelClient } from "./model.js";
import { renderReport } from "./report.js";

const USAGE = `usage: triage --alerts eve.jsonl [options]
  --alerts FILE       EVE JSON lines from netguard or Suricata (required)
  --assets FILE       asset inventory (default data/assets.json)
  --intel FILE        threat-intel feed (default data/threat-intel.json)
  --rules FILE        rule file for get_rule (default data/netguard.rules)
  --mode mock|live    mock = offline rule-based baseline, live = Claude (default mock)
  --model ID          Claude model for live mode (default claude-opus-5-6)
  --effort LEVEL      low|medium|high|xhigh|max (default medium)
  --window MIN        correlation window in minutes (default 30)
  --concurrency N     incidents triaged in parallel (default 3)
  --out FILE          Markdown report (default: stdout)
  --json FILE         machine-readable results
Live mode credentials: ant auth login, or set ANTHROPIC_API_KEY.`;

async function main() {
  const { values } = parseArgs({
    options: {
      alerts: { type: "string" },
      assets: { type: "string", default: "data/assets.json" },
      intel: { type: "string", default: "data/threat-intel.json" },
      rules: { type: "string", default: "data/netguard.rules" },
      mode: { type: "string", default: "mock" },
      model: { type: "string" },
      effort: { type: "string", default: "medium" },
      window: { type: "string", default: "30" },
      concurrency: { type: "string", default: "3" },
      out: { type: "string" },
      json: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help || !values.alerts) {
    console.error(USAGE);
    process.exit(values.help ? 0 : 2);
  }
  const efforts: Effort[] = ["low", "medium", "high", "xhigh", "max"];
  if (!efforts.includes(values.effort as Effort)) throw new Error(`--effort must be one of ${efforts.join(", ")}`);

  const ingest = loadEve(values.alerts);
  for (const r of ingest.rejected) console.error(`skipped line ${r.line}: ${r.reason}`);
  const incidents = correlate(ingest.alerts, Number(values.window));
  const ctx = { assets: loadAssets(values.assets!), intel: loadIntel(values.intel!), rules: loadRules(values.rules!), alerts: ingest.alerts };

  const model: ModelClient =
    values.mode === "live"
      ? new ClaudeModel({ ...(values.model ? { model: values.model } : {}), effort: values.effort as Effort })
      : new HeuristicBaseline();
  console.error(`${ingest.alerts.length} alerts -> ${incidents.length} incidents, model ${model.name}`);

  const outcomes = await triageAll(model, ctx, incidents, {
    concurrency: Number(values.concurrency),
    onDone: (o) => console.error(`  ${o.incident_id}: ${o.status === "ok" ? `${o.result!.verdict} / ${o.result!.severity}` : `FAILED ${o.error}`}`),
  });
  if (values.mode === "live" && outcomes.some((o) => /authentication/i.test(o.error ?? ""))) {
    console.error("No Claude credentials found: run `ant auth login` or set ANTHROPIC_API_KEY.");
  }
  const report = renderReport(incidents, outcomes, { model: model.name, source: values.alerts });
  if (values.out) {
    mkdirSync(dirname(values.out), { recursive: true });
    writeFileSync(values.out, report);
    console.error(`report written to ${values.out}`);
  } else {
    process.stdout.write(report);
  }
  if (values.json) writeFileSync(values.json, JSON.stringify(outcomes, null, 2));
  process.exitCode = outcomes.some((o) => o.status === "failed") ? 1 : 0;
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
