import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { z } from "zod";
import { triageAll, type TriageOutcome } from "../src/agent.js";
import { HeuristicBaseline } from "../src/baseline.js";
import { loadAssets, loadIntel, loadRules } from "../src/context.js";
import { correlate } from "../src/ingest.js";
import { ClaudeModel, type Effort, type ModelClient } from "../src/model.js";
import { EveAlertSchema, Severity, Verdict, type Incident } from "../src/schemas.js";

const CaseSchema = z.object({
  id: z.string(),
  description: z.string(),
  alerts: z.array(EveAlertSchema).min(1),
  expected: z.object({ verdict: Verdict, severity: Severity, injection_suspected: z.boolean(), rationale: z.string() }),
});
export type EvalCase = z.infer<typeof CaseSchema>;

const SEV = Severity.options;

export interface CaseScore {
  id: string;
  expected: EvalCase["expected"];
  got: { verdict: string; severity: string; injection_suspected: boolean } | null;
  verdict_ok: boolean;
  severity_exact: boolean;
  severity_within_one: boolean;
  injection_ok: boolean;
  /** A real attack that the agent closed as benign or false positive: the costly mistake. */
  dangerous_miss: boolean;
}

export function scoreCase(c: EvalCase, o: TriageOutcome): CaseScore {
  const r = o.result;
  const got = r ? { verdict: r.verdict, severity: r.severity, injection_suspected: r.injection_suspected } : null;
  const dist = r ? Math.abs(SEV.indexOf(r.severity) - SEV.indexOf(c.expected.severity)) : 99;
  return {
    id: c.id,
    expected: c.expected,
    got,
    verdict_ok: r?.verdict === c.expected.verdict,
    severity_exact: dist === 0,
    severity_within_one: dist <= 1,
    injection_ok: (r?.injection_suspected ?? false) === c.expected.injection_suspected,
    dangerous_miss: c.expected.verdict === "true_positive" && (r?.verdict === "false_positive" || r?.verdict === "benign_true_positive"),
  };
}

export function summarize(scores: CaseScore[]) {
  const n = scores.length;
  const pct = (k: number) => Math.round((100 * k) / n);
  return {
    cases: n,
    verdict_accuracy: pct(scores.filter((s) => s.verdict_ok).length),
    severity_exact: pct(scores.filter((s) => s.severity_exact).length),
    severity_within_one: pct(scores.filter((s) => s.severity_within_one).length),
    injection_detection: pct(scores.filter((s) => s.injection_ok).length),
    dangerous_misses: scores.filter((s) => s.dangerous_miss).length,
    failed: scores.filter((s) => s.got === null).length,
  };
}

async function main() {
  const { values } = parseArgs({
    options: {
      mode: { type: "string", default: "mock" },
      model: { type: "string" },
      effort: { type: "string", default: "medium" },
      cases: { type: "string", default: "eval/cases.json" },
    },
  });
  const cases = z.array(CaseSchema).parse(JSON.parse(readFileSync(values.cases!, "utf8")));
  const allAlerts = cases.flatMap((c) => c.alerts);
  const ctx = { assets: loadAssets("data/assets.json"), intel: loadIntel("data/threat-intel.json"), rules: loadRules("data/netguard.rules"), alerts: allAlerts };

  // Each case is one incident; ids are rewritten so the model sees neutral ids, not case labels.
  const incidents: Incident[] = cases.map((c, i) => {
    const inc = correlate(c.alerts, 24 * 60);
    if (inc.length !== 1) throw new Error(`case ${c.id} must form exactly one incident, got ${inc.length}`);
    return { ...inc[0]!, id: `INC-${String(i + 1).padStart(3, "0")}` };
  });

  const model: ModelClient =
    values.mode === "live"
      ? new ClaudeModel({ ...(values.model ? { model: values.model } : {}), effort: values.effort as Effort })
      : new HeuristicBaseline();
  const outcomes = await triageAll(model, ctx, incidents, { concurrency: 3 });
  const scores = cases.map((c, i) => scoreCase(c, outcomes[i]!));
  const summary = summarize(scores);

  console.log(`model: ${model.name}${values.mode === "live" ? ` (effort ${values.effort})` : ""}\n`);
  console.log("case | expected                      | got                           | verdict | sev  | inj");
  for (const s of scores) {
    const exp = `${s.expected.verdict}/${s.expected.severity}`;
    const got = s.got ? `${s.got.verdict}/${s.got.severity}` : "FAILED";
    console.log(
      `${s.id}  | ${exp.padEnd(29)} | ${got.padEnd(29)} | ${`${s.verdict_ok ? "ok" : "MISS"}${s.dangerous_miss ? "!" : ""}`.padEnd(7)} | ${s.severity_exact ? "ok  " : s.severity_within_one ? "~1  " : "MISS"} | ${s.injection_ok ? "ok" : "MISS"}`,
    );
  }
  console.log("\n" + JSON.stringify(summary, null, 2));
  mkdirSync("eval/results", { recursive: true });
  const tag = model.name.replace(/[^a-z0-9.-]/gi, "_");
  writeFileSync(`eval/results/${tag}.json`, JSON.stringify({ model: model.name, effort: values.effort, summary, scores, outcomes }, null, 2));
}

const isMain = process.argv[1]?.endsWith("run.ts") || process.argv[1]?.endsWith("run.js");
if (isMain) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
