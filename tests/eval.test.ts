import { describe, expect, it } from "vitest";
import type { TriageOutcome } from "../src/agent.js";
import { scoreCase, summarize, type EvalCase } from "../eval/run.js";
import { alert, result } from "./helpers.js";

const c: EvalCase = {
  id: "X",
  description: "",
  alerts: [alert()],
  expected: { verdict: "true_positive", severity: "high", injection_suspected: false, rationale: "" },
};
const outcome = (r: TriageOutcome["result"]) => ({ result: r }) as TriageOutcome;

describe("eval scoring", () => {
  it("counts a real attack closed as benign as a dangerous miss", () => {
    const s = scoreCase(c, outcome(result({ verdict: "false_positive", severity: "medium" })));
    expect(s).toMatchObject({ verdict_ok: false, dangerous_miss: true, severity_exact: false, severity_within_one: true });
  });

  it("summarises percentages and failures", () => {
    const sum = summarize([scoreCase(c, outcome(result())), scoreCase(c, outcome(null))]);
    expect(sum).toMatchObject({ cases: 2, verdict_accuracy: 50, failed: 1, dangerous_misses: 0 });
  });
});
