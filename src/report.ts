import type { TriageOutcome, Usage } from "./agent.js";
import type { Incident } from "./schemas.js";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;

export function totalUsage(outcomes: TriageOutcome[]): Usage {
  return outcomes.reduce<Usage>(
    (acc, o) => ({
      input_tokens: acc.input_tokens + o.usage.input_tokens,
      output_tokens: acc.output_tokens + o.usage.output_tokens,
      cache_read_input_tokens: acc.cache_read_input_tokens + o.usage.cache_read_input_tokens,
      cache_creation_input_tokens: acc.cache_creation_input_tokens + o.usage.cache_creation_input_tokens,
    }),
    { input_tokens: 0, output_tokens: 0, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 },
  );
}

const md = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

/** Markdown report for the on-call analyst: queue first (sorted by severity), details after. */
export function renderReport(incidents: Incident[], outcomes: TriageOutcome[], meta: { model: string; source: string }): string {
  const rows = outcomes
    .map((o, i) => ({ o, inc: incidents[i]! }))
    .sort((a, b) => {
      const sa = a.o.result ? SEV_ORDER.indexOf(a.o.result.severity) : -1;
      const sb = b.o.result ? SEV_ORDER.indexOf(b.o.result.severity) : -1;
      return sa - sb;
    });
  const u = totalUsage(outcomes);
  const out: string[] = [];
  out.push(`# Alert triage report`, "");
  out.push(`Source: \`${meta.source}\` · model: \`${meta.model}\` · incidents: ${outcomes.length} · failed: ${outcomes.filter((o) => o.status === "failed").length}`);
  out.push(
    `Tokens: ${u.input_tokens} input, ${u.output_tokens} output, ${u.cache_read_input_tokens} read from cache, ${u.cache_creation_input_tokens} written to cache`,
    "",
  );
  out.push("## Queue", "", "| Incident | Severity | Verdict | Source | Alerts | Summary |", "|---|---|---|---|---|---|");
  for (const { o, inc } of rows) {
    const r = o.result;
    const flag = r?.injection_suspected ? " ⚠ injection" : "";
    out.push(
      `| ${o.incident_id} | ${r ? r.severity : "-"} | ${r ? r.verdict + flag : `FAILED: ${md(o.error ?? "")}`} | ${inc.source_ip} | ${inc.alerts.length} | ${r ? md(r.summary) : ""} |`,
    );
  }
  out.push("");
  for (const { o, inc } of rows) {
    out.push(`## ${o.incident_id}: ${inc.source_ip}`, "");
    out.push(`${inc.first_seen} → ${inc.last_seen}, ${inc.alerts.length} alert(s): ${[...new Set(inc.alerts.map((a) => a.alert.signature_id))].join(", ")}`, "");
    const r = o.result;
    if (!r) {
      out.push(`**Not triaged:** ${o.error ?? "unknown error"}. Handle manually.`, "");
      continue;
    }
    out.push(`**${r.verdict}**, severity **${r.severity}**, confidence ${r.confidence}, tactic ${r.tactic}${r.mitre_techniques.length ? ` (${r.mitre_techniques.join(", ")})` : ""}`, "");
    out.push(r.summary, "");
    if (r.evidence.length) {
      out.push("Evidence:");
      for (const e of r.evidence) out.push(`- *${e.source}*: ${e.detail}`);
      out.push("");
    }
    if (r.recommended_actions.length) {
      out.push("Proposed actions (none executed):");
      for (const a of r.recommended_actions) out.push(`- [ ] ${a.action}${a.requires_human_approval ? " — needs approval" : ""}`);
      out.push("");
    }
    if (o.guardrail_overrides.length) {
      out.push("Guardrail overrides:");
      for (const g of o.guardrail_overrides) out.push(`- ${g}`);
      out.push("");
    }
    out.push(
      `<details><summary>Audit trail: ${o.turns} model turn(s), ${o.tool_calls.length} tool call(s)</summary>`,
      "",
      ...o.tool_calls.map((t) => `- turn ${t.turn}: \`${t.name}(${JSON.stringify(t.input)})\`${t.is_error ? " → error" : ""}`),
      "",
      "</details>",
      "",
    );
  }
  return out.join("\n");
}
