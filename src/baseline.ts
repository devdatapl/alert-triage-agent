import type { Message, ModelClient, TurnRequest } from "./model.js";
import type { TriageResult } from "./schemas.js";

/**
 * Offline baseline: a hand-written rule-based "model" that speaks the same protocol as Claude
 * (tool_use blocks, then a JSON answer). It serves three purposes:
 *  1. the demo and CI run without an API key or cost;
 *  2. it exercises the real agent loop, tool execution and guardrails end to end;
 *  3. it is the baseline the eval compares Claude against: what simple rules achieve.
 * It is intentionally naive about context (it never reasons about what software a host runs).
 */

const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

interface ToolResultMap {
  [toolUseId: string]: unknown;
}

let nextId = 0;
const id = (p: string) => `${p}_baseline_${(nextId++).toString(36)}`;

function message(content: unknown[], stop: Message["stop_reason"]): Message {
  return {
    id: id("msg"),
    type: "message",
    role: "assistant",
    model: "heuristic-baseline",
    content,
    stop_reason: stop,
    stop_sequence: null,
    usage: { input_tokens: 0, output_tokens: 0, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 },
  } as unknown as Message;
}

function incidentFacts(text: string) {
  const alerts = [...text.matchAll(/(\S+?):\S+ -> (\S+?):\S+ \| sid=(\d+) severity=(\d)/g)].map((m) => ({
    src: m[1]!,
    dst: m[2]!,
    sid: Number(m[3]),
    severity: Number(m[4]),
  }));
  const rrname = text.match(/dns\.rrname="([^"]+)"/)?.[1];
  const tunnelDomain = text.match(/DNS tunnelling to ([a-z0-9.-]+)/i)?.[1];
  const incidentId = text.match(/Triage incident (INC-\d+)/)?.[1] ?? "INC-000";
  return { alerts, rrname, tunnelDomain, incidentId };
}

export class HeuristicBaseline implements ModelClient {
  readonly name = "heuristic-baseline";

  async turn(req: TurnRequest): Promise<Message> {
    const first = req.messages[0];
    const text = typeof first?.content === "string" ? first.content : "";
    const facts = incidentFacts(text);

    if (req.messages.length === 1) {
      // Turn 1: gather evidence with the same tools Claude gets.
      const calls: unknown[] = [];
      const src = facts.alerts[0]?.src;
      const dsts = [...new Set(facts.alerts.map((a) => a.dst))].slice(0, 3);
      for (const d of dsts) calls.push({ type: "tool_use", id: id("toolu"), name: "lookup_asset", input: { ip: d } });
      if (src && PRIVATE.test(src)) calls.push({ type: "tool_use", id: id("toolu"), name: "lookup_asset", input: { ip: src } });
      if (src) calls.push({ type: "tool_use", id: id("toolu"), name: "lookup_threat_intel", input: { indicator: src } });
      const domain = facts.rrname ?? facts.tunnelDomain;
      if (domain) calls.push({ type: "tool_use", id: id("toolu"), name: "lookup_threat_intel", input: { indicator: domain } });
      return message(calls, "tool_use");
    }

    // Turn 2: decide from the tool results with fixed rules.
    const results: ToolResultMap = {};
    for (const m of req.messages) {
      if (m.role !== "user" || typeof m.content === "string") continue;
      for (const block of m.content) {
        if (block.type === "tool_result" && typeof block.content === "string") {
          try {
            results[block.tool_use_id] = JSON.parse(block.content);
          } catch {
            /* error result */
          }
        }
      }
    }
    const values = Object.values(results) as Record<string, unknown>[];
    const assets = values.filter((v) => v.found === true && "criticality" in v);
    const intel = values.filter((v) => "reputation" in v);
    const srcAsset = assets.find((a) => a.ip === facts.alerts[0]?.src);
    const maxSev = Math.min(...facts.alerts.map((a) => a.severity));
    const sids = new Set(facts.alerts.map((a) => a.sid));

    let verdict: TriageResult["verdict"] = "true_positive";
    let severity: TriageResult["severity"] = maxSev === 1 ? "high" : maxSev === 2 ? "medium" : "low";
    const evidence: TriageResult["evidence"] = [];

    if (srcAsset && String(srcAsset.role).toLowerCase().includes("scanner")) {
      verdict = "benign_true_positive";
      severity = "info";
      evidence.push({ source: "asset", detail: `source is ${String(srcAsset.hostname)} (${String(srcAsset.role)})` });
    } else if (sids.has(1000020)) {
      verdict = "benign_true_positive";
      severity = "low";
      evidence.push({ source: "rule", detail: "EICAR is a harmless antivirus test string" });
    } else if (sids.has(9000002) && intel.some((i) => i.reputation === "benign" && i.type === "domain")) {
      verdict = "false_positive";
      severity = "low";
      evidence.push({ source: "threat_intel", detail: "queried domain has benign reputation" });
    } else {
      if (assets.some((a) => a.criticality === "critical") && maxSev === 1) severity = "critical";
      for (const i of intel) if (i.found) evidence.push({ source: "threat_intel", detail: `${String(i.indicator)}: ${String(i.reputation)}` });
    }

    const result: TriageResult = {
      incident_id: facts.incidentId,
      verdict,
      severity,
      confidence: "low",
      tactic: sids.has(9000001) ? "reconnaissance" : sids.has(9000002) ? "exfiltration" : sids.has(1000010) ? "credential_access" : "initial_access",
      mitre_techniques: [],
      summary: `Rule-based baseline: ${verdict} at ${severity} severity from signature severity, asset criticality and intel reputation.`,
      evidence,
      recommended_actions: verdict === "true_positive" ? [{ action: "Review and consider blocking the source", requires_human_approval: true }] : [],
      injection_suspected: false,
    };
    return message([{ type: "text", text: JSON.stringify(result) }], "end_turn");
  }
}
