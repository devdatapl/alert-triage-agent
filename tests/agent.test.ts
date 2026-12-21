import type Anthropic from "@anthropic-ai/sdk";
import { describe, expect, it } from "vitest";
import { triageAll, triageIncident } from "../src/agent.js";
import { HeuristicBaseline } from "../src/baseline.js";
import { loadAssets, loadIntel, type TriageContext } from "../src/context.js";
import { correlate } from "../src/ingest.js";
import { ClaudeModel, type Message, type ModelClient, type TurnRequest } from "../src/model.js";
import { alert, msg, result } from "./helpers.js";

const ctx: TriageContext = { assets: loadAssets("data/assets.json"), intel: loadIntel("data/threat-intel.json"), rules: new Map(), alerts: [alert()] };
const incident = correlate([alert()])[0]!;

/** A fake model that replays scripted responses and records every request it saw. */
class Scripted implements ModelClient {
  readonly name = "scripted";
  readonly seen: TurnRequest[] = [];
  constructor(private readonly script: Message[]) {}
  async turn(req: TurnRequest): Promise<Message> {
    this.seen.push(structuredClone(req));
    const next = this.script.shift();
    if (!next) throw new Error("script exhausted");
    return next;
  }
}

const toolUse = (id: string, name: string, input: unknown) => ({ type: "tool_use", id, name, input });
const answer = (r = result()) => msg([{ type: "text", text: JSON.stringify(r) }], "end_turn");

describe("triageIncident", () => {
  it("runs tools, returns all results in one user message, then accepts the answer", async () => {
    const model = new Scripted([
      msg([toolUse("t1", "lookup_asset", { ip: "10.0.0.5" }), toolUse("t2", "lookup_threat_intel", { indicator: "198.51.100.23" })], "tool_use"),
      answer(),
    ]);
    const out = await triageIncident(model, ctx, incident);
    expect(out.status).toBe("ok");
    expect(out.turns).toBe(2);
    expect(out.tool_calls.map((t) => t.name)).toEqual(["lookup_asset", "lookup_threat_intel"]);
    expect(out.usage).toEqual({ input_tokens: 200, output_tokens: 40, cache_read_input_tokens: 100, cache_creation_input_tokens: 0 });
    const second = model.seen[1]!.messages;
    expect(second).toHaveLength(3);
    const results = second[2]!.content as Anthropic.Beta.BetaToolResultBlockParam[];
    expect(results.map((r) => r.tool_use_id)).toEqual(["t1", "t2"]);
  });

  it("returns tool errors to the model instead of failing", async () => {
    const model = new Scripted([msg([toolUse("t1", "lookup_asset", { address: "x" })], "tool_use"), answer()]);
    const out = await triageIncident(model, ctx, incident);
    expect(out.tool_calls[0]!.is_error).toBe(true);
    const r = (model.seen[1]!.messages[2]!.content as Anthropic.Beta.BetaToolResultBlockParam[])[0]!;
    expect(r.is_error).toBe(true);
  });

  it("asks once more when the final JSON is invalid, then gives up", async () => {
    const bad = msg([{ type: "text", text: '{"verdict":"maybe"}' }], "end_turn");
    expect((await triageIncident(new Scripted([bad, answer()]), ctx, incident)).status).toBe("ok");
    const out = await triageIncident(new Scripted([bad, bad]), ctx, incident);
    expect(out).toMatchObject({ status: "failed", result: null });
    expect(out.error).toContain("invalid final answer");
  });

  it("discards a schema_enforcement_failed response and resends the same conversation", async () => {
    const model = new Scripted([msg([], "schema_enforcement_failed"), answer()]);
    const out = await triageIncident(model, ctx, incident);
    expect(out.status).toBe("ok");
    expect(model.seen[1]!.messages).toEqual(model.seen[0]!.messages);
  });

  it("never runs tool calls from a turn that stopped on refusal or max_tokens", async () => {
    for (const stop of ["refusal", "max_tokens"]) {
      const out = await triageIncident(new Scripted([msg([toolUse("t1", "lookup_asset", { ip: "10.0.0.5" })], stop, { stop_details: null })]), ctx, incident);
      expect(out.status).toBe("failed");
      expect(out.tool_calls).toEqual([]);
    }
  });

  it("stops at the turn limit", async () => {
    const loop = Array.from({ length: 5 }, (_, i) => msg([toolUse(`t${i}`, "lookup_asset", { ip: "10.0.0.5" })], "tool_use"));
    const out = await triageIncident(new Scripted(loop), ctx, incident, { maxTurns: 3 });
    expect(out).toMatchObject({ status: "failed", turns: 3, error: "no answer within 3 turns" });
  });
});

describe("triageAll", () => {
  it("keeps input order and turns exceptions into failed outcomes", async () => {
    const incidents = correlate([alert(), alert({ src_ip: "203.0.113.50", timestamp: "2026-11-26T09:01:00Z" })]);
    const boom: ModelClient = { name: "boom", turn: async () => { throw new Error("network down"); } };
    const out = await triageAll(boom, ctx, incidents, { concurrency: 2 });
    expect(out.map((o) => [o.incident_id, o.status, o.error])).toEqual([
      ["INC-001", "failed", "network down"],
      ["INC-002", "failed", "network down"],
    ]);
  });

  it("the offline baseline triages the netguard demo end to end", async () => {
    const { loadEve } = await import("../src/ingest.js");
    const { alerts } = loadEve("data/netguard-demo-alerts.jsonl");
    const out = await triageAll(new HeuristicBaseline(), { ...ctx, alerts }, correlate(alerts));
    expect(out).toHaveLength(6);
    expect(out.every((o) => o.status === "ok")).toBe(true);
  });
});

describe("ClaudeModel request", () => {
  it("sends the model, effort, fallbacks, cache breakpoint and output schema", async () => {
    let captured: Record<string, unknown> = {};
    const fakeClient = { beta: { messages: { create: async (p: Record<string, unknown>) => { captured = p; return answer(); } } } };
    const model = new ClaudeModel({ client: fakeClient as unknown as Anthropic, effort: "high" });
    await model.turn({ system: "sys", messages: [{ role: "user", content: "hi" }], tools: [] });
    expect(captured).toMatchObject({
      model: "claude-opus-5-6",
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      system: [{ type: "text", text: "sys", cache_control: { type: "ephemeral" } }],
      output_config: { effort: "high", format: { type: "json_schema" } },
    });
    expect(captured).not.toHaveProperty("thinking");
    expect(captured).not.toHaveProperty("temperature");
  });
});
