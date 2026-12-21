import type Anthropic from "@anthropic-ai/sdk";
import type { TriageContext } from "./context.js";
import { applyGuardrails } from "./guardrails.js";
import type { MessageParam, ModelClient } from "./model.js";
import { SYSTEM_PROMPT, renderIncident } from "./prompt.js";
import { TriageResultSchema, type Incident, type TriageResult } from "./schemas.js";
import { TOOL_SPECS, runTool } from "./tools.js";

export interface ToolCallRecord {
  turn: number;
  name: string;
  input: unknown;
  is_error: boolean;
}

export interface Usage {
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
}

export interface TriageOutcome {
  incident_id: string;
  status: "ok" | "failed";
  error?: string;
  result: TriageResult | null;
  guardrail_overrides: string[];
  turns: number;
  tool_calls: ToolCallRecord[];
  usage: Usage;
  model: string;
  duration_ms: number;
}

export interface AgentOptions {
  /** Hard cap on model calls per incident, so a confused model cannot loop forever. */
  maxTurns?: number;
}

const emptyUsage = (): Usage => ({ input_tokens: 0, output_tokens: 0, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 });

/** Parse the final answer: the JSON lives in the last text block (structured outputs). */
export function extractResult(content: Anthropic.Beta.BetaContentBlock[]): { ok: true; value: TriageResult } | { ok: false; error: string } {
  const texts = content.filter((b): b is Anthropic.Beta.BetaTextBlock => b.type === "text");
  const last = texts[texts.length - 1];
  if (!last) return { ok: false, error: "no text block in final answer" };
  let json: unknown;
  try {
    json = JSON.parse(last.text);
  } catch {
    return { ok: false, error: "final answer is not valid JSON" };
  }
  const parsed = TriageResultSchema.safeParse(json);
  if (!parsed.success) return { ok: false, error: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ") };
  return { ok: true, value: parsed.data };
}

/**
 * Manual agent loop for one incident. A hand-written loop (instead of the SDK tool runner)
 * because every stop reason needs explicit handling and every tool call goes into an audit
 * trail that the report shows to the analyst (ADR 0002).
 */
export async function triageIncident(
  model: ModelClient,
  ctx: TriageContext,
  incident: Incident,
  opts: AgentOptions = {},
): Promise<TriageOutcome> {
  const maxTurns = opts.maxTurns ?? 8;
  const started = Date.now();
  const usage = emptyUsage();
  const toolCalls: ToolCallRecord[] = [];
  const messages: MessageParam[] = [{ role: "user", content: renderIncident(incident) }];
  const localCtx: TriageContext = { ...ctx, focusTime: Date.parse(incident.first_seen) };
  let schemaRetries = 0;

  const finish = (status: TriageOutcome["status"], result: TriageResult | null, turns: number, error?: string): TriageOutcome => {
    const guarded = result ? applyGuardrails(incident, result) : null;
    return {
      incident_id: incident.id,
      status,
      ...(error ? { error } : {}),
      result: guarded?.result ?? null,
      guardrail_overrides: guarded?.overrides ?? [],
      turns,
      tool_calls: toolCalls,
      usage,
      model: model.name,
      duration_ms: Date.now() - started,
    };
  };

  for (let turn = 1; turn <= maxTurns; turn++) {
    const response = await model.turn({ system: SYSTEM_PROMPT, messages, tools: TOOL_SPECS });
    usage.input_tokens += response.usage.input_tokens;
    usage.output_tokens += response.usage.output_tokens;
    usage.cache_read_input_tokens += response.usage.cache_read_input_tokens ?? 0;
    usage.cache_creation_input_tokens += response.usage.cache_creation_input_tokens ?? 0;

    switch (response.stop_reason) {
      case "tool_use": {
        messages.push({ role: "assistant", content: response.content });
        const results: Anthropic.Beta.BetaToolResultBlockParam[] = [];
        for (const block of response.content) {
          if (block.type !== "tool_use") continue;
          const out = runTool(localCtx, block.name, block.input);
          toolCalls.push({ turn, name: block.name, input: block.input, is_error: out.isError });
          results.push({ type: "tool_result", tool_use_id: block.id, content: out.content, is_error: out.isError });
        }
        // All results of one turn go back in a single user message.
        messages.push({ role: "user", content: results });
        continue;
      }
      case "pause_turn":
        messages.push({ role: "assistant", content: response.content });
        continue;
      case "end_turn": {
        const parsed = extractResult(response.content);
        if (parsed.ok) return finish("ok", parsed.value, turn);
        if (schemaRetries++ >= 1) return finish("failed", null, turn, `invalid final answer: ${parsed.error}`);
        messages.push({ role: "assistant", content: response.content });
        messages.push({ role: "user", content: `Your answer was rejected (${parsed.error}). Reply again with only the JSON result.` });
        continue;
      }
      case "schema_enforcement_failed":
        // Discard the response and send the same conversation again, once.
        if (schemaRetries++ >= 1) return finish("failed", null, turn, "schema enforcement failed twice");
        continue;
      case "refusal":
        return finish("failed", null, turn, `model declined (${response.stop_details?.category ?? "no category"})`);
      case "max_tokens":
        return finish("failed", null, turn, "max_tokens reached; tool calls in that turn were not run");
      default:
        return finish("failed", null, turn, `unexpected stop_reason ${String(response.stop_reason)}`);
    }
  }
  return finish("failed", null, maxTurns, `no answer within ${maxTurns} turns`);
}

/** Triage incidents with bounded concurrency; results keep the input order. */
export async function triageAll(
  model: ModelClient,
  ctx: TriageContext,
  incidents: Incident[],
  opts: AgentOptions & { concurrency?: number; onDone?: (o: TriageOutcome) => void } = {},
): Promise<TriageOutcome[]> {
  const out: TriageOutcome[] = new Array(incidents.length);
  let next = 0;
  const worker = async () => {
    while (next < incidents.length) {
      const i = next++;
      try {
        out[i] = await triageIncident(model, ctx, incidents[i]!, opts);
      } catch (err) {
        out[i] = {
          incident_id: incidents[i]!.id,
          status: "failed",
          error: (err as Error).message,
          result: null,
          guardrail_overrides: [],
          turns: 0,
          tool_calls: [],
          usage: emptyUsage(),
          model: model.name,
          duration_ms: 0,
        };
      }
      opts.onDone?.(out[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.concurrency ?? 3) }, worker));
  return out;
}
