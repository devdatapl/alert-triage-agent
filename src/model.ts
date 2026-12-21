import Anthropic from "@anthropic-ai/sdk";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { TriageResultSchema } from "./schemas.js";

export type Message = Anthropic.Beta.BetaMessage;
export type MessageParam = Anthropic.Beta.BetaMessageParam;

export interface TurnRequest {
  system: string;
  messages: MessageParam[];
  tools: Anthropic.Beta.BetaTool[];
}

/**
 * The agent loop only needs "send this conversation, get the next assistant message".
 * Hiding the SDK behind this interface lets the same loop run against Claude, against the
 * offline heuristic baseline, and against scripted fakes in unit tests.
 */
export interface ModelClient {
  readonly name: string;
  turn(req: TurnRequest): Promise<Message>;
}

export type Effort = "low" | "medium" | "high" | "xhigh" | "max";

export interface ClaudeOptions {
  model?: string;
  effort?: Effort;
  maxTokens?: number;
  client?: Anthropic;
}

/**
 * Claude via the Messages API (beta surface, for server-side refusal fallbacks).
 *
 * - Model default: claude-opus-5-6 (requires 30-day data retention; under zero data
 *   retention use --model claude-opus-5-5).
 * - Thinking: adaptive (the default on this model); depth is set with `effort`.
 * - Structured outputs: the final answer is constrained to TriageResultSchema, and the
 *   agent validates it again with Zod.
 * - Prompt caching: the static system prompt carries a cache breakpoint; tools come first in
 *   the prefix and are in a fixed order, so every incident after the first reads them from cache.
 * - Fallbacks: if a safety classifier declines (security content can trip it), the API retries
 *   on a fallback model inside the same call instead of returning a refusal.
 */
export class ClaudeModel implements ModelClient {
  readonly name: string;
  private readonly client: Anthropic;
  private readonly effort: Effort;
  private readonly maxTokens: number;

  constructor(opts: ClaudeOptions = {}) {
    this.client = opts.client ?? new Anthropic();
    this.name = opts.model ?? "claude-opus-5-6";
    this.effort = opts.effort ?? "medium";
    this.maxTokens = opts.maxTokens ?? 16000;
  }

  async turn(req: TurnRequest): Promise<Message> {
    return this.client.beta.messages.create({
      model: this.name,
      max_tokens: this.maxTokens,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      system: [{ type: "text", text: req.system, cache_control: { type: "ephemeral" } }],
      tools: req.tools,
      messages: req.messages,
      output_config: { effort: this.effort, format: betaZodOutputFormat(TriageResultSchema) },
    });
  }
}
