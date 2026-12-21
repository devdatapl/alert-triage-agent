import type Anthropic from "@anthropic-ai/sdk";
import { z } from "zod";
import { DETECTOR_RULES, type TriageContext } from "./context.js";
import { sanitizeUntrusted } from "./guardrails.js";

/**
 * The agent's tools. All of them are READ-ONLY lookups over local data: the agent can gather
 * evidence but cannot block an IP, close a ticket or change anything. Containment is proposed
 * in the result and executed by a human (see ADR 0003).
 *
 * Each tool has a JSON schema with `strict: true` for the API and a Zod schema that validates
 * the input again before running, because a tool input is model output and therefore untrusted.
 */

const MAX_RESULT_CHARS = 4000;

const ipLike = z.string().min(3).max(64);

const LookupAssetInput = z.object({ ip: ipLike });
const LookupIntelInput = z.object({ indicator: z.string().min(1).max(253) });
const GetRuleInput = z.object({ sid: z.number().int().positive() });
const RelatedInput = z.object({ ip: ipLike, window_minutes: z.number().int().min(1).max(1440) });

type ToolDef = {
  spec: Anthropic.Beta.BetaTool;
  input: z.ZodType;
  run: (ctx: TriageContext, input: never) => unknown;
};

function strictObject(properties: Record<string, unknown>, required: string[]) {
  return { type: "object" as const, properties, required, additionalProperties: false };
}

const TOOL_DEFS: ToolDef[] = [
  {
    spec: {
      name: "lookup_asset",
      description:
        "Look up an internal IP address in the asset inventory. Returns hostname, role, owner, business criticality, internet exposure and running services, or found=false for unknown and external addresses.",
      strict: true,
      input_schema: strictObject({ ip: { type: "string", description: "IPv4 or IPv6 address" } }, ["ip"]),
    },
    input: LookupAssetInput,
    run: (ctx, { ip }: z.infer<typeof LookupAssetInput>) => {
      const asset = ctx.assets.find((a) => a.ip === ip);
      return asset ? { found: true, ...asset } : { found: false, ip };
    },
  },
  {
    spec: {
      name: "lookup_threat_intel",
      description:
        "Look up an IP address or domain in the threat-intelligence feed. Returns reputation (malicious, suspicious, benign, unknown), tags and source. Use the base domain for DNS names.",
      strict: true,
      input_schema: strictObject({ indicator: { type: "string", description: "IP address or domain name" } }, [
        "indicator",
      ]),
    },
    input: LookupIntelInput,
    run: (ctx, { indicator }: z.infer<typeof LookupIntelInput>) => {
      const needle = indicator.toLowerCase().replace(/\.$/, "");
      const hit = ctx.intel.find((i) => i.indicator === needle || (i.type === "domain" && needle.endsWith(`.${i.indicator}`)));
      return hit ? { found: true, ...hit } : { found: false, indicator: needle, reputation: "unknown" };
    },
  },
  {
    spec: {
      name: "get_rule",
      description:
        "Return the detection logic behind a signature id: the full rule text for signature rules, or a description for netguard's behavioural detectors (9000001 port scan, 9000002 DNS tunnel).",
      strict: true,
      input_schema: strictObject({ sid: { type: "integer", description: "alert.signature_id" } }, ["sid"]),
    },
    input: GetRuleInput,
    run: (ctx, { sid }: z.infer<typeof GetRuleInput>) => {
      const text = ctx.rules.get(sid) ?? DETECTOR_RULES[sid];
      return text ? { found: true, sid, rule: text } : { found: false, sid };
    },
  },
  {
    spec: {
      name: "find_related_alerts",
      description:
        "Find other alerts where the given IP is source or destination, within +/- window_minutes of the incident. Use it to see whether an attacker touched other hosts or whether a host shows several suspicious behaviours.",
      strict: true,
      input_schema: strictObject(
        {
          ip: { type: "string" },
          window_minutes: { type: "integer", description: "1 to 1440" },
        },
        ["ip", "window_minutes"],
      ),
    },
    input: RelatedInput,
    run: (ctx, { ip, window_minutes }: z.infer<typeof RelatedInput>) => {
      const matches = ctx.alerts.filter((a) => a.src_ip === ip || a.dest_ip === ip);
      if (matches.length === 0) return { count: 0, alerts: [] };
      const centre = ctx.focusTime ?? Math.min(...matches.map((a) => Date.parse(a.timestamp)));
      const inWindow = matches.filter((a) => Math.abs(Date.parse(a.timestamp) - centre) <= window_minutes * 60_000);
      return {
        count: inWindow.length,
        alerts: inWindow.slice(0, 20).map((a) => ({
          timestamp: a.timestamp,
          src: `${a.src_ip}:${a.src_port ?? "-"}`,
          dst: `${a.dest_ip}:${a.dest_port ?? "-"}`,
          sid: a.alert.signature_id,
          signature: sanitizeUntrusted(a.alert.signature, 120),
        })),
        truncated: inWindow.length > 20,
      };
    },
  },
];

/** Tool specs in a fixed order, so the request prefix (and the prompt cache) stays stable. */
export const TOOL_SPECS: Anthropic.Beta.BetaTool[] = TOOL_DEFS.map((t) => t.spec);
export const TOOL_NAMES = TOOL_DEFS.map((t) => t.spec.name);

export interface ToolOutcome {
  content: string;
  isError: boolean;
}

/** Validate and run one tool call. Never throws: failures go back to the model as is_error results. */
export function runTool(ctx: TriageContext, name: string, rawInput: unknown): ToolOutcome {
  const def = TOOL_DEFS.find((t) => t.spec.name === name);
  if (!def) return { content: `unknown tool "${name}"`, isError: true };
  const parsed = def.input.safeParse(rawInput);
  if (!parsed.success) {
    return { content: `invalid input: ${parsed.error.issues.map((i) => `${i.path.join(".")} ${i.message}`).join("; ")}`, isError: true };
  }
  try {
    let content = JSON.stringify(def.run(ctx, parsed.data as never));
    if (content.length > MAX_RESULT_CHARS) content = `${content.slice(0, MAX_RESULT_CHARS)}... [truncated]`;
    return { content, isError: false };
  } catch (err) {
    return { content: `tool failed: ${(err as Error).message}`, isError: true };
  }
}
