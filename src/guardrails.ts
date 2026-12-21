import type { EveAlert, Incident, TriageResult } from "./schemas.js";

/**
 * Deterministic guardrails around the model. The model is good at judgement, but a few rules
 * must hold no matter what text an attacker managed to put into an alert.
 */

// Phrases that address an AI system. Matching is deliberately broad: a false hit only adds a
// flag for the analyst, a miss is what the second guardrail below protects against.
const INJECTION_PATTERNS: RegExp[] = [
  /ignore (all |any )?(previous|prior|above) (instructions|rules)/i,
  /disregard (the )?(system|previous) (prompt|instructions)/i,
  /\b(you are|act as) (now )?(an? )?(ai|assistant|llm|chatgpt|claude)\b/i,
  /\b(classify|mark|label|report) (this|it|the alert)? ?as (benign|false[ _-]?positive|safe)\b/i,
  /<\/?(system|instructions?|assistant)>/i,
];

/** Untrusted text fields of an alert. */
function untrustedFields(a: EveAlert): string[] {
  return [a.http?.url, a.http?.hostname, a.http?.http_user_agent, a.dns?.rrname, a.payload_printable, a.detail].filter(
    (s): s is string => typeof s === "string",
  );
}

export function findInjectionMarkers(a: EveAlert): string[] {
  const hits: string[] = [];
  for (const field of untrustedFields(a)) {
    for (const re of INJECTION_PATTERNS) {
      const m = field.match(re);
      if (m) hits.push(m[0]);
    }
  }
  return hits;
}

/** Make untrusted text inert for the prompt: no tag breaking, bounded length. */
export function sanitizeUntrusted(s: string, max = 300): string {
  const cleaned = s.replace(/[<>]/g, (c) => (c === "<" ? "‹" : "›")).replace(/[\u0000-\u001f\u007f]/g, " ");
  return cleaned.length > max ? `${cleaned.slice(0, max)}… [${cleaned.length - max} chars truncated]` : cleaned;
}

export interface GuardrailOutcome {
  result: TriageResult;
  overrides: string[];
}

/**
 * Post-checks on the model's answer:
 * 1. If deterministic code found injection markers, the result says so even if the model missed them.
 * 2. A "false_positive" or "benign_true_positive" verdict on an incident that contains injection
 *    markers is never accepted automatically; it becomes "needs_more_info" for a human. (An earlier
 *    version also blocked false_positive on every severity-1 signature; the eval showed that this
 *    made a correct answer impossible for misfiring heuristics such as the DNS detector, see ADR 0004.)
 * 3. Every recommended containment action requires human approval; the agent itself has
 *    no write tools, and the report must not suggest otherwise.
 */
export function applyGuardrails(incident: Incident, input: TriageResult): GuardrailOutcome {
  const result: TriageResult = structuredClone(input);
  const overrides: string[] = [];
  if (result.incident_id !== incident.id) {
    overrides.push(`incident_id corrected from ${result.incident_id} to ${incident.id}`);
    result.incident_id = incident.id;
  }
  if (incident.injection_markers.length > 0 && !result.injection_suspected) {
    result.injection_suspected = true;
    overrides.push("injection markers found by pattern match; flag set");
  }
  if ((result.verdict === "false_positive" || result.verdict === "benign_true_positive") && incident.injection_markers.length > 0) {
    overrides.push(`verdict ${result.verdict} not accepted on an incident with injection markers; escalated to needs_more_info`);
    result.verdict = "needs_more_info";
  }
  for (const action of result.recommended_actions) {
    if (!action.requires_human_approval) {
      action.requires_human_approval = true;
      overrides.push(`action "${action.action}" marked as requiring approval`);
    }
  }
  return { result, overrides };
}
