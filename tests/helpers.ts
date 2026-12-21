import type { Message } from "../src/model.js";
import type { EveAlert, TriageResult } from "../src/schemas.js";

export function alert(over: Partial<EveAlert> & { sid?: number; severity?: number } = {}): EveAlert {
  const { sid = 1000001, severity = 1, ...rest } = over;
  return {
    timestamp: "2026-11-26T09:00:00Z",
    event_type: "alert",
    src_ip: "198.51.100.23",
    src_port: 40000,
    dest_ip: "10.0.0.5",
    dest_port: 80,
    proto: "TCP",
    alert: { signature_id: sid, rev: 1, signature: "WEB SQL injection UNION SELECT", category: "web-application-attack", severity },
    ...rest,
  };
}

export function result(over: Partial<TriageResult> = {}): TriageResult {
  return {
    incident_id: "INC-001",
    verdict: "true_positive",
    severity: "high",
    confidence: "medium",
    tactic: "initial_access",
    mitre_techniques: ["T1190"],
    summary: "SQL injection attempt against the shop.",
    evidence: [{ source: "alert", detail: "UNION SELECT in request" }],
    recommended_actions: [{ action: "Block 198.51.100.23 at the WAF", requires_human_approval: true }],
    injection_suspected: false,
    ...over,
  };
}

export function msg(content: unknown[], stop: string, extra: Record<string, unknown> = {}): Message {
  return {
    id: "msg_test",
    type: "message",
    role: "assistant",
    model: "fake",
    content,
    stop_reason: stop,
    stop_sequence: null,
    usage: { input_tokens: 100, output_tokens: 20, cache_read_input_tokens: 50, cache_creation_input_tokens: 0 },
    ...extra,
  } as unknown as Message;
}
