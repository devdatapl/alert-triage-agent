import { readFileSync } from "node:fs";
import { EveAlertSchema, type EveAlert, type Incident } from "./schemas.js";
import { findInjectionMarkers } from "./guardrails.js";

export interface IngestResult {
  alerts: EveAlert[];
  /** 1-based line numbers that were not valid alerts, with the reason. */
  rejected: { line: number; reason: string }[];
}

/** Parse EVE JSON lines. Invalid lines are reported, never silently dropped. */
export function parseEve(text: string): IngestResult {
  const alerts: EveAlert[] = [];
  const rejected: IngestResult["rejected"] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    let json: unknown;
    try {
      json = JSON.parse(line);
    } catch {
      rejected.push({ line: i + 1, reason: "not valid JSON" });
      return;
    }
    // Suricata writes flow, dns, http ... events into the same file; only alerts matter here.
    if (typeof json === "object" && json !== null && (json as { event_type?: unknown }).event_type !== "alert") return;
    const parsed = EveAlertSchema.safeParse(json);
    if (parsed.success) alerts.push(parsed.data);
    else rejected.push({ line: i + 1, reason: parsed.error.issues.map((x) => `${x.path.join(".")}: ${x.message}`).join("; ") });
  });
  return { alerts, rejected };
}

export function loadEve(path: string): IngestResult {
  return parseEve(readFileSync(path, "utf8"));
}

/**
 * Group alerts by source IP; a gap longer than `windowMinutes` starts a new incident.
 * Deterministic code does the grouping so the model reasons about one coherent story at a time
 * and token cost scales with incidents, not with raw alerts.
 */
export function correlate(alerts: EveAlert[], windowMinutes = 30): Incident[] {
  const bySource = new Map<string, EveAlert[]>();
  for (const a of [...alerts].sort((x, y) => Date.parse(x.timestamp) - Date.parse(y.timestamp))) {
    const list = bySource.get(a.src_ip) ?? [];
    list.push(a);
    bySource.set(a.src_ip, list);
  }
  const incidents: Incident[] = [];
  const windowMs = windowMinutes * 60_000;
  for (const [src, list] of bySource) {
    let current: EveAlert[] = [];
    const flush = () => {
      if (current.length === 0) return;
      const first = current[0]!;
      const last = current[current.length - 1]!;
      incidents.push({
        id: `INC-${incidents.length + 1}`.padEnd(6, "0"),
        source_ip: src,
        first_seen: first.timestamp,
        last_seen: last.timestamp,
        alerts: current,
        injection_markers: current.flatMap(findInjectionMarkers),
      });
      current = [];
    };
    for (const a of list) {
      const prev = current[current.length - 1];
      if (prev && Date.parse(a.timestamp) - Date.parse(prev.timestamp) > windowMs) flush();
      current.push(a);
    }
    flush();
  }
  // Stable, human-friendly ids in time order
  incidents.sort((x, y) => Date.parse(x.first_seen) - Date.parse(y.first_seen));
  incidents.forEach((inc, i) => (inc.id = `INC-${String(i + 1).padStart(3, "0")}`));
  return incidents;
}
