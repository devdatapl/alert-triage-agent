import { readFileSync } from "node:fs";
import { z } from "zod";
import { AssetSchema, IntelSchema, type Asset, type EveAlert, type Intel } from "./schemas.js";

/** Read-only knowledge the agent may consult: asset inventory, threat intel, rule texts, all alerts. */
export interface TriageContext {
  assets: Asset[];
  intel: Intel[];
  rules: Map<number, string>;
  alerts: EveAlert[];
  /** Start of the incident under investigation (ms); related-alert windows are centred on it. */
  focusTime?: number;
}

export function loadAssets(path: string): Asset[] {
  return z.array(AssetSchema).parse(JSON.parse(readFileSync(path, "utf8")));
}

export function loadIntel(path: string): Intel[] {
  return z.array(IntelSchema).parse(JSON.parse(readFileSync(path, "utf8")));
}

/** Map sid -> full rule line from a Snort/netguard rule file. */
export function parseRules(text: string): Map<number, string> {
  const out = new Map<number, string>();
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const m = t.match(/\bsid\s*:\s*(\d+)\s*;/);
    if (m) out.set(Number(m[1]), t);
  }
  return out;
}

export function loadRules(path: string): Map<number, string> {
  return parseRules(readFileSync(path, "utf8"));
}

/** Rules for the built-in behavioural detectors, which have no rule text in the rule file. */
export const DETECTOR_RULES: Record<number, string> = {
  9000001:
    "netguard port-scan detector: >= 25 distinct (destination, port) connection attempts from one source within 10 s (TCP SYN without ACK, UDP, ICMP echo).",
  9000002:
    "netguard DNS-tunnel detector: subdomain label >= 40 chars, or subdomain >= 30 chars with Shannon entropy >= 4.0 bits/char; de-duplicated per source and base domain for 60 s.",
};
