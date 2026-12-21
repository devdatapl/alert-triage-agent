import { describe, expect, it } from "vitest";
import { loadAssets, loadIntel, parseRules, type TriageContext } from "../src/context.js";
import { TOOL_SPECS, runTool } from "../src/tools.js";
import { alert } from "./helpers.js";

const ctx: TriageContext = {
  assets: loadAssets("data/assets.json"),
  intel: loadIntel("data/threat-intel.json"),
  rules: parseRules('alert tcp any any -> any 80 (msg:"x"; content:"a"; sid:1000001; rev:1;)\n# alert ... sid:5;'),
  alerts: [alert({ timestamp: "2026-11-26T09:00:00Z" }), alert({ timestamp: "2026-11-26T15:00:00Z", dest_ip: "10.0.0.30" })],
  focusTime: Date.parse("2026-11-26T09:00:00Z"),
};
const run = (name: string, input: unknown) => {
  const r = runTool(ctx, name, input);
  return { ...r, json: r.isError ? null : JSON.parse(r.content) };
};

describe("tools", () => {
  it("every tool is strict with a closed object schema", () => {
    for (const t of TOOL_SPECS) {
      expect(t.strict).toBe(true);
      expect(t.input_schema.additionalProperties).toBe(false);
    }
  });

  it("lookup_asset finds inventory hosts and reports unknown ones", () => {
    expect(run("lookup_asset", { ip: "10.0.0.5" }).json).toMatchObject({ found: true, hostname: "shop-web-01", criticality: "critical" });
    expect(run("lookup_asset", { ip: "203.0.113.9" }).json).toEqual({ found: false, ip: "203.0.113.9" });
  });

  it("lookup_threat_intel matches subdomains of listed domains", () => {
    expect(run("lookup_threat_intel", { indicator: "abc.v2.edge-metrics.example.com." }).json).toMatchObject({ reputation: "benign" });
    expect(run("lookup_threat_intel", { indicator: "example.org" }).json).toMatchObject({ found: false, reputation: "unknown" });
  });

  it("get_rule returns rule text and detector descriptions, ignores commented rules", () => {
    expect(run("get_rule", { sid: 1000001 }).json.rule).toContain("sid:1000001");
    expect(run("get_rule", { sid: 9000002 }).json.rule).toContain("entropy");
    expect(run("get_rule", { sid: 5 }).json.found).toBe(false);
  });

  it("find_related_alerts is centred on the incident time", () => {
    expect(run("find_related_alerts", { ip: "198.51.100.23", window_minutes: 60 }).json.count).toBe(1);
    expect(run("find_related_alerts", { ip: "198.51.100.23", window_minutes: 600 }).json.count).toBe(2);
  });

  it("rejects invalid input and unknown tools as error results instead of throwing", () => {
    expect(runTool(ctx, "lookup_asset", { ip: 5 })).toMatchObject({ isError: true });
    expect(runTool(ctx, "find_related_alerts", { ip: "1.2.3.4", window_minutes: 99999 })).toMatchObject({ isError: true });
    expect(runTool(ctx, "block_ip", { ip: "1.2.3.4" })).toEqual({ content: 'unknown tool "block_ip"', isError: true });
  });
});
