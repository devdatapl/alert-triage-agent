import { describe, expect, it } from "vitest";
import { correlate, parseEve } from "../src/ingest.js";
import { alert } from "./helpers.js";

describe("parseEve", () => {
  it("keeps valid alerts, skips other event types and reports bad lines with line numbers", () => {
    const text = [
      JSON.stringify(alert()),
      JSON.stringify({ event_type: "flow", src_ip: "1.2.3.4" }),
      "{not json",
      JSON.stringify({ ...alert(), alert: { signature_id: "x" } }),
      "",
    ].join("\n");
    const r = parseEve(text);
    expect(r.alerts).toHaveLength(1);
    expect(r.rejected.map((x) => x.line)).toEqual([3, 4]);
  });

  it("parses the alerts netguard writes", async () => {
    const { readFileSync } = await import("node:fs");
    const r = parseEve(readFileSync("data/netguard-demo-alerts.jsonl", "utf8"));
    expect(r.rejected).toEqual([]);
    expect(r.alerts).toHaveLength(7);
  });
});

describe("correlate", () => {
  it("groups by source and splits on gaps longer than the window", () => {
    const a = [
      alert({ timestamp: "2026-11-26T09:00:00Z" }),
      alert({ timestamp: "2026-11-26T09:10:00Z" }),
      alert({ timestamp: "2026-11-26T11:00:00Z" }),
      alert({ timestamp: "2026-11-26T09:05:00Z", src_ip: "203.0.113.50" }),
    ];
    const inc = correlate(a, 30);
    expect(inc.map((i) => [i.id, i.source_ip, i.alerts.length])).toEqual([
      ["INC-001", "198.51.100.23", 2],
      ["INC-002", "203.0.113.50", 1],
      ["INC-003", "198.51.100.23", 1],
    ]);
  });
});
