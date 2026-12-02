import { describe, expect, it } from "vitest";
import { choosePorts, DEFAULT_PORTS, pool } from "../src/selfscan";

describe("selfscan port choice", () => {
  it("defaults, dedupes, drops invalid ports and port 25, caps the list", () => {
    expect(choosePorts({})).toEqual(DEFAULT_PORTS);
    expect(choosePorts({ ports: [80, 80, 25, 0, 70000, "x", 443] })).toEqual([80, 443]);
    expect(choosePorts({ ports: Array.from({ length: 50 }, (_, i) => i + 1000) })).toHaveLength(30);
  });

  it("pool keeps order and never exceeds the limit", async () => {
    let inFlight = 0, peak = 0;
    const out = await pool([1, 2, 3, 4, 5, 6, 7, 8, 9], 3, async (n) => {
      inFlight++; peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return n * 10;
    });
    expect(out).toEqual([10, 20, 30, 40, 50, 60, 70, 80, 90]);
    expect(peak).toBe(3);
  });
});
