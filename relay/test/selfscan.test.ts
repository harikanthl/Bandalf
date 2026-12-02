import { describe, expect, it } from "vitest";
import { choosePorts, DEFAULT_PORTS } from "../src/selfscan";

describe("selfscan port choice", () => {
  it("defaults, dedupes, drops invalid ports and port 25, caps the list", () => {
    expect(choosePorts({})).toEqual(DEFAULT_PORTS);
    expect(choosePorts({ ports: [80, 80, 25, 0, 70000, "x", 443] })).toEqual([80, 443]);
    expect(choosePorts({ ports: Array.from({ length: 50 }, (_, i) => i + 1000) })).toHaveLength(30);
  });
});
