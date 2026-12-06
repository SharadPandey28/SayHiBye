import { describe, it, expect, beforeEach } from "vitest";
import { checkRate, clearRate, _resetBuckets } from "../src/utils/rateLimit.js";

describe("token bucket rate limiter", () => {
  beforeEach(() => {
    _resetBuckets();
  });

  it("allows a burst and then blocks", () => {
    expect(checkRate("socket-1", { rate: 1, burst: 3 })).toBe(true);
    expect(checkRate("socket-1", { rate: 1, burst: 3 })).toBe(true);
    expect(checkRate("socket-1", { rate: 1, burst: 3 })).toBe(true);
    expect(checkRate("socket-1", { rate: 1, burst: 3 })).toBe(false);
  });

  it("keeps separate buckets per socket", () => {
    expect(checkRate("a", { rate: 1, burst: 1 })).toBe(true);
    expect(checkRate("a", { rate: 1, burst: 1 })).toBe(false);
    expect(checkRate("b", { rate: 1, burst: 1 })).toBe(true);
  });

  it("clears a bucket on disconnect", () => {
    expect(checkRate("socket-2", { rate: 1, burst: 1 })).toBe(true);
    expect(checkRate("socket-2", { rate: 1, burst: 1 })).toBe(false);
    clearRate("socket-2");
    expect(checkRate("socket-2", { rate: 1, burst: 1 })).toBe(true);
  });
});
