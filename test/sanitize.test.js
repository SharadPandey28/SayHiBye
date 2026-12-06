import { describe, it, expect } from "vitest";
import { sanitizeRoom, sanitizeName } from "../src/utils/sanitize.js";

describe("sanitizers", () => {
  it("lowercases room IDs and strips unsafe characters", () => {
    expect(sanitizeRoom("  My Room!! ")).toBe("myroom");
    expect(sanitizeRoom("alpha-7")).toBe("alpha-7");
    expect(sanitizeRoom("../../etc/passwd")).toBe("etcpasswd");
    expect(sanitizeRoom("a".repeat(50))).toHaveLength(24);
  });

  it("strips HTML and quotes from names", () => {
    expect(sanitizeName('<img src=x onerror="alert(1)">')).toBe("imgsrcxonerroralert1");
    expect(sanitizeName("ShArAd-28")).toBe("ShArAd-28");
    expect(sanitizeName("a b c")).toBe("abc");
    expect(sanitizeName("x".repeat(50))).toHaveLength(20);
  });
});
