import { describe, expect, it } from "vitest";

import { classifySeverity } from "./severity";

describe("classifySeverity", () => {
  it.each([
    [0, "LOW"],
    [24.99, "LOW"],
    [25, "MEDIUM"],
    [50, "HIGH"],
    [74.99, "HIGH"],
    [75, "CRITICAL"],
    [100, "CRITICAL"],
  ])("score %d -> %s", (score, expected) => {
    expect(classifySeverity(score)).toBe(expected);
  });

  it("rejects out-of-range scores", () => {
    expect(() => classifySeverity(-1)).toThrow(RangeError);
    expect(() => classifySeverity(101)).toThrow(RangeError);
  });

  it("honours custom thresholds", () => {
    expect(classifySeverity(85, { medium: 30, high: 60, critical: 90 })).toBe("HIGH");
  });
});
