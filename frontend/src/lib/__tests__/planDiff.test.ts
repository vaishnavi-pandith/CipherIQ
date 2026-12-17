import { describe, expect, it } from "vitest";
import { diffRows, extraActionFields, formatCountdown, groupHash, hashConfirmed, secondsUntil } from "@/lib/planDiff";

const HASH = "0123456789abcdef".repeat(4);

describe("diffRows", () => {
  it("unions keys and marks changed rows", () => {
    expect(diffRows({ a: 1, b: null }, { a: 1, b: "HYBRID_PQC_V1", c: true })).toEqual([
      { key: "a", before: "1", after: "1", changed: false },
      { key: "b", before: "null", after: "HYBRID_PQC_V1", changed: true },
      { key: "c", before: "(absent)", after: "true", changed: true },
    ]);
  });

  it("tolerates missing or non-object states", () => {
    expect(diffRows(undefined, [1, 2])).toEqual([]);
  });
});

describe("hash confirmation", () => {
  it("requires at least 8 matching leading characters, case-insensitive", () => {
    expect(hashConfirmed(HASH, "0123456")).toBe(false);
    expect(hashConfirmed(HASH, "01234567")).toBe(true);
    expect(hashConfirmed(HASH, " 0123456789ABCDEF ")).toBe(true);
    expect(hashConfirmed(HASH, "01234568")).toBe(false);
  });

  it("groups a hash for reading aloud", () => {
    expect(groupHash(HASH).split(" ")).toHaveLength(8);
  });
});

describe("expiry", () => {
  it("counts down and floors at zero", () => {
    const now = Date.parse("2026-12-17T20:00:00Z");
    expect(secondsUntil("2026-12-17T20:01:05Z", now)).toBe(65);
    expect(secondsUntil("2026-12-17T19:00:00Z", now)).toBe(0);
    expect(secondsUntil("garbage", now)).toBe(0);
    expect(formatCountdown(65)).toBe("1:05");
  });
});

it("extraActionFields keeps only unstructured keys", () => {
  expect(extraActionFields({ action: "x", before: {}, after: {}, idempotency_scope: "plan" })).toEqual({ idempotency_scope: "plan" });
});
