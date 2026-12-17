import { describe, expect, it } from "vitest";
import { toVerificationStatus } from "@/components/StatusBadge";
import { formatBytes, formatPercent, humanize, shortHash } from "@/lib/format";
import { dimensionLabel, toChartRows } from "@/pages/QuantumPage";

describe("formatters", () => {
  it("formats bytes, percents and hashes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(48 * 1024)).toBe("48.0 KiB");
    expect(formatPercent(0.42)).toBe("42%");
    expect(formatPercent(null)).toBe("—");
    expect(shortHash("a".repeat(64), 8)).toBe("aaaaaaaa…");
    expect(humanize("message_quantum_resistance")).toBe("Message quantum resistance");
  });
});

describe("toVerificationStatus", () => {
  it("never maps an unrecognized status to a passing state", () => {
    expect(toVerificationStatus("verified")).toBe("verified");
    expect(toVerificationStatus("FAILED")).toBe("failed");
    expect(toVerificationStatus("looks-fine")).toBe("unknown");
    expect(toVerificationStatus(null)).toBe("unknown");
  });
});

describe("toChartRows", () => {
  it("keeps null scores null (no bar) instead of coercing to 0 or 100", () => {
    const rows = toChartRows([
      { dimension: "transport", score: 35, status: "failed", coverage_ratio: 0.9, unknown_fields: [] },
      { dimension: "message_quantum_resistance", score: 0, status: "failed", coverage_ratio: 1, unknown_fields: [] },
      { dimension: "identity_assurance", score: null, status: "unknown", coverage_ratio: 0, unknown_fields: [] },
    ]);
    expect(rows[0]).toMatchObject({ score: 35, coveragePct: 90, unknown: false });
    expect(rows[1]).toMatchObject({ score: 0, unknown: false });
    expect(rows[2]).toMatchObject({ score: null, coveragePct: null, unknown: true });
    expect(dimensionLabel("key_management")).toBe("Key management");
  });
});
