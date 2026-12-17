import { describe, expect, it } from "vitest";
import { buildRunSocketUrl, contiguousSeq, isGap, mergeEvents, parseSocketFrame, reconnectDelay } from "@/lib/agentStream";
import type { AgentEvent } from "@/lib/agents";

const ev = (seq: number, status = "completed"): AgentEvent => ({
  seq, agent_name: "Reconnaissance", event_type: "agent.tool_result", tool_name: null, status, redacted_details: {}, created_at: "2026-12-17T15:00:00Z",
});

describe("mergeEvents", () => {
  it("deduplicates by seq and keeps ascending order (at-least-once delivery)", () => {
    const first = mergeEvents([], [ev(2), ev(1)]);
    expect(first.events.map((e) => e.seq)).toEqual([1, 2]);
    expect(first.added).toBe(2);
    const again = mergeEvents(first.events, [ev(2), ev(3), ev(1)]);
    expect(again.events.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(again.added).toBe(1);
  });

  it("never rewrites an already persisted event on redelivery", () => {
    const { events } = mergeEvents([ev(1, "completed")], [ev(1, "failed")]);
    expect(events[0].status).toBe("completed");
  });

  it("returns the same array when nothing is new (no re-render)", () => {
    const current = [ev(1)];
    expect(mergeEvents(current, [ev(1)]).events).toBe(current);
  });

  it("ignores invalid sequence numbers", () => {
    expect(mergeEvents([], [ev(0), { ...ev(1), seq: 1.5 }]).events).toEqual([]);
  });
});

describe("gap detection", () => {
  it("tracks the contiguous prefix so replay restarts at the first hole", () => {
    expect(contiguousSeq([])).toBe(0);
    expect(contiguousSeq([ev(1), ev(2), ev(4)])).toBe(2);
    expect(isGap(2, 3)).toBe(false);
    expect(isGap(2, 5)).toBe(true);
  });
});

describe("parseSocketFrame", () => {
  it("ignores control frames and garbage", () => {
    expect(parseSocketFrame(JSON.stringify({ event_type: "ws.connected", seq: 0, run_id: "r" }))).toBeNull();
    expect(parseSocketFrame("not json")).toBeNull();
    expect(parseSocketFrame(new ArrayBuffer(2))).toBeNull();
  });

  it("accepts bare events and {payload} envelopes", () => {
    const bare = parseSocketFrame(JSON.stringify(ev(7)));
    expect(bare?.seq).toBe(7);
    const wrapped = parseSocketFrame(JSON.stringify({ type: "agent.tool_result", payload: ev(8) }));
    expect(wrapped?.seq).toBe(8);
  });
});

describe("socket url and backoff", () => {
  it("derives ws/wss from the API base and encodes the token", () => {
    expect(buildRunSocketUrl("run-1", "a b", "http://127.0.0.1:8000")).toBe("ws://127.0.0.1:8000/ws/agents/run-1?token=a+b");
    expect(buildRunSocketUrl("run-1", "t", "https://api.example.test")).toBe("wss://api.example.test/ws/agents/run-1?token=t");
    expect(buildRunSocketUrl("run-1", "t", "", "http://127.0.0.1:5173")).toBe("ws://127.0.0.1:5173/ws/agents/run-1?token=t");
  });

  it("backs off exponentially up to 10 s", () => {
    expect([0, 1, 2, 3, 4, 9].map(reconnectDelay)).toEqual([1000, 2000, 4000, 8000, 10000, 10000]);
  });
});
