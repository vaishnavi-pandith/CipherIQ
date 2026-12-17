/**
 * Live agent-run event stream (docs/specs/events.md):
 *   - REST `GET /agents/runs/{id}/events?since_seq=` is the durable source of truth (replay).
 *   - WebSocket `/ws/agents/{id}` pushes new events; it is a latency optimisation only.
 *   - Delivery is at-least-once, so every event is deduplicated by `seq`; a seq gap on the socket
 *     triggers a REST replay; a dropped socket reconnects with backoff after replaying.
 * In mock mode there is no socket: the hook polls the REST replay endpoint, which the synthetic
 * mock advances over time.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { api, unwrap } from "@/api/client";
import { API_BASE_URL, USE_MOCKS } from "@/lib/env";
import { useAuthStore } from "@/stores/authStore";
import type { AgentEvent } from "./agents";

/** Hard cap on events kept in memory for one run (bounded UI; the REST log stays authoritative). */
export const MAX_RUN_EVENTS = 2000;
const MAX_REPLAY_PAGES = 20;

export interface MergeResult {
  events: AgentEvent[];
  added: number;
}

/** Merge incoming events into the ordered list: dedupe by seq, keep ascending order, cap size. */
export function mergeEvents(current: readonly AgentEvent[], incoming: readonly AgentEvent[]): MergeResult {
  if (incoming.length === 0) return { events: current as AgentEvent[], added: 0 };
  const bySeq = new Map<number, AgentEvent>();
  for (const ev of current) bySeq.set(ev.seq, ev);
  let added = 0;
  for (const ev of incoming) {
    if (!Number.isInteger(ev.seq) || ev.seq < 1) continue;
    if (!bySeq.has(ev.seq)) added += 1;
    // First delivery wins: a persisted event is immutable, so a redelivery must not rewrite history.
    if (!bySeq.has(ev.seq)) bySeq.set(ev.seq, ev);
  }
  if (added === 0) return { events: current as AgentEvent[], added: 0 };
  const events = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
  return { events: events.length > MAX_RUN_EVENTS ? events.slice(-MAX_RUN_EVENTS) : events, added };
}

/** Highest seq such that every seq from the first one up to it is present (contiguous prefix). */
export function contiguousSeq(events: readonly AgentEvent[]): number {
  if (events.length === 0) return 0;
  let last = events[0].seq;
  for (let i = 1; i < events.length; i++) {
    if (events[i].seq !== last + 1) break;
    last = events[i].seq;
  }
  return last;
}

/** True when a pushed event skips ahead of what we hold, so REST must fill the hole first. */
export function isGap(lastSeq: number, incomingSeq: number): boolean {
  return incomingSeq > lastSeq + 1;
}

/** Parse one socket frame; control frames (e.g. `ws.connected`, seq 0) return null. */
export function parseSocketFrame(data: unknown): AgentEvent | null {
  if (typeof data !== "string") return null;
  let msg: unknown;
  try {
    msg = JSON.parse(data);
  } catch {
    return null;
  }
  if (!msg || typeof msg !== "object") return null;
  const m = msg as Record<string, unknown>;
  // Accept either a bare AgentEventResponse or an envelope {type, payload: AgentEventResponse}.
  const ev = (m.payload && typeof m.payload === "object" ? m.payload : m) as Record<string, unknown>;
  if (typeof ev.seq !== "number" || ev.seq < 1 || typeof ev.agent_name !== "string" || typeof ev.event_type !== "string") return null;
  return {
    seq: ev.seq,
    agent_name: ev.agent_name,
    event_type: ev.event_type,
    tool_name: typeof ev.tool_name === "string" ? ev.tool_name : null,
    status: typeof ev.status === "string" ? ev.status : "unknown",
    redacted_details: ev.redacted_details && typeof ev.redacted_details === "object" ? (ev.redacted_details as Record<string, unknown>) : {},
    created_at: typeof ev.created_at === "string" ? ev.created_at : new Date(0).toISOString(),
  };
}

/**
 * Build the socket URL. Browsers cannot set an Authorization header on a WebSocket, so the
 * short-lived token goes in `?token=` as the backend accepts (see GAP-016 for the follow-up).
 */
export function buildRunSocketUrl(runId: string, token: string, base: string = API_BASE_URL, origin?: string): string {
  const root = base || origin || (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1");
  const url = new URL(`/ws/agents/${encodeURIComponent(runId)}`, root);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.searchParams.set("token", token);
  return url.toString();
}

/** Backoff for reconnects: 1 s, 2 s, 4 s, 8 s, then 10 s. */
export function reconnectDelay(attempt: number): number {
  return Math.min(1000 * 2 ** attempt, 10_000);
}

export type StreamStatus = "idle" | "connecting" | "live" | "polling" | "reconnecting" | "closed" | "error";

export interface RunEventStream {
  events: AgentEvent[];
  status: StreamStatus;
  /** Number of socket reconnects after the first connect (measured per events.md). */
  reconnects: number;
  /** Number of REST replays that recovered at least one missed event. */
  recoveredReplays: number;
  error: string | null;
  /** Force a REST replay (e.g. a "Resync" button). */
  resync: () => void;
}

async function fetchSince(runId: string, sinceSeq: number): Promise<AgentEvent[]> {
  const out: AgentEvent[] = [];
  let since = sinceSeq;
  for (let page = 0; page < MAX_REPLAY_PAGES; page++) {
    const res = await unwrap(
      api.GET("/api/v1/agents/runs/{run_id}/events", { params: { path: { run_id: runId }, query: { since_seq: since } } }),
    );
    const fresh = res.items.filter((e) => e.seq > since);
    out.push(...fresh);
    if (!res.next_cursor || fresh.length === 0) break;
    since = Math.max(...fresh.map((e) => e.seq));
  }
  return out;
}

const MOCK_POLL_MS = 900;
/** While the socket is open, a slow REST replay still runs so a silent socket cannot hide events. */
const SAFETY_REPLAY_MS = 5000;

export function useAgentRunEvents(runId: string | null, options: { terminal: boolean }): RunEventStream {
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>("idle");
  const [reconnects, setReconnects] = useState(0);
  const [recoveredReplays, setRecoveredReplays] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const eventsRef = useRef<AgentEvent[]>([]);
  const terminalRef = useRef(options.terminal);
  terminalRef.current = options.terminal;
  const replayRef = useRef<() => Promise<void>>(async () => {});

  const apply = useCallback((incoming: AgentEvent[]) => {
    const { events: next, added } = mergeEvents(eventsRef.current, incoming);
    if (added > 0) {
      eventsRef.current = next;
      setEvents(next);
    }
    return added;
  }, []);

  useEffect(() => {
    eventsRef.current = [];
    setEvents([]);
    setReconnects(0);
    setRecoveredReplays(0);
    setError(null);
    if (!runId) {
      setStatus("idle");
      return;
    }

    let disposed = false;
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let safety: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;
    let replaying: Promise<void> | null = null;

    const replay = (): Promise<void> => {
      if (replaying) return replaying;
      replaying = (async () => {
        try {
          const fresh = await fetchSince(runId, contiguousSeq(eventsRef.current));
          if (disposed) return;
          const added = apply(fresh);
          if (added > 0 && socket) setRecoveredReplays((n) => n + 1);
          setError(null);
        } catch (err) {
          if (!disposed) setError(err instanceof Error ? err.message : String(err));
        } finally {
          replaying = null;
        }
      })();
      return replaying;
    };
    replayRef.current = replay;

    const usePolling = USE_MOCKS || typeof WebSocket === "undefined";

    if (usePolling) {
      setStatus("polling");
      const tick = async () => {
        await replay();
        if (disposed) return;
        if (terminalRef.current) {
          // One last replay after the run ends so trailing events are not lost.
          await replay();
          if (!disposed) setStatus("closed");
          return;
        }
        timer = setTimeout(() => void tick(), MOCK_POLL_MS);
      };
      void tick();
      return () => {
        disposed = true;
        if (timer) clearTimeout(timer);
      };
    }

    const connect = async () => {
      setStatus(attempt === 0 ? "connecting" : "reconnecting");
      await replay();
      if (disposed) return;
      if (terminalRef.current) {
        setStatus("closed");
        return;
      }
      const token = await useAuthStore.getState().ensureToken();
      if (disposed) return;
      if (!token) {
        setStatus("error");
        setError("No access token for the event stream");
        return;
      }
      const ws = new WebSocket(buildRunSocketUrl(runId, token));
      socket = ws;
      ws.onopen = () => {
        if (disposed) return;
        attempt = 0;
        setStatus("live");
        // Close the window between the REST replay above and the socket subscription.
        void replay();
        safety = setInterval(() => void replay(), SAFETY_REPLAY_MS);
      };
      ws.onmessage = (msg) => {
        const ev = parseSocketFrame(msg.data);
        if (!ev || disposed) return;
        if (isGap(contiguousSeq(eventsRef.current), ev.seq)) {
          apply([ev]);
          void replay();
        } else {
          apply([ev]);
        }
      };
      ws.onclose = (closeEvent) => {
        if (safety) clearInterval(safety);
        safety = null;
        socket = null;
        if (disposed) return;
        if (terminalRef.current) {
          void replay().then(() => !disposed && setStatus("closed"));
          return;
        }
        if (closeEvent.code === 1008) {
          // Policy violation: token expired or role lacks access. Drop the token; retry once with a fresh one.
          useAuthStore.getState().invalidateToken();
          if (attempt >= 1) {
            setStatus("error");
            setError("Event stream rejected by the server (WebSocket 1008: unauthenticated or role not allowed)");
            return;
          }
        }
        setReconnects((n) => n + 1);
        setStatus("reconnecting");
        timer = setTimeout(() => void connect(), reconnectDelay(attempt++));
      };
    };

    void connect();
    return () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      if (safety) clearInterval(safety);
      socket?.close(1000, "client navigated away");
    };
  }, [runId, apply]);

  // When the run reaches a terminal state, close the socket path cleanly via one final replay.
  useEffect(() => {
    if (options.terminal && runId) void replayRef.current();
  }, [options.terminal, runId]);

  const resync = useCallback(() => void replayRef.current(), []);

  return { events, status, reconnects, recoveredReplays, error, resync };
}
