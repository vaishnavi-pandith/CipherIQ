import { describe, expect, it, vi } from "vitest";
import { BRIDGE_SESSION_HEADER, BridgeError, assertLoopbackUrl, createHttpBridgeClient, parseAddresses } from "@/lib/mailBridge";

describe("assertLoopbackUrl", () => {
  it("accepts loopback origins", () => {
    expect(assertLoopbackUrl("http://127.0.0.1:8101/")).toBe("http://127.0.0.1:8101");
    expect(assertLoopbackUrl("http://localhost:8102")).toBe("http://localhost:8102");
    expect(assertLoopbackUrl("http://[::1]:8101")).toBe("http://[::1]:8101");
  });

  it("refuses anything that would send plaintext off the machine", () => {
    for (const url of ["http://10.0.0.5:8101", "https://bridge.example.com", "http://127.0.0.1.evil.test:8101", "ftp://127.0.0.1", "nonsense"]) {
      expect(() => assertLoopbackUrl(url)).toThrow(BridgeError);
    }
  });
});

describe("parseAddresses", () => {
  it("splits, trims, lowercases and de-duplicates", () => {
    expect(parseAddresses(" Bob@Lab.test, carol@lab.test;bob@lab.test ")).toEqual(["bob@lab.test", "carol@lab.test"]);
  });
});

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("createHttpBridgeClient", () => {
  it("opens a session, sends the session header, never sends cookies, and retries once on 401", async () => {
    const expires = new Date(Date.now() + 60_000).toISOString();
    const calls: { url: string; init?: RequestInit }[] = [];
    let sessions = 0;
    let statusCalls = 0;
    const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      if (String(url).endsWith("/session")) return jsonResponse(200, { session_token: `tok-${++sessions}`, expires_at: expires });
      statusCalls += 1;
      if (statusCalls === 1) return jsonResponse(401, { error: { code: "BRIDGE_SESSION_INVALID", message: "expired" } });
      return jsonResponse(200, { identity: "alice@lab.cipheriq.test" });
    });

    const client = createHttpBridgeClient("alice", "http://127.0.0.1:8101", fetchImpl as unknown as typeof fetch);
    const status = await client.status();
    expect(status.identity).toBe("alice@lab.cipheriq.test");
    expect(sessions).toBe(2);
    const statusReqs = calls.filter((c) => c.url.endsWith("/bridge/v1/status"));
    expect(new Headers(statusReqs[1].init?.headers).get(BRIDGE_SESSION_HEADER)).toBe("tok-2");
    expect(calls.every((c) => c.init?.credentials === "omit")).toBe(true);
  });

  it("maps a dead endpoint to BRIDGE_UNREACHABLE and a 422 to its reason code", async () => {
    const dead = createHttpBridgeClient("bob", "http://127.0.0.1:8102", (async () => {
      throw new TypeError("Failed to fetch");
    }) as unknown as typeof fetch);
    await expect(dead.status()).rejects.toMatchObject({ code: "BRIDGE_UNREACHABLE" });

    const expires = new Date(Date.now() + 60_000).toISOString();
    const failing = createHttpBridgeClient("bob", "http://127.0.0.1:8102", (async (url: RequestInfo | URL) =>
      String(url).endsWith("/session")
        ? jsonResponse(200, { session_token: "t", expires_at: expires })
        : jsonResponse(422, { error: { code: "SIGNATURE_INVALID", message: "rejected before decryption" } })) as unknown as typeof fetch);
    await expect(failing.open("m1")).rejects.toMatchObject({ status: 422, code: "SIGNATURE_INVALID" });
  });
});
