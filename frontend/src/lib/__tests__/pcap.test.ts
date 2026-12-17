// @vitest-environment node
import { describe, expect, it } from "vitest";
import { MAX_CAPTURE_BYTES } from "@/lib/constants";
import { precheckCapture, sha256Hex } from "@/lib/pcap";

const PCAPNG = [0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0];
const PCAP_LE = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
// Node 20+ global File (node environment: interoperates with Node's Blob/crypto).
const asFile = (bytes: number[] | Uint8Array, name: string) => new File([new Uint8Array(bytes)], name);

describe("precheckCapture", () => {
  it("accepts pcapng and little-endian pcap signatures", async () => {
    expect(await precheckCapture(asFile(PCAPNG, "a.pcapng"))).toEqual({ ok: true });
    expect(await precheckCapture(asFile(PCAP_LE, "a.pcap"))).toEqual({ ok: true });
  });

  it("rejects wrong extensions even with a valid signature", async () => {
    const res = await precheckCapture(asFile(PCAPNG, "notes.txt"));
    expect(res.ok).toBe(false);
  });

  it("rejects a renamed non-capture file by signature", async () => {
    const res = await precheckCapture(asFile([0x25, 0x50, 0x44, 0x46, 0, 0], "fake.pcap"));
    expect(res).toEqual({ ok: false, reason: "File signature is not pcap or pcapng." });
  });

  it("rejects empty and oversize files", async () => {
    expect((await precheckCapture(asFile([], "empty.pcap"))).ok).toBe(false);
    const big = { name: "big.pcap", size: MAX_CAPTURE_BYTES + 1, slice: () => new Blob([new Uint8Array(PCAP_LE)]) } as unknown as File;
    const res = await precheckCapture(big);
    expect(res.ok).toBe(false);
    expect(!res.ok && res.reason).toMatch(/lab limit/);
  });

  it("hashes bytes with SHA-256", async () => {
    expect(await sha256Hex(new Blob([new Uint8Array([1, 2, 3])]))).toBe(
      "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81",
    );
  });
});
