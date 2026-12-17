import { CAPTURE_EXTENSIONS, MAX_CAPTURE_BYTES } from "./constants";
import { formatBytes } from "./format";

/** libpcap (µs and ns, both byte orders) and pcapng Section Header Block magic numbers. */
const MAGICS: readonly (readonly number[])[] = [
  [0xd4, 0xc3, 0xb2, 0xa1],
  [0xa1, 0xb2, 0xc3, 0xd4],
  [0x4d, 0x3c, 0xb2, 0xa1],
  [0xa1, 0xb2, 0x3c, 0x4d],
  [0x0a, 0x0d, 0x0d, 0x0a],
];

export type CaptureCheck = { ok: true } | { ok: false; reason: string };

/** Client-side pre-check only (fast feedback). The backend re-validates type, size and hash. */
export async function precheckCapture(file: File): Promise<CaptureCheck> {
  const name = file.name.toLowerCase();
  if (!CAPTURE_EXTENSIONS.some((ext) => name.endsWith(ext))) {
    return { ok: false, reason: `Unsupported file type. Expected ${CAPTURE_EXTENSIONS.join(", ")}.` };
  }
  if (file.size === 0) return { ok: false, reason: "File is empty." };
  if (file.size > MAX_CAPTURE_BYTES) {
    return { ok: false, reason: `File is ${formatBytes(file.size)}; the lab limit is ${formatBytes(MAX_CAPTURE_BYTES)}.` };
  }
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  const matches = MAGICS.some((magic) => magic.every((byte, i) => head[i] === byte));
  if (!matches) return { ok: false, reason: "File signature is not pcap or pcapng." };
  return { ok: true };
}

export async function sha256Hex(blob: Blob): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
