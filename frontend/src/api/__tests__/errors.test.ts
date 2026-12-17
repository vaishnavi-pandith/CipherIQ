import { describe, expect, it } from "vitest";
import { ApiError, toApiError } from "@/api/errors";

describe("toApiError", () => {
  it("parses the backend error envelope", () => {
    const err = toApiError(403, {
      error: { code: "POLICY_DENIED", message: "Role 'viewer' is not authorized", request_id: "req-9", retryable: false },
    });
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(403);
    expect(err.code).toBe("POLICY_DENIED");
    expect(err.requestId).toBe("req-9");
    expect(err.retryable).toBe(false);
    expect(err.isForbidden).toBe(true);
  });

  it("falls back to an HTTP code without echoing a raw body", () => {
    const err = toApiError(500, "Traceback (most recent call last): secret internals", "hdr-req");
    expect(err.code).toBe("HTTP_500");
    expect(err.message).not.toContain("Traceback");
    expect(err.requestId).toBe("hdr-req");
  });

  it("marks network failures and 503 as retryable", () => {
    expect(toApiError(0, null).code).toBe("NETWORK_ERROR");
    expect(toApiError(0, null).retryable).toBe(true);
    expect(toApiError(503, null).retryable).toBe(true);
    expect(toApiError(422, null).retryable).toBe(false);
  });
});
