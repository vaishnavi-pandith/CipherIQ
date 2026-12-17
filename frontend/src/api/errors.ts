/** Structured API failure mirroring the backend envelope `{error:{code,message,request_id,retryable}}`. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly retryable: boolean;

  constructor(init: {
    status: number;
    code: string;
    message: string;
    requestId?: string | null;
    retryable?: boolean;
    cause?: unknown;
  }) {
    super(init.message, init.cause === undefined ? undefined : { cause: init.cause });
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId ?? null;
    this.retryable = init.retryable ?? false;
  }

  get isAuthError(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isNotFound(): boolean {
    return this.status === 404;
  }
}

interface ErrorEnvelope {
  error: { code: string; message: string; request_id?: string; retryable?: boolean };
}

function isErrorEnvelope(body: unknown): body is ErrorEnvelope {
  if (typeof body !== "object" || body === null || !("error" in body)) return false;
  const err = (body as { error: unknown }).error;
  return (
    typeof err === "object" &&
    err !== null &&
    typeof (err as { code?: unknown }).code === "string" &&
    typeof (err as { message?: unknown }).message === "string"
  );
}

/** Statuses worth retrying when the server did not say otherwise. */
const TRANSIENT_STATUSES = new Set([429, 502, 503, 504]);

/** Convert any failed response body into an ApiError. Never echoes raw bodies (could hold stack traces). */
export function toApiError(
  status: number,
  body: unknown,
  headerRequestId?: string | null,
  cause?: unknown,
): ApiError {
  if (isErrorEnvelope(body)) {
    return new ApiError({
      status,
      code: body.error.code,
      message: body.error.message,
      requestId: body.error.request_id ?? headerRequestId ?? null,
      retryable: body.error.retryable ?? TRANSIENT_STATUSES.has(status),
    });
  }
  return new ApiError({
    status,
    code: status === 0 ? "NETWORK_ERROR" : `HTTP_${status}`,
    message:
      status === 0
        ? "The API could not be reached. Check that the backend is running."
        : `Request failed with HTTP ${status}`,
    requestId: headerRequestId ?? null,
    retryable: status === 0 || TRANSIENT_STATUSES.has(status),
    cause,
  });
}
