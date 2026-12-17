import { CheckCircle2, KeyRound, Loader2, XCircle } from "lucide-react";
import { useAuthStore } from "@/stores/authStore";

/** Shows whether a signed dev token is held for the active tenant/role (never shows the token itself). */
export function AuthStatus() {
  const { tokenStatus, tokenError, actorId, ensureToken } = useAuthStore();

  if (tokenStatus === "ready") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-medium text-emerald-800"
        title={`Authenticated as ${actorId ?? "unknown actor"}`}
      >
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Signed in: {actorId}</span>
      </span>
    );
  }
  if (tokenStatus === "error") {
    return (
      <button
        type="button"
        onClick={() => void ensureToken()}
        className="inline-flex items-center gap-1.5 rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 font-medium text-rose-700 underline-offset-2 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]"
        title={tokenError ? `${tokenError.code}: ${tokenError.message}` : "Token request failed"}
      >
        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Auth failed ({tokenError?.code ?? "ERROR"}), retry</span>
      </button>
    );
  }
  return (
    <span role="status" className="inline-flex items-center gap-1.5 text-[#64748B]">
      {tokenStatus === "loading" ? (
        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
      ) : (
        <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
      )}
      <span>Issuing token…</span>
    </span>
  );
}
