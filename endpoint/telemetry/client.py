"""Metadata-only telemetry client reporting to central /endpoint/telemetry (MAIL-04)."""

from __future__ import annotations

from typing import Any

from key_management.directory_client import ControlPlaneClient

ALLOWED_OUTCOMES = frozenset({"protected", "verified", "held", "failed"})


class TelemetryClient:
    """Sends strictly redacted metadata receipts; never transmits plaintext or keys."""

    def __init__(self, control_plane: ControlPlaneClient, endpoint_id: str) -> None:
        self.control_plane = control_plane
        self.endpoint_id = endpoint_id

    def emit(
        self,
        *,
        dedup_id: str,
        message_id: str,
        profile: str,
        outcome: str,
        policy_version: int,
        reason: str | None = None,
    ) -> dict[str, Any]:
        if outcome not in ALLOWED_OUTCOMES:
            raise ValueError(f"Unsupported telemetry outcome: {outcome}")

        payload: dict[str, Any] = {
            "dedup_id": dedup_id[:128],
            "endpoint_id": self.endpoint_id[:128],
            "message_id": message_id[:128],
            "profile": profile[:64],
            "outcome": outcome,
            "policy_version": max(int(policy_version), 1),
        }
        if reason:
            payload["reason"] = reason[:240]

        try:
            if hasattr(self.control_plane, "request"):
                resp = self.control_plane.request(
                    "POST",
                    "/api/v1/endpoint/telemetry",
                    idempotency_key=f"tel-{dedup_id}",
                    json=payload,
                )
            else:
                resp = self.control_plane._client.post(
                    "/api/v1/endpoint/telemetry",
                    headers=self.control_plane._headers(idempotency_key=f"tel-{dedup_id}"),
                    json=payload,
                )
            if resp.status_code == 200:
                return dict(resp.json())
            return {"accepted": False, "dedup_id": dedup_id, "status_code": resp.status_code}
        except Exception as exc:
            return {"accepted": False, "dedup_id": dedup_id, "error": str(exc)}
