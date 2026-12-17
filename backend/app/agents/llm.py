"""Structured LLM reasoning adapter with deterministic offline fallback (Dev 2)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import get_settings


@dataclass(frozen=True)
class LLMDecision:
    provider: str
    model: str
    prompt_version: str
    rationale: str
    recommended_focus: str


class StructuredLLMAdapter:
    """Calls Gemini if LLM_API_KEY / GEMINI_API_KEY is set, otherwise uses deterministic fallback."""

    PROMPT_VERSION = "cipheriq-agent-v1.0"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_s: float = 8.0,
    ) -> None:
        settings = get_settings()
        self._api_key = (
            api_key
            if api_key is not None
            else (settings.llm_api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        )
        self._model = model or settings.llm_model or "gemini-3.5-flash-lite"
        self._timeout_s = timeout_s

    def summarize_stage(
        self,
        *,
        role: str,
        objective: str,
        facts: dict[str, Any],
    ) -> LLMDecision:
        """Return a concise, redacted decision rationale grounded in deterministic tool facts."""
        if not self._api_key:
            return LLMDecision(
                provider="gemini-offline-fallback",
                model=self._model,
                prompt_version=self.PROMPT_VERSION,
                rationale=f"{role} evaluated deterministic evidence for objective: {objective[:80]}",
                recommended_focus="proceed_to_next_stage",
            )

        prompt = (
            f"Role: {role}. Objective: {objective[:160]}. "
            f"Facts summary keys: {sorted(facts.keys())}. "
            "Respond in one concise sentence without secrets."
        )
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self._model}:generateContent?key={self._api_key}"
        )
        try:
            with httpx.Client(timeout=self._timeout_s) as client:
                resp = client.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 96},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                )
                if text:
                    return LLMDecision(
                        provider="gemini",
                        model=self._model,
                        prompt_version=self.PROMPT_VERSION,
                        rationale=text[:240],
                        recommended_focus="proceed_to_next_stage",
                    )
        except Exception:
            pass

        return LLMDecision(
            provider="gemini-offline-fallback",
            model=self._model,
            prompt_version=self.PROMPT_VERSION,
            rationale=f"{role} grounded decision on deterministic tool output (Gemini unavailable).",
            recommended_focus="proceed_to_next_stage",
        )
