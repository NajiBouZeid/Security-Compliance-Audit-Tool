"""Minimal client for a local Ollama server.

Every part of the system talks to the LLM through this class only. That gives us one place
to swap models/providers, enforce timeouts, and (later) add output guards.
"""

from __future__ import annotations

import httpx

from sca.core.config import LLMConfig, get_settings


class LLMError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or get_settings().llm
        self._http = httpx.Client(base_url=self.config.base_url, timeout=self.config.timeout_s)

    def is_alive(self) -> bool:
        try:
            return self._http.get("/api/version", timeout=5).status_code == 200
        except httpx.HTTPError:
            return False

    def list_models(self) -> list[str]:
        resp = self._http.get("/api/tags")
        resp.raise_for_status()
        return [m["name"] for m in resp.json().get("models", [])]

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str | None = None,
        json_mode: bool = False,
        think: bool = False,
    ) -> str:
        """Send a chat request and return the assistant's text.

        think=False disables the model's long "reasoning" mode: faster, and we do our own
        grounding through retrieval instead.
        """
        payload: dict = {
            "model": model or self.config.generator_model,
            "messages": messages,
            "stream": False,
            "think": think,
            "options": {"temperature": self.config.temperature, "num_ctx": self.config.num_ctx},
        }
        if json_mode:
            payload["format"] = "json"
        try:
            resp = self._http.post("/api/chat", json=payload)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama request failed: {exc}") from exc
        return resp.json()["message"]["content"]
