"""
Ollama Client — Local LLM Integration
======================================
Wraps the official Ollama Python library to provide
text generation via locally-running LLMs (e.g., Llama 3).

Falls back to template-based generation if Ollama is not available.
"""

import logging
from typing import Generator

import ollama as _ollama_lib

from config import (
    OLLAMA_HOST,
    OLLAMA_MODEL,
    LLM_TEMPERATURE,
    LLM_TOP_P,
    LLM_MAX_TOKENS,
)

logger = logging.getLogger(__name__)


class OllamaClient:
    """
    Thin wrapper around the Ollama Python SDK.

    Provides connection checking, model listing, and text generation
    with optional streaming support.
    """

    def __init__(
        self,
        host: str = OLLAMA_HOST,
        model: str = OLLAMA_MODEL,
    ):
        self.host = host
        self.model = model
        self._client = _ollama_lib.Client(host=host)
        self._available = None  # lazy-checked
        logger.info("OllamaClient created — host=%s model=%s", host, model)

    # ── Connection ───────────────────────────────────────────────

    def check_connection(self) -> bool:
        """Return True if the Ollama server is reachable."""
        try:
            self._client.list()
            self._available = True
            logger.info("✅ Ollama server is reachable at %s", self.host)
            return True
        except Exception as exc:
            self._available = False
            logger.warning("❌ Ollama not reachable: %s", exc)
            return False

    @property
    def is_available(self) -> bool:
        if self._available is None:
            self.check_connection()
        return self._available  # type: ignore[return-value]

    def list_models(self) -> list[str]:
        """Return names of locally available models."""
        try:
            resp = self._client.list()
            models = [m.model for m in resp.models]
            logger.info("Available models: %s", models)
            return models
        except Exception as exc:
            logger.error("Failed to list models: %s", exc)
            return []

    # ── Generation ───────────────────────────────────────────────

    def generate(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = LLM_TEMPERATURE,
        top_p: float = LLM_TOP_P,
        max_tokens: int = LLM_MAX_TOKENS,
    ) -> str:
        """
        Generate text from the LLM (non-streaming).

        Args:
            prompt:        The user prompt.
            system_prompt: Optional system-level instruction.
            temperature:   Sampling temperature.
            top_p:         Nucleus sampling threshold.
            max_tokens:    Maximum tokens to generate.

        Returns:
            Generated text as a string.

        Raises:
            RuntimeError: If Ollama is not available.
        """
        if not self.is_available:
            raise RuntimeError(
                "Ollama is not running. Start it with 'ollama serve' or "
                "use FallbackGenerator instead."
            )

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        logger.info("Generating with model=%s ...", self.model)

        try:
            response = self._client.chat(
                model=self.model,
                messages=messages,
                options={
                    "temperature": temperature,
                    "top_p": top_p,
                    "num_predict": max_tokens,
                },
            )
            text = response["message"]["content"]
            logger.info("Generation complete — %d chars", len(text))
            return text
        except Exception as exc:
            logger.error("Generation failed: %s", exc)
            raise RuntimeError(f"LLM generation failed: {exc}") from exc

    def generate_stream(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = LLM_TEMPERATURE,
        top_p: float = LLM_TOP_P,
        max_tokens: int = LLM_MAX_TOKENS,
    ) -> Generator[str, None, None]:
        """
        Stream text from the LLM token-by-token.

        Yields:
            str: Each chunk of generated text.
        """
        if not self.is_available:
            raise RuntimeError("Ollama is not running.")

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        logger.info("Streaming with model=%s ...", self.model)

        try:
            stream = self._client.chat(
                model=self.model,
                messages=messages,
                stream=True,
                options={
                    "temperature": temperature,
                    "top_p": top_p,
                    "num_predict": max_tokens,
                },
            )
            for chunk in stream:
                token = chunk["message"]["content"]
                yield token
        except Exception as exc:
            logger.error("Streaming failed: %s", exc)
            raise RuntimeError(f"LLM streaming failed: {exc}") from exc
