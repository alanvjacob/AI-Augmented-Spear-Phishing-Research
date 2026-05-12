"""LLM Integration Module — Ollama client and prompt engineering."""

from .ollama_client import OllamaClient
from .prompt_templates import PromptBuilder
from .fallback_generator import FallbackGenerator

__all__ = ["OllamaClient", "PromptBuilder", "FallbackGenerator"]
