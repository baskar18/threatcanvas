from abc import ABC, abstractmethod
from typing import Optional
import httpx
import json
from app.core.config import settings

class AIProvider(ABC):
    @abstractmethod
    async def generate(self, system: str, user: str) -> str:
        pass

class OpenAIProvider(AIProvider):
    async def generate(self, system: str, user: str) -> str:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                    "temperature": 0.3
                }
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]

class AnthropicProvider(AIProvider):
    async def generate(self, system: str, user: str) -> str:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": settings.ANTHROPIC_API_KEY,
                    "anthropic-version": "2023-06-01"
                },
                json={
                    "model": "claude-haiku-4-5-20251001",
                    "max_tokens": 2048,
                    "system": system,
                    "messages": [{"role": "user", "content": user}]
                }
            )
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]

class OllamaProvider(AIProvider):
    async def generate(self, system: str, user: str) -> str:
        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(
                f"{settings.OLLAMA_BASE_URL}/api/chat",
                json={
                    "model": settings.OLLAMA_MODEL,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user}
                    ],
                    "stream": False
                }
            )
            resp.raise_for_status()
            return resp.json()["message"]["content"]

def get_ai_provider() -> AIProvider:
    providers = {
        "openai": OpenAIProvider,
        "anthropic": AnthropicProvider,
        "ollama": OllamaProvider,
    }
    cls = providers.get(settings.AI_PROVIDER, OpenAIProvider)
    return cls()

def ai_available() -> bool:
    """Whether AI analysis can actually run with the current configuration.

    Used to gate the per-model 'use_ai' preference: a user can only opt into AI
    when the feature is enabled and the selected provider is usable. Ollama is a
    local server, so it needs no API key.
    """
    if not settings.AI_ENABLED:
        return False
    provider = settings.AI_PROVIDER
    if provider == "openai":
        return bool(settings.OPENAI_API_KEY)
    if provider == "anthropic":
        return bool(settings.ANTHROPIC_API_KEY)
    if provider == "ollama":
        return True
    return False
