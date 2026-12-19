"""LLM provider configuration loader.

Reads provider/model definitions from `IWS_IPP_LLM_backend/.env.json` when
present (the real token/API-key file) and falls back to standard environment
variables. Secrets are never logged or included in `repr()`.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_JSON = REPO_ROOT / "IWS_IPP_LLM_backend" / ".env.json"


@dataclass
class LLMSettings:
    provider: str
    profile_id: str
    model: str
    api_type: str = "chat-completions"
    base_url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    max_output_tokens: int | None = None
    tool_calling: bool = True

    @property
    def has_api_key(self) -> bool:
        return bool(self.api_key)

    @property
    def is_local(self) -> bool:
        return self.provider.lower() == "offline" or (self.base_url or "").startswith(("http://127.0.0.1", "http://localhost"))


@dataclass
class _Candidate:
    provider: str
    vendor: str
    api_key: str | None
    api_type: str
    profile_id: str
    model_id: str
    url: str | None
    tool_calling: bool
    max_output_tokens: int | None


def _read_env_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _candidates(data: dict[str, Any]) -> list[_Candidate]:
    result: list[_Candidate] = []
    for provider in data.get("providers", []) or []:
        name = str(provider.get("name") or provider.get("vendor") or "provider")
        vendor = str(provider.get("vendor") or "")
        api_key = provider.get("apiKey")
        api_type = str(provider.get("apiType") or "chat-completions")
        for model in provider.get("models", []) or []:
            result.append(
                _Candidate(
                    provider=name,
                    vendor=vendor,
                    api_key=str(api_key) if api_key else None,
                    api_type=api_type,
                    profile_id=str(model.get("profileId") or ""),
                    model_id=str(model.get("id") or ""),
                    url=str(model.get("url")) if model.get("url") else None,
                    tool_calling=bool(model.get("toolCalling", True)),
                    max_output_tokens=model.get("maxOutputTokens"),
                )
            )
    return result


def load_settings(env_file: str | Path | None = None) -> LLMSettings:
    """Resolve LLM settings from env vars and `IWS_IPP_LLM_backend/.env.json`.

    Precedence: explicit environment variables (OPENAI_API_KEY / OPENAI_BASE_URL
    / OPENAI_MODEL / KALI_AGENT_PROFILE) override the JSON file.
    """
    path = Path(env_file) if env_file else DEFAULT_ENV_JSON
    data = _read_env_json(path)
    candidates = _candidates(data)

    profile = os.environ.get("KALI_AGENT_PROFILE", "").strip()
    selected: _Candidate | None = None
    if profile:
        selected = next((c for c in candidates if c.profile_id == profile), None)
        if selected is None:
            raise ValueError(f"KALI_AGENT_PROFILE '{profile}' was not found in {path}")
    else:
        model_override = os.environ.get("OPENAI_MODEL", "").strip()
        if model_override:
            selected = next((c for c in candidates if c.model_id == model_override or c.profile_id == model_override), None)
        if selected is None:
            # Prefer the first tool-capable model with an API key.
            selected = next((c for c in candidates if c.api_key and c.tool_calling and c.model_id), None)
        if selected is None:
            selected = next((c for c in candidates if c.tool_calling and c.model_id), None)

    env_key = os.environ.get("OPENAI_API_KEY")
    env_url = os.environ.get("OPENAI_BASE_URL")
    env_model = os.environ.get("OPENAI_MODEL")

    if selected is not None:
        return LLMSettings(
            provider=selected.provider,
            profile_id=selected.profile_id,
            model=env_model or selected.model_id,
            api_type=selected.api_type,
            base_url=env_url or selected.url,
            api_key=env_key or selected.api_key,
            max_output_tokens=selected.max_output_tokens,
            tool_calling=selected.tool_calling,
        )

    if env_key:
        return LLMSettings(
            provider="environment",
            profile_id="environment",
            model=env_model or "gpt-4.1-mini",
            api_type="chat-completions",
            base_url=env_url,
            api_key=env_key,
        )
    raise ValueError(
        "No LLM configured. Set OPENAI_API_KEY (and optionally OPENAI_BASE_URL / OPENAI_MODEL), "
        f"or populate a provider apiKey/model in {path}."
    )
