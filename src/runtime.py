"""멀티 LLM 백엔드(Gemini · Ollama · LM Studio · LiteRT) Config 팩토리."""

import os
from typing import Any
from google.antigravity import (
    LiteRTAgentConfig,
    LocalAgentConfig,
    LocalOpenAIAgentConfig,
)

from src.config import Config


def build_provider_config(
    base_kwargs: dict[str, Any],
    provider: str | None = None,
    model: str | None = None,
) -> LocalAgentConfig | LocalOpenAIAgentConfig | LiteRTAgentConfig:
    """선택된 프로바이더(gemini/ollama/lmstudio/litert)에 맞는 SDK Config를 생성합니다."""
    selected = (provider or Config.AGENT_PROVIDER or "gemini").strip().lower()
    kwargs = dict(base_kwargs)

    if selected in ("ollama", "lmstudio", "local-openai"):
        default_url = (
            "http://localhost:1234/v1"
            if selected == "lmstudio"
            else "http://localhost:11434/v1"
        )
        base_url = Config.LOCAL_LLM_BASE_URL or default_url
        chosen_model = model or Config.LOCAL_LLM_MODEL
        return LocalOpenAIAgentConfig(
            model=chosen_model,
            base_url=base_url,
            **kwargs,
        )

    if selected == "litert":
        model_path = os.path.expanduser(Config.LITERT_MODEL_PATH)
        if not model_path:
            raise ValueError(
                "AGENT_PROVIDER=litert 사용 시 .env에 LITERT_MODEL_PATH를 설정해야 합니다."
            )
        return LiteRTAgentConfig(
            model_path=model_path,
            **kwargs,
        )

    chosen_model = model or Config.MODEL_NAME
    if chosen_model:
        kwargs["model"] = chosen_model
    return LocalAgentConfig(**kwargs)
