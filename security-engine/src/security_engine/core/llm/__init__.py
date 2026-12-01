"""Common interface for local structured LLM generation."""

from .client import LLMClient
from .errors import (
    LLMConfigurationError,
    LLMConnectionError,
    LLMError,
    LLMGenerationInterruptedError,
    LLMHTTPError,
    LLMRequestError,
    LLMResponseError,
    LLMServerVersionError,
    LLMTimeoutError,
    LLMTransportError,
)
from .models import LLMMessage, LLMMetadata, LLMRequest, LLMResponse
from .ollama import OllamaClient, OllamaSettings

__all__ = [
    "LLMClient",
    "LLMConfigurationError",
    "LLMConnectionError",
    "LLMError",
    "LLMGenerationInterruptedError",
    "LLMHTTPError",
    "LLMMessage",
    "LLMMetadata",
    "LLMRequest",
    "LLMRequestError",
    "LLMResponse",
    "LLMResponseError",
    "LLMServerVersionError",
    "LLMTimeoutError",
    "LLMTransportError",
    "OllamaClient",
    "OllamaSettings",
]
