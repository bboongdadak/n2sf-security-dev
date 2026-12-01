"""Errors safe to record without copying provider or validation details."""

from typing import Literal

from .models import LLMMetadata


class LLMError(Exception):
    """Base exception for LLM operations."""

    _message = "Internal LLM operation failed."

    def __init__(self) -> None:
        super().__init__(self._message)


class LLMConfigurationError(LLMError):
    _message = "Internal LLM configuration is invalid."


class LLMServerVersionError(LLMConfigurationError):
    _message = "Internal LLM server version is unsupported."


class LLMRequestError(LLMError):
    _message = "Internal LLM request could not be prepared or sent."


class LLMConnectionError(LLMError):
    _message = "Connection to the internal LLM server failed."


class LLMTransportError(LLMError):
    _message = "Communication with the internal LLM server failed."


class LLMTimeoutError(LLMError):
    _message = "Internal LLM request exceeded its time limit."

    def __init__(self, stage: Literal["connect", "read", "write", "pool", "total"]) -> None:
        super().__init__()
        self.stage = stage


class LLMHTTPError(LLMError):
    _message = "Internal LLM server returned an unsuccessful HTTP status."

    def __init__(self, status_code: int) -> None:
        super().__init__()
        self.status_code = status_code


class LLMResponseError(LLMError):
    _message = "Internal LLM response failed validation."

    def __init__(
        self,
        stage: Literal["envelope", "json", "schema"],
        *,
        metadata: LLMMetadata | None = None,
    ) -> None:
        super().__init__()
        self.stage = stage
        self.metadata = metadata


class LLMGenerationInterruptedError(LLMError):
    _message = "Internal LLM generation did not finish normally."

    def __init__(self, *, metadata: LLMMetadata | None = None) -> None:
        super().__init__()
        self.metadata = metadata
