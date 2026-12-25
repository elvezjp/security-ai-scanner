"""Exception types for security-ai-scanner."""

from __future__ import annotations

from typing import Any


_PUBLISHED_SUMMARY = "_sais_published_summary"
_ENGINE_DIAGNOSTICS = "_sais_engine_diagnostics"


def attach_engine_diagnostics(error: Exception, diagnostics: dict[str, Any]) -> None:
    """Attach engine metadata (never content) to an error for the summary."""
    setattr(error, _ENGINE_DIAGNOSTICS, diagnostics)


def get_engine_diagnostics(error: BaseException) -> dict[str, Any] | None:
    """Return engine metadata attached to an error, if any."""
    value = getattr(error, _ENGINE_DIAGNOSTICS, None)
    return value if isinstance(value, dict) else None


def attach_published_summary(
    error: Exception, summary: dict[str, Any]
) -> None:
    """Attach a successfully published error summary without changing type."""
    setattr(error, _PUBLISHED_SUMMARY, summary)


def get_published_summary(error: BaseException) -> dict[str, Any] | None:
    """Return the error summary attached after successful publication."""
    summary = getattr(error, _PUBLISHED_SUMMARY, None)
    return summary if isinstance(summary, dict) else None


class ScannerError(Exception):
    """Base class for all security-ai-scanner errors."""


class TargetError(ScannerError):
    """The scan target is missing or not usable."""


class EngineError(ScannerError):
    """The AI engine failed to run or returned an error."""


class GenerationTruncatedError(EngineError):
    """The endpoint stopped generation at its length limit (finish_reason=length)."""


class FindingsParseError(ScannerError):
    """The engine output could not be parsed into findings."""


class PublicationError(ScannerError):
    """Scan artifacts could not be safely committed to the output directory."""
