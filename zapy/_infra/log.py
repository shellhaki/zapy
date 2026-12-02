"""Logger protocol plus stdlib and noop implementations (mirrors ``src/infra/log/``).

Levels are plain strings (``trace`` below stdlib ``DEBUG`` maps to level 5).
``child`` merges bindings the same way the TS ``ConsoleLogger`` does.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol


class Logger(Protocol):
    """Structural logger used across ``zapy`` internals."""

    @property
    def level(self) -> str: ...

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None: ...
    def debug(self, message: str, context: dict[str, Any] | None = None) -> None: ...
    def info(self, message: str, context: dict[str, Any] | None = None) -> None: ...
    def warn(self, message: str, context: dict[str, Any] | None = None) -> None: ...
    def error(self, message: str, context: dict[str, Any] | None = None) -> None: ...

    def child(
        self, bindings: dict[str, Any], level: str | None = None
    ) -> "Logger": ...


_LEVEL_NAMES = ("trace", "debug", "info", "warning", "error", "critical")
_TRACE_LEVEL_NO = 5


def _logger_level_name(logger: logging.Logger) -> str:
    effective = logger.getEffectiveLevel()
    if effective <= _TRACE_LEVEL_NO:
        return "trace"
    if effective <= logging.DEBUG:
        return "debug"
    if effective <= logging.INFO:
        return "info"
    if effective <= logging.WARNING:
        return "warning"
    return "error"


class _StdLogger:
    """Adapts a stdlib logger to the ``Logger`` protocol."""

    def __init__(
        self, logger: logging.Logger, bindings: dict[str, Any] | None = None
    ) -> None:
        self._logger = logger
        self._bindings = dict(bindings) if bindings else {}

    @property
    def level(self) -> str:
        return _logger_level_name(self._logger)

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._logger.log(
            _TRACE_LEVEL_NO, message, extra={"context": self._merge(context)}
        )

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._logger.debug(message, extra={"context": self._merge(context)})

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._logger.info(message, extra={"context": self._merge(context)})

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._logger.warning(message, extra={"context": self._merge(context)})

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._logger.error(message, extra={"context": self._merge(context)})

    def child(self, bindings: dict[str, object], level: str | None = None) -> "Logger":
        merged = {**self._bindings, **bindings}
        if level is None:
            return _StdLogger(self._logger, merged)
        child_logger = self._logger.getChild(
            ";".join(sorted(str(key) for key in bindings))
        )
        child_logger.setLevel(_to_level_no(level))
        return _StdLogger(child_logger, merged)

    def _merge(self, context: dict[str, Any] | None) -> dict[str, object]:
        if not self._bindings:
            return dict(context) if context else {}
        merged = dict(self._bindings)
        if context:
            merged.update(context)
        return merged


def _to_level_no(level: str) -> int:
    if level == "trace":
        return _TRACE_LEVEL_NO
    return int(logging.getLevelName(level.upper()))


def get_logger(name: str, level: str = "info") -> Logger:
    """Return a stdlib-backed ``Logger`` (mirrors ``new ConsoleLogger(level)``)."""
    logger = logging.getLogger(name)
    logger.setLevel(_to_level_no(level))
    return _StdLogger(logger)


class _NoopLogger:
    """Silent logger; reports ``error`` level so trace-gated work stays off."""

    def __init__(self, level: str = "error") -> None:
        self._level = level

    @property
    def level(self) -> str:
        return self._level

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def child(
        self, bindings: dict[str, object], level: str | None = None
    ) -> "Logger":
        return _NoopLogger(level if level is not None else self._level)


def create_noop_logger(level: str = "error") -> Logger:
    """A logger that drops everything (mirrors ``createNoopLogger``)."""
    return _NoopLogger(level)
