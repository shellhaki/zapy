"""Native accelerator resolution: pure-Python has none, so this is the fallback.

``resolve_native_crypto_backend`` always returns ``None`` (callers use the
pure-Python + ``cryptography`` implementations). ``is_backend_absence``
classifies load failures exactly like the TS version, so its behavior is
portable and tested.
"""

from __future__ import annotations

_ABSENCE_TOKENS: dict[str, tuple[str, ...]] = {
    "napi": ("'@zapo-js/native'", "binding.js", "Cannot find native binding"),
    "wasm": ("'@zapo-js/native'", "zapo_native_wasm.js"),
}


def is_backend_absence(backend: str, error: object) -> bool:
    """``True`` when ``error`` means the backend is simply not installed.

    A present-but-broken backend (corrupt binary, ABI mismatch, bad ELF,
    unrelated missing module) returns ``False`` so the degradation stays
    visible.
    """
    if isinstance(error, ReferenceError):
        return "require is not defined" in str(error)
    if not isinstance(error, BaseException):
        return False
    message = str(error)
    if not message:
        return False
    code = getattr(error, "code", None)
    not_found = code in ("MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND")
    if not not_found and "Cannot find native binding" not in message:
        return False
    return any(token in message for token in _ABSENCE_TOKENS[backend])


def resolve_native_crypto_backend() -> None:
    """No accelerator exists for the Python build; always ``None``."""
    return None
