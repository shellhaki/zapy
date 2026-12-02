"""QR flow (mirrors ``src/auth/pairing/WaQrFlow.ts``).

Holds the rotating list of pairing refs and emits ``ref,noise,identity,platform``
QR payloads on a per-ref TTL.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._util.bytes import bytes_to_base64


class WaQrFlow:
    """Manages QR-code refs and their rotation timers."""

    def __init__(
        self,
        *,
        logger: Logger,
        get_credentials: Callable[[], Any | None],
        get_device_platform: Callable[[], str],
        emit_qr: Callable[[str, float], None],
    ) -> None:
        self._logger = logger
        self._get_credentials = get_credentials
        self._get_device_platform = get_device_platform
        self._emit_qr = emit_qr
        self._qr_refs: list[str] = []
        self._qr_ref_index = 0
        self._current_qr_timer: asyncio.TimerHandle | None = None

    def has_qr(self) -> bool:
        """Whether a QR is currently active (refs remain or a timer is armed)."""
        if self._qr_ref_index < len(self._qr_refs):
            return True
        return self._current_qr_timer is not None

    def clear(self) -> None:
        """Drop refs and cancel any armed rotation."""
        self._logger.trace("qr flow clear")
        if self._current_qr_timer is not None:
            self._current_qr_timer.cancel()
            self._current_qr_timer = None
        self._qr_refs = []
        self._qr_ref_index = 0

    def refresh_current_qr(self) -> bool:
        """Re-emit the current ref's QR. ``False`` when there is nothing to show."""
        if self._qr_ref_index == 0:
            self._logger.trace("qr flow refresh skipped: no active ref")
            return False
        ref = self._qr_refs[self._qr_ref_index - 1]
        credentials = self._get_credentials()
        if credentials is None:
            self._logger.warn("qr flow refresh skipped: missing credentials")
            return False
        remaining = len(self._qr_refs) - self._qr_ref_index
        if remaining == 5:
            ttl_ms = _defaults.QR_INITIAL_TTL_MS
        else:
            ttl_ms = _defaults.QR_ROTATION_TTL_MS
        self._logger.debug(
            "qr flow refresh emit", {"ttlMs": ttl_ms, "remainingRefs": remaining}
        )
        self._emit_qr(self._build_qr(ref, credentials), ttl_ms)
        return True

    def set_refs(self, refs: list[str]) -> None:
        """Replace the ref list and emit the first QR."""
        self.clear()
        self._qr_refs = list(refs)
        self._logger.info("qr refs updated", {"count": len(self._qr_refs)})
        if not self._qr_refs:
            return
        self._rotate_ref()

    def _rotate_ref(self) -> None:
        credentials = self._get_credentials()
        if credentials is None:
            self.clear()
            return
        if self._qr_ref_index >= len(self._qr_refs):
            self.clear()
            return
        ref = self._qr_refs[self._qr_ref_index]
        self._qr_ref_index += 1
        remaining = len(self._qr_refs) - self._qr_ref_index
        if remaining == 5:
            ttl_ms = _defaults.QR_INITIAL_TTL_MS
        else:
            ttl_ms = _defaults.QR_ROTATION_TTL_MS
        self._logger.trace(
            "qr flow emit new code", {"ttlMs": ttl_ms, "remainingRefs": remaining}
        )
        loop = asyncio.get_running_loop()
        self._current_qr_timer = loop.call_later(ttl_ms / 1000, self._on_ref_expired)
        try:
            self._emit_qr(self._build_qr(ref, credentials), ttl_ms)
        except Exception:
            if self._current_qr_timer is not None:
                self._current_qr_timer.cancel()
                self._current_qr_timer = None
            raise

    def _on_ref_expired(self) -> None:
        self._current_qr_timer = None
        self._rotate_ref()

    def _build_qr(self, ref: str, credentials: Any) -> str:
        return ",".join(
            [
                ref,
                bytes_to_base64(credentials.noise_key_pair.pub_key),
                bytes_to_base64(credentials.registration_info.identity_key_pair.pub_key),
                bytes_to_base64(credentials.adv_secret_key),
                self._get_device_platform(),
            ]
        )
