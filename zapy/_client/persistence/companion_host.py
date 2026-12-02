"""File-backed companion-host epoch persistence (mirrors companion-host.ts)."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class CompanionRecord:
    """A companion device this primary has linked."""

    device_jid: str
    key_index: int
    companion_identity_public_key: bytes
    added_at_seconds: int


@dataclass(frozen=True, slots=True)
class CompanionHostEpochState:
    """The primary's ADV epoch state (must persist across restarts)."""

    raw_id: int
    current_key_index: int
    companions: tuple[CompanionRecord, ...] = ()


class CompanionHostPersistence(Protocol):
    """Persistence hook for ``CompanionHostEpochState`` (mirrors the TS interface)."""

    async def load(self) -> CompanionHostEpochState | None: ...
    async def save(self, state: CompanionHostEpochState) -> None: ...


def _serialize(state: CompanionHostEpochState) -> dict[str, Any]:
    return {
        "rawId": state.raw_id,
        "currentKeyIndex": state.current_key_index,
        "companions": [
            {
                "deviceJid": companion.device_jid,
                "keyIndex": companion.key_index,
                "companionIdentityPublicKey": base64.b64encode(
                    companion.companion_identity_public_key
                ).decode("ascii"),
                "addedAtSeconds": companion.added_at_seconds,
            }
            for companion in state.companions
        ],
    }


def _deserialize(raw: dict[str, Any]) -> CompanionHostEpochState:
    companions: list[CompanionRecord] = []
    for item in raw.get("companions") or []:
        if not isinstance(item, dict):
            continue
        companions.append(
            CompanionRecord(
                device_jid=item.get("deviceJid", ""),
                key_index=item.get("keyIndex", 0),
                companion_identity_public_key=base64.b64decode(
                    item.get("companionIdentityPublicKey") or ""
                ),
                added_at_seconds=item.get("addedAtSeconds", 0),
            )
        )
    return CompanionHostEpochState(
        raw_id=raw.get("rawId", 0),
        current_key_index=raw.get("currentKeyIndex", 0),
        companions=tuple(companions),
    )


class _FileCompanionHostPersistence:
    """File-backed ``CompanionHostPersistence`` (atomic write via rename)."""

    def __init__(self, file_path: str | Path) -> None:
        self._file_path = Path(file_path)

    async def load(self) -> CompanionHostEpochState | None:
        try:
            text = self._file_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        return _deserialize(json.loads(text))

    async def save(self, state: CompanionHostEpochState) -> None:
        parent = self._file_path.parent
        if str(parent):
            parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(_serialize(state))
        fd, temp_name = tempfile.mkstemp(
            dir=str(parent) if str(parent) else None,
            prefix=f"{self._file_path.name}.tmp-",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.replace(temp_name, self._file_path)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise


def create_file_companion_host_persistence(
    file_path: str | Path,
) -> CompanionHostPersistence:
    """Create a file-backed ``CompanionHostPersistence`` at ``file_path``."""
    return _FileCompanionHostPersistence(file_path)


LoadFn = Callable[
    [], CompanionHostEpochState | None | Awaitable[CompanionHostEpochState | None]
]
SaveFn = Callable[[CompanionHostEpochState], Any]


__all__: list[str] = [
    "CompanionHostEpochState",
    "CompanionHostPersistence",
    "CompanionRecord",
    "create_file_companion_host_persistence",
]
