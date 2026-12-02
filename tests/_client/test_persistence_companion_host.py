"""Port of ``persistence/__tests__/companion-host.test.ts``."""

from __future__ import annotations

import tempfile
from pathlib import Path

from zapy._client.persistence.companion_host import (
    CompanionHostEpochState,
    CompanionRecord,
    create_file_companion_host_persistence,
)


async def test_file_persistence_round_trips_epoch_with_key_bytes() -> None:
    path = Path(tempfile.gettempdir()) / "zapy-companion-host-persistence.test.json"
    if path.exists():
        path.unlink()
    persistence = create_file_companion_host_persistence(path)

    assert await persistence.load() is None

    await persistence.save(
        CompanionHostEpochState(
            raw_id=8_675_309,
            current_key_index=2,
            companions=(
                CompanionRecord(
                    device_jid="x:1@s.whatsapp.net",
                    key_index=1,
                    companion_identity_public_key=bytes([1, 2, 3]),
                    added_at_seconds=100,
                ),
                CompanionRecord(
                    device_jid="x:2@s.whatsapp.net",
                    key_index=2,
                    companion_identity_public_key=bytes([4, 5, 6]),
                    added_at_seconds=200,
                ),
            ),
        )
    )

    loaded = await persistence.load()
    assert loaded is not None
    assert loaded.raw_id == 8_675_309
    assert loaded.current_key_index == 2
    assert len(loaded.companions) == 2
    assert bytes(loaded.companions[0].companion_identity_public_key) == bytes([1, 2, 3])
    assert bytes(loaded.companions[1].companion_identity_public_key) == bytes([4, 5, 6])
    assert loaded.companions[1].device_jid == "x:2@s.whatsapp.net"

    path.unlink()
