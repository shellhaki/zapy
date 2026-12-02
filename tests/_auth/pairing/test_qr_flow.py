"""Port of the QR cases in ``pairing.test.ts`` against the real ``WaQrFlow``."""

from __future__ import annotations

from zapy._auth.types import WaAuthCredentials
from zapy._auth.pairing.qr_flow import WaQrFlow
from zapy._crypto.curves.types import SignalKeyPair
from zapy._infra.log import create_noop_logger
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord


def _credentials() -> WaAuthCredentials:
    def pair(a: int, b: int) -> SignalKeyPair:
        return SignalKeyPair(pub_key=bytes([a]) * 32, priv_key=bytes([b]) * 32)

    return WaAuthCredentials(
        noise_key_pair=pair(1, 2),
        registration_info=RegistrationInfo(
            registration_id=1, identity_key_pair=pair(3, 4)
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1, key_pair=pair(5, 6), signature=bytes([7]) * 64, uploaded=False
        ),
        adv_secret_key=bytes([8]) * 32,
    )


async def test_qr_flow_emits_rotating_values_and_can_be_refreshed() -> None:
    emitted: list[tuple[str, float]] = []
    qr_flow = WaQrFlow(
        logger=create_noop_logger(),
        get_credentials=_credentials,
        get_device_platform=lambda: "1",
        emit_qr=lambda qr, ttl_ms: emitted.append((qr, ttl_ms)),
    )
    try:
        qr_flow.set_refs(["ref-1", "ref-2"])
        assert qr_flow.has_qr() is True
        assert len(emitted) >= 1

        assert qr_flow.refresh_current_qr() is True
        assert len(emitted) >= 2

        qr_flow.clear()
        assert qr_flow.has_qr() is False
    finally:
        qr_flow.clear()


async def test_qr_flow_keeps_has_qr_true_while_emitting_last_ref() -> None:
    snapshots: list[bool] = []
    holder: list[WaQrFlow] = []

    def emit_qr(qr: str, ttl_ms: float) -> None:
        assert holder
        snapshots.append(holder[0].has_qr())

    holder.append(
        WaQrFlow(
            logger=create_noop_logger(),
            get_credentials=_credentials,
            get_device_platform=lambda: "1",
            emit_qr=emit_qr,
        )
    )
    try:
        holder[0].set_refs(["ref-last"])
        assert snapshots == [True]
    finally:
        holder[0].clear()
