"""Port of the payload-builder, frame-codec and cert parts of ``noise.test.ts``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zapy._crypto.curves.types import SignalKeyPair
from zapy._proto import WAProto_pb2
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.noise import constants as _noise_constants
from zapy._transport.noise.cert import verify_noise_certificate_chain
from zapy._transport.noise.client_payload import (
    build_login_payload,
    build_registration_payload,
)
from zapy._transport.noise.frame_codec import WaFrameCodec
from zapy._transport.noise.types import (
    WaLoginPayloadConfig,
    WaRegistrationPayloadConfig,
)

_WA_VERSION: str = json.loads(
    (Path(__file__).parents[3] / "spec" / "version" / "version.json").read_text(
        encoding="utf-8"
    )
)["waWeb"]


def _registration_fixture(**overrides: object) -> WaRegistrationPayloadConfig:
    base: dict[str, object] = {
        "registration_info": RegistrationInfo(
            registration_id=123,
            identity_key_pair=SignalKeyPair(
                pub_key=bytes([1]) * 32, priv_key=bytes([2]) * 32
            ),
        ),
        "signed_pre_key": SignedPreKeyRecord(
            key_id=7,
            key_pair=SignalKeyPair(pub_key=bytes([3]) * 32, priv_key=bytes([4]) * 32),
            signature=bytes([5]) * 64,
            uploaded=False,
        ),
        "version_base": _WA_VERSION,
        "device_browser": "firefox",
        "device_os_display_name": "Windows",
    }
    base.update(overrides)
    return WaRegistrationPayloadConfig(**base)  # type: ignore[arg-type]


def test_client_payload_builders_validate_required_fields() -> None:
    login = build_login_payload(
        WaLoginPayloadConfig(username=123, device=1, version_base=_WA_VERSION)
    )
    assert len(login) > 0

    with pytest.raises(ValueError, match="valid numeric username"):
        build_login_payload(
            WaLoginPayloadConfig(username=0, device=1, version_base=_WA_VERSION)
        )

    assert len(build_registration_payload(_registration_fixture())) > 0


def test_login_payload_advertises_fourth_and_fifth_version_parts() -> None:
    payload = build_login_payload(
        WaLoginPayloadConfig(
            username=123, device=1, version_base="2.3000.1040229458.4.5"
        )
    )
    app_version = WAProto_pb2.ClientPayload.FromString(payload).userAgent.appVersion
    assert app_version.primary == 2
    assert app_version.secondary == 3000
    assert app_version.tertiary == 1040229458
    assert app_version.quaternary == 4
    assert app_version.quinary == 5


def test_login_payload_leaves_extra_version_parts_unset_for_short_version() -> None:
    payload = build_login_payload(
        WaLoginPayloadConfig(username=123, device=1, version_base="2.3000.1040229458")
    )
    app_version = WAProto_pb2.ClientPayload.FromString(payload).userAgent.appVersion
    assert app_version.primary == 2
    assert not app_version.quaternary
    assert not app_version.quinary


def test_user_agent_matches_web_client() -> None:
    user_agent = WAProto_pb2.ClientPayload.FromString(
        build_login_payload(
            WaLoginPayloadConfig(
                username=123,
                device=1,
                version_base=_WA_VERSION,
                device_browser="firefox",
                device_os_display_name="Windows",
            )
        )
    ).userAgent
    assert user_agent.osVersion == "0.1"
    assert user_agent.osBuildNumber == "0.1"
    assert user_agent.device == "Desktop"
    assert user_agent.manufacturer == ""
    assert user_agent.mcc == "000"
    assert user_agent.mnc == "000"
    assert not user_agent.phoneId


def test_pull_defaults_true_on_login_and_false_on_registration() -> None:
    login = WAProto_pb2.ClientPayload.FromString(
        build_login_payload(WaLoginPayloadConfig(username=123, device=1))
    )
    assert login.pull is True
    assert login.lc == 0
    assert login.connectAttemptCount == 0

    assert WAProto_pb2.ClientPayload.FromString(
        build_registration_payload(_registration_fixture())
    ).pull is False

    explicit = WAProto_pb2.ClientPayload.FromString(
        build_registration_payload(_registration_fixture(pull=True))
    )
    assert explicit.pull is True


def test_login_payload_carries_login_and_connect_attempt_counters() -> None:
    payload = WAProto_pb2.ClientPayload.FromString(
        build_login_payload(
            WaLoginPayloadConfig(
                username=123,
                device=1,
                login_counter=4,
                connect_attempt_count=2,
                version_base=_WA_VERSION,
            )
        )
    )
    assert payload.lc == 4
    assert payload.connectAttemptCount == 2


def test_device_props_carry_os_version_not_app_version() -> None:
    device_props = WAProto_pb2.DeviceProps.FromString(
        WAProto_pb2.ClientPayload.FromString(
            build_registration_payload(_registration_fixture(device_os_version="10"))
        ).devicePairingData.deviceProps
    )
    assert device_props.os == "Windows"
    assert device_props.version.primary == 10
    assert not device_props.version.secondary
    assert device_props.platformType == WAProto_pb2.DeviceProps.PlatformType.FIREFOX

    mac_os = WAProto_pb2.DeviceProps.FromString(
        WAProto_pb2.ClientPayload.FromString(
            build_registration_payload(_registration_fixture(device_os_version="14.6"))
        ).devicePairingData.deviceProps
    )
    assert mac_os.version.primary == 14
    assert mac_os.version.secondary == 6

    for device_os_version in ("Sonoma", "x86_64", ""):
        rejected = WAProto_pb2.DeviceProps.FromString(
            WAProto_pb2.ClientPayload.FromString(
                build_registration_payload(
                    _registration_fixture(device_os_version=device_os_version)
                )
            ).devicePairingData.deviceProps
        )
        assert not rejected.HasField("version"), (
            f"expected no version for {device_os_version!r}"
        )


def test_history_sync_config_matches_web_client_capability_set() -> None:
    device_props = WAProto_pb2.DeviceProps.FromString(
        WAProto_pb2.ClientPayload.FromString(
            build_registration_payload(_registration_fixture())
        ).devicePairingData.deviceProps
    )
    history_sync = device_props.historySyncConfig
    assert history_sync.supportCallLogHistory is True
    assert history_sync.supportGroupHistory is True
    assert history_sync.supportManusHistory is True
    assert history_sync.supportHatchHistory is True
    assert history_sync.thumbnailSyncDaysLimit == 60
    assert history_sync.inlineInitialPayloadInE2EeMsg is True
    assert not history_sync.supportInlineContacts


def test_noise_frame_codec_encodes_decodes_and_rejects_oversized() -> None:
    codec = WaFrameCodec(bytes([1, 2]), 10)
    wire = codec.encode_frame(bytes([9, 8, 7]))

    assert wire[:2] == bytes([1, 2])

    read_codec = WaFrameCodec(None, 10)
    decoded = read_codec.push_wire_chunk(wire[2:])
    assert len(decoded) == 1
    assert decoded[0] == bytes([9, 8, 7])

    with pytest.raises(ValueError, match="too large"):
        codec.encode_frame(bytes(11))
    with pytest.raises(ValueError, match="lower than protocol limit"):
        WaFrameCodec(None, 1 << 24)


def test_noise_certificate_chain_verification_rejects_invalid_payload() -> None:
    with pytest.raises(Exception, match="corrupt|missing|invalid"):
        verify_noise_certificate_chain(bytes([1, 2, 3]), bytes(32))


def test_noise_constants_match_protocol_header() -> None:
    assert bytes(_noise_constants.WA_PROTO_HEADER) == bytes([87, 65, 6, 3])
    assert len(_noise_constants.NOISE_XX_NAME) == 32
    assert len(_noise_constants.NOISE_IK_NAME) == 32
