"""Port of ``shortcake-flow.test.ts``: Shortcake handshake against a fake socket."""

from __future__ import annotations

import base64
import json

from zapy._auth.pairing.pairing_code_crypto import encode_bytes_to_crockford
from zapy._auth.pairing.shortcake_flow import (
    ShortcakeAssertion,
    WaShortcakeFlow,
    WaShortcakeFlowCallbacks,
    WaShortcakeFlowOptions,
)
from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_decrypt, sha256
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import create_noop_logger
from zapy._proto import WAProto_pb2
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.types import BinaryNode

REAL_OPTIONS = base64.b64decode(
    "eyJjaGFsbGVuZ2UiOiJGQzZ2Y0pnUC1Pdl82NnlmV2dvaDF3OG1fdHJSOTJCbkZEaGctZTVKRXdrIiwidGltZW91dCI6NjAwMDAwLCJycElkIjoid2hhdHNhcHAuY29tIiwiYWxsb3dDcmVkZW50aWFscyI6W10sInVzZXJWZXJpZmljYXRpb24iOiJyZXF1aXJlZCIsImV4dGVuc2lvbnMiOnsidXZtIjp0cnVlfX0="
)


def _make_credentials() -> WaAuthCredentials:
    def pair(a: int, b: int) -> SignalKeyPair:
        return SignalKeyPair(pub_key=bytes([a]) * 32, priv_key=bytes([b]) * 32)

    return WaAuthCredentials(
        noise_key_pair=pair(7, 70),
        registration_info=RegistrationInfo(
            registration_id=1, identity_key_pair=pair(8, 80)
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1, key_pair=pair(8, 80), signature=bytes(64)
        ),
        adv_secret_key=bytes([9]) * 32,
    )


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result", "id": "x"}, content=content)


def _first_child_tag(node: BinaryNode) -> str | None:
    content = node.content
    if isinstance(content, list) and content:
        return content[0].tag
    return None


def _leaf(node: BinaryNode, tag: str) -> bytes:
    assert isinstance(node.content, list)
    for child in node.content:
        if child.tag == tag:
            assert isinstance(child.content, bytes)
            return child.content
    raise AssertionError(f"missing child {tag}")


class _FakeSocket:
    def __init__(self) -> None:
        self.sent: list[BinaryNode] = []
        self.acks: list[BinaryNode] = []
        self.prologue: BinaryNode | None = None
        self.companion_nonce: bytes | None = None
        self.envelope: bytes | None = None

    async def send_node(self, node: BinaryNode) -> None:
        if node.tag == "ack":
            self.acks.append(node)

    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode:
        self.sent.append(node)
        tag = _first_child_tag(node)
        if tag == "passkey_request_options":
            raise AssertionError("should not fetch options: they were embedded")
        if tag == "ref":
            return _iq_result([BinaryNode(tag="ref", attrs={}, content=b"the-ref")])
        if tag == "passkey_prologue":
            assert isinstance(node.content, list)
            self.prologue = node.content[0]
            return _iq_result()
        if tag == "companion_nonce":
            assert isinstance(node.content, list)
            content = node.content[0].content
            assert isinstance(content, bytes)
            self.companion_nonce = content
            return _iq_result()
        if tag == "encrypted_pairing_request":
            assert isinstance(node.content, list)
            content = node.content[0].content
            assert isinstance(content, bytes)
            self.envelope = content
            return _iq_result()
        return _iq_result()


class _FakeAuth:
    def __init__(self, current: WaAuthCredentials) -> None:
        self.current = current

    def get_credentials(self) -> WaAuthCredentials | None:
        return self.current

    async def update_credentials(self, credentials: WaAuthCredentials) -> None:
        self.current = credentials


async def test_shortcake_flow_completes_handshake_from_server_notification() -> None:
    socket = _FakeSocket()
    auth = _FakeAuth(_make_credentials())
    captured: dict[str, bytes] = {}
    emitted: dict[str, str] = {}

    async def fake_sign(options: bytes) -> ShortcakeAssertion:
        captured["options"] = bytes(options)
        return ShortcakeAssertion(
            credential_id=b"cred-id", webauthn_assertion=b"assertion-json"
        )

    flow = WaShortcakeFlow(
        WaShortcakeFlowOptions(
            logger=create_noop_logger(),
            socket=socket,
            sign_assertion=fake_sign,
            auth=auth,
            device_type=WAProto_pb2.DeviceProps.PlatformType.Value("CHROME"),
            callbacks=WaShortcakeFlowCallbacks(
                on_verification_code=lambda code: emitted.__setitem__("code", code)
            ),
        )
    )

    prologue_request = BinaryNode(
        tag="notification",
        attrs={
            "from": "s.whatsapp.net",
            "type": "passkey_prologue_request",
            "id": "169361451",
        },
        content=[
            BinaryNode(
                tag="passkey_request_options", attrs={}, content=bytes(REAL_OPTIONS)
            )
        ],
    )
    assert await flow.handle_incoming_notification(prologue_request) is True

    assert captured["options"] == bytes(REAL_OPTIONS)
    parsed_options = json.loads(bytes(captured["options"]).decode("utf-8"))
    assert parsed_options["rpId"] == "whatsapp.com"
    assert parsed_options["allowCredentials"] == []
    assert len(socket.acks) == 1
    prologue = socket.prologue
    assert prologue is not None, "passkey_prologue IQ sent"
    assert _leaf(prologue, "credential_id") == b"cred-id"

    assert isinstance(prologue.content, list)
    assert any(child.tag == "pairing_handoff_proof" for child in prologue.content)
    assert bytes(auth.current.adv_secret_key) != bytes([9]) * 32

    prologue_payload = WAProto_pb2.ProloguePayload.FromString(
        _leaf(prologue, "prologue_payload")
    )
    companion_identity = WAProto_pb2.CompanionEphemeralIdentity.FromString(
        bytes(prologue_payload.companionEphemeralIdentity)
    )
    companion_pub = bytes(companion_identity.publicKey)
    assert companion_identity.ref == "the-ref"

    primary_kp = X25519.generate_key_pair()
    primary_nonce = random_bytes(32)
    primary_bytes = bytes(
        WAProto_pb2.PrimaryEphemeralIdentity(
            publicKey=primary_kp.pub_key, nonce=primary_nonce
        ).SerializeToString()
    )

    continuation = BinaryNode(
        tag="notification",
        attrs={"from": "s.whatsapp.net", "type": "crsc_continuation", "id": "2"},
        content=[
            BinaryNode(
                tag="primary_ephemeral_identity", attrs={}, content=primary_bytes
            )
        ],
    )
    assert await flow.handle_incoming_notification(continuation) is True

    assert socket.companion_nonce is not None, "companion_nonce IQ sent"
    assert emitted.get("code"), "verification code emitted"
    assert emitted["code"] == flow.get_verification_code()

    digest = sha256(bytes(socket.companion_nonce) + primary_kp.pub_key)
    code_bytes = bytes(primary_nonce[i] ^ digest[i] for i in range(5))
    assert emitted["code"] == encode_bytes_to_crockford(code_bytes)

    assert socket.envelope is not None, "encrypted_pairing_request IQ sent"
    env = WAProto_pb2.EncryptedPairingRequest.FromString(bytes(socket.envelope))
    shared_from_primary = X25519.scalar_mult(primary_kp.priv_key, companion_pub)
    chrome = WAProto_pb2.DeviceProps.PlatformType.Value("CHROME")
    salt = f"Companion Pairing {chrome} with ref the-ref".encode("utf-8")
    key = hkdf(shared_from_primary, salt, b"Pairing Information Encryption Key", 32)
    decrypted = aes_gcm_decrypt(key, bytes(env.iv), bytes(env.encryptedPayload))
    pairing_request = WAProto_pb2.PairingRequest.FromString(decrypted)
    assert bytes(pairing_request.companionPublicKey) == bytes([7]) * 32
    assert bytes(pairing_request.companionIdentityKey) == bytes([8]) * 32
    assert bytes(pairing_request.advSecret) == bytes(auth.current.adv_secret_key)
