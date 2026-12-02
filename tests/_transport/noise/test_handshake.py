"""Golden handshake replays: the same fixed-key dances the TS oracle ran.

Every wire frame must be byte-identical to ``tests/vectors/noise_handshake.json``,
and every probe must decrypt on the peer side. Equal probes prove transcript
plus key equality, since each ciphertext depends on the full chaining state.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from zapy._crypto.curves.x25519 import X25519
from zapy._proto import WAProto_pb2
from zapy._transport.noise import constants as noise_c
from zapy._transport.noise.handshake import WaNoiseHandshake
from zapy._transport.noise.socket import WaNoiseSocket
from zapy._util.bytes import bytes_to_hex, hex_to_bytes

_VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parents[2] / "vectors" / "noise_handshake.json").read_text(
        encoding="utf-8"
    )
)
_HEADER = bytes(noise_c.WA_PROTO_HEADER
)
_CERT = bytes([9, 9, 9, 9, 8, 8, 8, 8, 7, 7, 7, 7])
_PAYLOAD = b"client-payload-fixture"


def _fixed(seed: int) -> bytes:
    return bytes((seed * 13 + i * 7 + 1) & 0xFF for i in range(32))


_E_C = _fixed(1)
_E_S = _fixed(2)
_S_S = _fixed(3)
_S_C = _fixed(4)
_E_C_PUB = X25519.key_pair_from_private_key(_E_C).pub_key
_E_S_PUB = X25519.key_pair_from_private_key(_E_S).pub_key
_S_S_PUB = X25519.key_pair_from_private_key(_S_S).pub_key
_S_C_PUB = X25519.key_pair_from_private_key(_S_C).pub_key


def _encode(body: WAProto_pb2.HandshakeMessage) -> bytes:
    return bytes(body.SerializeToString())


def test_xx_handshake_matches_ts_transcript() -> None:
    section = _VECTORS["xx"]

    client = WaNoiseHandshake()
    client.start(noise_c.NOISE_XX_NAME, _HEADER)
    client.authenticate(_E_C_PUB)
    client_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            clientHello=WAProto_pb2.HandshakeMessage.ClientHello(ephemeral=_E_C_PUB)
        )
    )
    assert bytes_to_hex(client_hello) == section["client_hello"]

    server = WaNoiseHandshake()
    server.start(noise_c.NOISE_XX_NAME, _HEADER)
    server.authenticate(_E_C_PUB)
    server.authenticate(_E_S_PUB)
    server.mix_into_key(X25519.scalar_mult(_E_S, _E_C_PUB))
    enc_static = server.encrypt(_S_S_PUB)
    server.mix_into_key(X25519.scalar_mult(_S_S, _E_C_PUB))
    enc_cert = server.encrypt(_CERT)
    server_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            serverHello=WAProto_pb2.HandshakeMessage.ServerHello(
                ephemeral=_E_S_PUB, static=enc_static, payload=enc_cert
            )
        )
    )
    assert bytes_to_hex(server_hello) == section["server_hello"]

    client.authenticate(_E_S_PUB)
    client.mix_into_key(X25519.scalar_mult(_E_C, _E_S_PUB))
    assert client.decrypt(enc_static) == _S_S_PUB
    client.mix_into_key(X25519.scalar_mult(_E_C, _S_S_PUB))
    assert client.decrypt(enc_cert) == _CERT
    enc_client_static = client.encrypt(_S_C_PUB)
    client.mix_into_key(X25519.scalar_mult(_S_C, _E_S_PUB))
    enc_payload = client.encrypt(_PAYLOAD)
    client_finish = _encode(
        WAProto_pb2.HandshakeMessage(
            clientFinish=WAProto_pb2.HandshakeMessage.ClientFinish(
                static=enc_client_static, payload=enc_payload
            )
        )
    )
    assert bytes_to_hex(client_finish) == section["client_finish"]

    assert server.decrypt(enc_client_static) == _S_C_PUB
    server.mix_into_key(X25519.scalar_mult(_E_S, _S_C_PUB))
    assert server.decrypt(enc_payload) == _PAYLOAD

    probe1 = client.encrypt(bytes([1, 2, 3]))
    probe2 = client.encrypt(bytes([4, 5]))
    assert bytes_to_hex(probe1) == section["probe_c2s_1"]
    assert bytes_to_hex(probe2) == section["probe_c2s_2"]
    assert server.decrypt(probe1) == bytes([1, 2, 3])
    assert server.decrypt(probe2) == bytes([4, 5])


def test_ik_resume_matches_ts_transcript() -> None:
    section = _VECTORS["ik"]

    client = WaNoiseHandshake()
    client.start(noise_c.NOISE_IK_NAME, _HEADER)
    client.authenticate(_S_S_PUB)
    client.authenticate(_E_C_PUB)
    client.mix_into_key(X25519.scalar_mult(_E_C, _S_S_PUB))
    enc_client_static = client.encrypt(_S_C_PUB)
    client.mix_into_key(X25519.scalar_mult(_S_C, _S_S_PUB))
    enc_payload = client.encrypt(_PAYLOAD)
    client_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            clientHello=WAProto_pb2.HandshakeMessage.ClientHello(
                ephemeral=_E_C_PUB, payload=enc_payload, static=enc_client_static
            )
        )
    )
    assert bytes_to_hex(client_hello) == section["client_hello"]

    server = WaNoiseHandshake()
    server.start(noise_c.NOISE_IK_NAME, _HEADER)
    server.authenticate(_S_S_PUB)
    server.authenticate(_E_C_PUB)
    server.mix_into_key(X25519.scalar_mult(_S_S, _E_C_PUB))
    dec_client_static = server.decrypt(enc_client_static)
    server.mix_into_key(X25519.scalar_mult(_S_S, dec_client_static))
    assert server.decrypt(enc_payload) == _PAYLOAD
    server.authenticate(_E_S_PUB)
    server.mix_into_key(X25519.scalar_mult(_E_S, _E_C_PUB))
    server.mix_into_key(X25519.scalar_mult(_E_S, dec_client_static))
    enc_cert = server.encrypt(_CERT)
    server_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            serverHello=WAProto_pb2.HandshakeMessage.ServerHello(
                ephemeral=_E_S_PUB, payload=enc_cert
            )
        )
    )
    assert bytes_to_hex(server_hello) == section["server_hello"]

    client.authenticate(_E_S_PUB)
    client.mix_into_key(X25519.scalar_mult(_E_C, _E_S_PUB))
    client.mix_into_key(X25519.scalar_mult(_S_C, _E_S_PUB))
    assert client.decrypt(enc_cert) == _CERT

    probe = client.encrypt(bytes([7]))
    assert bytes_to_hex(probe) == section["probe_c2s"]
    assert server.decrypt(probe) == bytes([7])


def test_xx_fallback_matches_ts_transcript() -> None:
    section = _VECTORS["fallback"]

    client = WaNoiseHandshake()
    client.start(noise_c.NOISE_XX_FALLBACK_NAME, _HEADER)
    client.authenticate(_E_C_PUB)
    client_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            clientHello=WAProto_pb2.HandshakeMessage.ClientHello(ephemeral=_E_C_PUB)
        )
    )
    assert bytes_to_hex(client_hello) == section["client_hello"]

    server = WaNoiseHandshake()
    server.start(noise_c.NOISE_XX_FALLBACK_NAME, _HEADER)
    server.authenticate(_E_C_PUB)
    server.authenticate(_E_S_PUB)
    server.mix_into_key(X25519.scalar_mult(_E_S, _E_C_PUB))
    enc_static = server.encrypt(_S_S_PUB)
    server.mix_into_key(X25519.scalar_mult(_S_S, _E_C_PUB))
    enc_cert = server.encrypt(_CERT)
    server_hello = _encode(
        WAProto_pb2.HandshakeMessage(
            serverHello=WAProto_pb2.HandshakeMessage.ServerHello(
                ephemeral=_E_S_PUB, static=enc_static, payload=enc_cert
            )
        )
    )
    assert bytes_to_hex(server_hello) == section["server_hello"]

    client.authenticate(_E_S_PUB)
    client.mix_into_key(X25519.scalar_mult(_E_C, _E_S_PUB))
    assert client.decrypt(enc_static) == _S_S_PUB
    client.mix_into_key(X25519.scalar_mult(_E_C, _S_S_PUB))
    assert client.decrypt(enc_cert) == _CERT
    enc_client_static = client.encrypt(_S_C_PUB)
    client.mix_into_key(X25519.scalar_mult(_S_C, _E_S_PUB))
    enc_payload = client.encrypt(_PAYLOAD)
    client_finish = _encode(
        WAProto_pb2.HandshakeMessage(
            clientFinish=WAProto_pb2.HandshakeMessage.ClientFinish(
                static=enc_client_static, payload=enc_payload
            )
        )
    )
    assert bytes_to_hex(client_finish) == section["client_finish"]

    assert server.decrypt(enc_client_static) == _S_C_PUB
    server.mix_into_key(X25519.scalar_mult(_E_S, _S_C_PUB))
    assert server.decrypt(enc_payload) == _PAYLOAD


def test_socket_matches_ts_vectors() -> None:
    section = _VECTORS["socket"]
    socket = WaNoiseSocket(bytes([0x11]) * 32, bytes([0x22]) * 32)
    enc_1 = socket.encrypt(bytes([1, 2, 3]))
    enc_2 = socket.encrypt(bytes([4, 5, 6, 7]))
    assert bytes_to_hex(enc_1) == section["enc_1"]
    assert bytes_to_hex(enc_2) == section["enc_2"]
    peer = WaNoiseSocket(bytes([0x22]) * 32, bytes([0x11]) * 32)
    assert peer.decrypt(hex_to_bytes(section["enc_1"])) == bytes([1, 2, 3])
    assert peer.decrypt(hex_to_bytes(section["enc_2"])) == bytes([4, 5, 6, 7])
