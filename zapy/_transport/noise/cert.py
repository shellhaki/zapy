"""Noise certificate chain verification against the production root CA."""

from __future__ import annotations

from dataclasses import dataclass

from google.protobuf.message import DecodeError

from zapy._crypto import xeddsa_verify
from zapy._proto import WAProto_pb2
from zapy._transport.noise import constants as _c
from zapy._util.bytes import hex_to_bytes
from zapy._util.bytes import uint8_equal


@dataclass(frozen=True, slots=True)
class WaNoiseRootCa:
    """A Noise root CA: 32-byte raw X25519 public key plus its serial."""

    public_key: bytes
    serial: int = 0


PRODUCTION_ROOT_CA = WaNoiseRootCa(
    public_key=hex_to_bytes(_c.ROOT_CA_PUBLIC_KEY_HEX),
    serial=_c.ROOT_CA_SERIAL,
)


@dataclass(frozen=True, slots=True)
class _ParsedCertificate:
    serial: int
    issuer_serial: int
    key: bytes
    details: bytes
    signature: bytes


def _parse_certificate(
    certificate: WAProto_pb2.CertChain.NoiseCertificate,
) -> _ParsedCertificate:
    details_raw = bytes(certificate.details)
    signature = bytes(certificate.signature)
    if len(signature) != 64:
        raise ValueError("invalid certificate signature size")
    details = WAProto_pb2.CertChain.NoiseCertificate.Details.FromString(details_raw)
    return _ParsedCertificate(
        serial=details.serial,
        issuer_serial=details.issuerSerial,
        key=bytes(details.key),
        details=details_raw,
        signature=signature,
    )


def verify_noise_certificate_chain(
    certificate_chain: bytes | bytearray,
    server_static: bytes | bytearray,
    root_ca: WaNoiseRootCa | None = None,
) -> None:
    """Validate a certificate chain and confirm the leaf binds ``server_static``.

    Throws on structural mismatch, bad signature, or unexpected issuer serial.
    """
    root = root_ca if root_ca is not None else PRODUCTION_ROOT_CA
    try:
        chain = WAProto_pb2.CertChain.FromString(bytes(certificate_chain))
    except DecodeError as error:
        raise ValueError(f"noise certificate chain decode failed: {error}") from error
    if not chain.HasField("leaf") or not chain.HasField("intermediate"):
        raise ValueError("noise certificate chain is missing leaf/intermediate")

    intermediate = _parse_certificate(chain.intermediate)
    if intermediate.issuer_serial != root.serial:
        raise ValueError("intermediate certificate issuer mismatch")
    if not xeddsa_verify(root.public_key, intermediate.details, intermediate.signature):
        raise ValueError("intermediate certificate signature is invalid")

    leaf = _parse_certificate(chain.leaf)
    if leaf.issuer_serial != intermediate.serial:
        raise ValueError("leaf certificate issuer mismatch")
    if not xeddsa_verify(intermediate.key, leaf.details, leaf.signature):
        raise ValueError("leaf certificate signature is invalid")
    if not uint8_equal(leaf.key, bytes(server_static)):
        raise ValueError("leaf certificate key mismatch with server static key")
