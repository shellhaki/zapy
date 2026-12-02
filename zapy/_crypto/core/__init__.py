"""Core crypto barrel (mirrors ``src/crypto/core/index.ts``)."""

from zapy._crypto.core.hkdf import hkdf, hkdf_split
from zapy._crypto.core.keys import (
    prepend_version,
    read_versioned_content,
    to_raw_pub_key,
    to_serialized_pub_key,
)
from zapy._crypto.core.nonce import write_nonce_counter
from zapy._crypto.core.primitives import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    aes_cbc_encrypt_with_trailer,
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    hmac_sha256_sign,
    hmac_sha512_sign,
    md5_bytes,
    pbkdf2_sha256,
    sha1,
    sha256,
    sha512,
)
from zapy._crypto.core.random import random_bytes, random_fill, random_int
from zapy._crypto.core.xeddsa import xeddsa_sign, xeddsa_verify
from zapy._crypto.curves.ed25519 import Ed25519
from zapy._crypto.curves.x25519 import X25519

__all__ = [
    "Ed25519",
    "X25519",
    "aes_cbc_decrypt",
    "aes_cbc_encrypt",
    "aes_cbc_encrypt_with_trailer",
    "aes_ctr_decrypt",
    "aes_ctr_encrypt",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt",
    "hkdf",
    "hkdf_split",
    "hmac_sha256_sign",
    "hmac_sha512_sign",
    "md5_bytes",
    "pbkdf2_sha256",
    "prepend_version",
    "random_bytes",
    "random_fill",
    "random_int",
    "read_versioned_content",
    "sha1",
    "write_nonce_counter",
    "sha256",
    "sha512",
    "to_raw_pub_key",
    "to_serialized_pub_key",
    "write_nonce_counter",
    "xeddsa_sign",
    "xeddsa_verify",
]
