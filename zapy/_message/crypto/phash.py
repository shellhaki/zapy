"""Participant-hash helper (mirrors ``src/message/crypto/phash.ts``)."""

from __future__ import annotations

from collections.abc import Sequence

from zapy._crypto import sha256
from zapy._protocol import defaults as _defaults
from zapy._util.bytes import bytes_to_base64

PHASH_DIGEST_PREFIX = 6

_CHAR_DOT = 0x2E
_CHAR_ZERO = 0x30
_CHAR_AT = 0x40
_CHAR_C = 0x63
_CHAR_U = 0x75
_CHAR_S = 0x73

_MAX_SAFE_INTEGER = 2**53 - 1


def compute_phash_v2(participants: Sequence[str]) -> str:
    """Compute the v2 participant hash attached to group fanouts.

    Every participant is canonicalized to ``<user>.0:<device>@<server>``, the
    set is sorted bytewise and hashed as a single SHA-256 stream. Returns the
    ``2:<base64>`` marker, or ``'2:'`` when the list is empty.

    # DEVIATION: the TS keeps retained scratch buffers between calls as a
    memory/speed optimization. ``zapy`` allocates per call instead; the
    outputs are identical and there is no participant ceiling either way.
    """
    if len(participants) == 0:
        return "2:"
    canonical = sorted(_canonical_jid_bytes(jid) for jid in participants)
    digest = sha256(canonical)
    return "2:" + bytes_to_base64(digest[:PHASH_DIGEST_PREFIX])


def _canonical_jid_bytes(jid: str) -> bytes:
    """Rewrite one JID to its ``<user>.0:<device>@<server>`` canonical form."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        return _ascii_bytes(jid)
    colon_index = jid.find(":")
    user_end = colon_index if 0 <= colon_index < at_index else at_index
    has_zero_agent = (
        user_end >= 2
        and ord(jid[user_end - 2]) == _CHAR_DOT
        and ord(jid[user_end - 1]) == _CHAR_ZERO
    )
    base_user_end = user_end - 2 if has_zero_agent else user_end

    out = bytearray()
    out += _ascii_bytes(jid[:base_user_end])
    out += b".0:"

    device = 0
    if 0 <= colon_index < at_index:
        for i in range(colon_index + 1, at_index):
            digit = ord(jid[i]) - _CHAR_ZERO
            if digit < 0 or digit > 9:
                device = 0
                break
            device = device * 10 + digit
            if device > _MAX_SAFE_INTEGER:
                device = 0
                break
    out += str(device).encode("ascii")
    out += b"@"

    server = jid[at_index + 1 :]
    if server == "c.us":
        out += _defaults.HOST_DOMAIN.encode("ascii")
    else:
        out += _ascii_bytes(server)
    return bytes(out)


def _ascii_bytes(text: str) -> bytes:
    """Encode ``text`` bytewise like the TS ``writeAscii`` helper.

    JIDs are ASCII in practice; code units above 0xFF wrap modulo 256 exactly
    like a ``Uint8Array`` store.
    """
    return bytes(ord(char) & 0xFF for char in text)
