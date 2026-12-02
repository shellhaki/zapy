"""WAP tag bytes, alphabets, and token lookup tables.

Single-byte tokens map to their code (1-based); dictionary tokens map to
``MERGED_TOKEN_DICTIONARY_FLAG | (dict << 8) | token``. Built dictionary
last-to-first, then single-byte, so single-byte entries win on overlap —
exactly like the TS ``MERGED_TOKEN_MAP``.
"""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._transport.binary import tokens as _tokens

LIST_EMPTY: int = 0
STREAM_END: int = 2
DICTIONARY_0: int = 236
DICTIONARY_1: int = 237
DICTIONARY_2: int = 238
DICTIONARY_3: int = 239
JID_INTEROP: int = 245
JID_FB: int = 246
JID_U: int = 247
LIST_8: int = 248
LIST_16: int = 249
JID_PAIR: int = 250
HEX_8: int = 251
BINARY_8: int = 252
BINARY_20: int = 253
BINARY_32: int = 254
NIBBLE_8: int = 255

JID_U_DOMAIN_TYPE_PN: int = 0x00
JID_U_DOMAIN_TYPE_LID: int = 0x01
JID_U_DOMAIN_TYPE_HOSTED: int = 0x80
JID_U_DOMAIN_TYPE_HOSTED_LID: int = 0x81
JID_U_DOMAIN_TYPE_HOSTED_MASK: int = 0x80
JID_U_DOMAIN_TYPE_LID_MASK: int = 0x01

NIBBLE_ALPHABET: tuple[str, ...] = (
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "-", ".",
    "\ufffd", "\ufffd", "\ufffd", "\ufffd",
)
HEX_ALPHABET: tuple[str, ...] = (
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
    "A", "B", "C", "D", "E", "F",
)

SINGLE_BYTE_TOKEN_MAP: dict[str, int] = {
    token: index + 1 for index, token in enumerate(_tokens.SINGLE_BYTE_TOKENS)
}

DICTIONARY_TOKEN_MAPS: tuple[dict[str, int], ...] = tuple(
    {token: index for index, token in enumerate(table)}
    for table in _tokens.DICTIONARIES
)

MERGED_TOKEN_DICTIONARY_FLAG: int = 0x10000

MERGED_TOKEN_MAP: dict[str, int] = {}
for _dict_index in range(len(DICTIONARY_TOKEN_MAPS) - 1, -1, -1):
    for _value, _token in DICTIONARY_TOKEN_MAPS[_dict_index].items():
        MERGED_TOKEN_MAP[_value] = (
            MERGED_TOKEN_DICTIONARY_FLAG | (_dict_index << 8) | _token
        )
for _value, _token in SINGLE_BYTE_TOKEN_MAP.items():
    MERGED_TOKEN_MAP[_value] = _token
del _dict_index, _value, _token

KNOWN_JID_SERVERS: tuple[str, ...] = (
    _defaults.HOST_DOMAIN,
    _defaults.LID_SERVER,
    _defaults.GROUP_SERVER,
    _defaults.NEWSLETTER_SERVER,
    _defaults.BROADCAST_SERVER,
    _defaults.HOSTED_LID_SERVER,
    _defaults.HOSTED_SERVER,
    _defaults.BOT_SERVER,
    _defaults.MSGR_SERVER,
    _defaults.INTEROP_SERVER,
)
