"""JID helpers (mirrors the needed parts of ``src/protocol/jid.ts``)."""

from __future__ import annotations

import re

_INT_PREFIX_RE = re.compile(r"\s*[+-]?\d+")
_MAX_SAFE_INTEGER = 2**53 - 1


def _parse_int_prefix(text: str) -> int | None:
    match = _INT_PREFIX_RE.match(text)
    return int(match.group(0)) if match else None


def get_login_identity(me_jid: str) -> dict[str, int]:
    """Split ``user[:device]@server`` into a numeric username and device id."""
    at_index = me_jid.find("@")
    if at_index == -1:
        raise ValueError(f"invalid JID (missing @): {me_jid}")
    colon_index = me_jid.find(":")
    dot_index = me_jid.find(".")
    has_colon = colon_index != -1 and colon_index < at_index
    dot_before_at = dot_index != -1 and dot_index < at_index
    dot_before_colon = colon_index == -1 or dot_index < colon_index
    has_dot = dot_before_at and dot_before_colon
    if has_dot:
        user_end_index = dot_index
    elif has_colon:
        user_end_index = colon_index
    else:
        user_end_index = at_index
    username = _parse_int_prefix(me_jid[:user_end_index])
    device = _parse_int_prefix(me_jid[colon_index + 1 : at_index]) if has_colon else 0
    if username is None or abs(username) > _MAX_SAFE_INTEGER or username <= 0:
        raise ValueError(f"invalid numeric username from {me_jid}")
    if device is None or abs(device) > _MAX_SAFE_INTEGER or device < 0:
        raise ValueError(f"invalid device from {me_jid}")
    return {"username": username, "device": device}
