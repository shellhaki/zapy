"""JID helpers (mirrors the needed parts of ``src/protocol/jid.ts``)."""

from __future__ import annotations

import re

from zapy._protocol import defaults as _defaults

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


def parse_phone_jid(phone_number: str) -> str:
    """Normalize a phone number to its ``<digits>@s.whatsapp.net`` JID."""
    digits = "".join(char for char in phone_number if "0" <= char <= "9")
    if not digits:
        raise ValueError("phone number is empty after normalization")
    return f"{digits}@{_defaults.HOST_DOMAIN}"


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    for index in range(at_index):
        if jid[index] == "@":
            return False
    return True


def is_lid_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@lid` server."""
    return _is_jid_type(jid, _defaults.LID_SERVER)


def is_user_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@s.whatsapp.net` server."""
    return _is_jid_type(jid, _defaults.HOST_DOMAIN)


def is_bot_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@bot` server."""
    return _is_jid_type(jid, _defaults.BOT_SERVER)


def is_group_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@g.us` server."""
    return _is_jid_type(jid, _defaults.GROUP_SERVER)


def is_broadcast_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@broadcast` server."""
    return _is_jid_type(jid, _defaults.BROADCAST_SERVER)


def is_status_broadcast_jid(jid: str) -> bool:
    """Whether ``jid`` is the special `status@broadcast` JID."""
    return jid == _defaults.STATUS_BROADCAST_JID


def is_newsletter_jid(jid: str) -> bool:
    """Whether ``jid`` lives on the `@newsletter` server."""
    return _is_jid_type(jid, _defaults.NEWSLETTER_SERVER)


def is_group_or_broadcast_jid(jid: str) -> bool:
    """Whether ``jid`` is any group or broadcast JID."""
    return is_group_jid(jid) or is_broadcast_jid(jid)


def _parse_signal_address(jid: str) -> tuple[str, str, int]:
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return jid[:at_index], server, 0
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        digit = ord(char) - 48
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > _MAX_SAFE_INTEGER:
            raise ValueError(f"invalid jid device: {jid}")
    return jid[:colon_index], server, device


def parse_signal_address_from_jid(jid: str) -> tuple[str, str, int]:
    """Split a JID into a ``(user, server, device)`` triple (device 0 if bare)."""
    return _parse_signal_address(jid)


def split_jid(jid: str) -> tuple[str, str]:
    """Split a JID into ``(user, server)`` parts, throwing on malformed input."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return jid[:at_index], jid[at_index + 1 :]


def normalize_recipient_jid(to: str) -> str:
    """Normalize a user-supplied recipient (phone, group id, or full JID)."""
    text = to.strip()
    if not text:
        raise ValueError("recipient cannot be empty")
    has_dash = False
    for char in text:
        if char == "@":
            return text
        if char == "-":
            has_dash = True
    digits = "".join(char for char in text if "0" <= char <= "9")
    if has_dash:
        return f"{text}@{_defaults.GROUP_SERVER}"
    if not digits:
        raise ValueError(f"invalid recipient: {to}")
    return f"{digits}@{_defaults.HOST_DOMAIN}"


def canonicalize_signal_server(server: str, host_domain: str | None = None) -> str:
    """Map hosted-account servers back to their canonical Signal server."""
    host = host_domain if host_domain is not None else _defaults.HOST_DOMAIN
    if server == _defaults.HOSTED_SERVER:
        return host
    if server == _defaults.HOSTED_LID_SERVER:
        return _defaults.LID_SERVER
    return server


def canonicalize_signal_jid(jid: str, host_domain: str | None = None) -> str:
    """Rewrite a JID with its server canonicalized for Signal session lookup."""
    user, server, device = _parse_signal_address(jid)
    canonical = canonicalize_signal_server(server, host_domain)
    if device == 0:
        return f"{user}@{canonical}"
    return f"{user}:{device}@{canonical}"


def _is_hosted_server_at(jid: str, start: int) -> bool:
    length = len(jid) - start
    if length == len(_defaults.HOSTED_SERVER):
        return jid.startswith(_defaults.HOSTED_SERVER, start)
    if length == len(_defaults.HOSTED_LID_SERVER):
        return jid.startswith(_defaults.HOSTED_LID_SERVER, start)
    return False


def to_user_jid(
    jid: str,
    *,
    canonicalize: bool = False,
    host_domain: str | None = None,
) -> str:
    """Strip the `:device` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if at_index >= 1 and at_index < len(jid) - 1:
        colon_index = jid.find(":")
        if (colon_index == -1 or colon_index > at_index) and (
            not canonicalize or not _is_hosted_server_at(jid, at_index + 1)
        ):
            return jid
    user, server, _ = _parse_signal_address(jid)
    base = server or _defaults.HOST_DOMAIN
    resolved = canonicalize_signal_server(base, host_domain) if canonicalize else base
    if resolved == base and len(jid) == len(user) + 1 + len(resolved):
        return jid
    return f"{user}@{resolved}"


def normalize_device_jid(jid: str) -> str:
    """Return the JID in full device form (drops `:0`, keeps other devices)."""
    user, server, device = _parse_signal_address(jid)
    resolved = server or _defaults.HOST_DOMAIN
    if device == 0:
        return f"{user}@{resolved}"
    return f"{user}:{device}@{resolved}"


def is_hosted_device_jid(jid: str) -> bool:
    """Whether ``jid`` is a hosted-companion device JID."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        return False
    if _is_hosted_server_at(jid, at_index + 1):
        return True
    colon_index = jid.find(":")
    if colon_index < 0 or colon_index >= at_index - 1:
        return False
    device_id = 0
    for char in jid[colon_index + 1 : at_index]:
        digit = ord(char) - 48
        if digit < 0 or digit > 9:
            return False
        device_id = device_id * 10 + digit
        if device_id > _MAX_SAFE_INTEGER:
            return False
    return device_id == _defaults.HOSTED_DEVICE_ID


def parse_jid_full(jid: str) -> tuple[tuple[str, str, int], str, str]:
    """Split a JID into ``((user, server, device), user_jid, normalized_jid)``."""
    address = _parse_signal_address(jid)
    user, server, device = address
    user_jid = f"{user}@{server}"
    normalized = user_jid if device == 0 else f"{user}:{device}@{server}"
    return address, user_jid, normalized
