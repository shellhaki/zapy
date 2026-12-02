"""Own/peer profile coordinator (mirrors ``WaProfileCoordinator``).

Coordinates own/peer profile queries and mutations: picture, status, text
status, username, disappearing mode, and LID lookup.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._infra.log import Logger
from zapy._message.messaging import to_user_jid as _to_user_jid
from zapy._protocol import defaults as _defaults
from zapy._protocol.jid import parse_phone_jid
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.builders.profile import (
    BuildUsernameLookupContactNodeInput,
    build_delete_profile_picture_iq,
    build_get_disappearing_mode_usync_query_node,
    build_get_profile_picture_iq,
    build_get_status_usync_query_nodes,
    build_get_text_status_usync_query_node,
    build_get_username_usync_query_node,
    build_set_disappearing_mode_iq,
    build_set_profile_picture_iq,
    build_set_status_iq,
    build_username_lookup_contact_node,
    build_username_lookup_usync_query_nodes,
)
from zapy._transport.node.builders.usync import (
    BuildUsyncIqInput,
    BuildUsyncUserNodeInput,
    build_usync_iq,
    iterate_usync_users,
    log_usync_protocol_errors,
    parse_usync_result_envelope,
)
from zapy._transport.node.helpers import find_node_child, get_node_text_content
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

# TEMPORARY (sibling protocol layer not yet ported): verbatim ports of the
# used parts of ``src/protocol/username.ts``. They move to
# ``zapy._protocol.username`` once that lands; the call sites already match
# the canonical shapes.
WA_USERNAME_LIMITS: dict[str, int] = {
    "MIN_LENGTH": 3,
    "MAX_LENGTH": 35,
    "KEY_LENGTH": 4,
}

_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".com",
    ".org",
    ".net",
    ".int",
    ".edu",
    ".gov",
    ".mil",
    ".arpa",
    ".html",
    ".htm",
    ".txt",
    ".xml",
)

_RESERVED_WORDS: tuple[str, ...] = ("whatsapp", "instagram", "facebook", "oculus")


def _is_letter_code(code: int) -> bool:
    return (65 <= code <= 90) or (97 <= code <= 122)


def _is_allowed_code(code: int) -> bool:
    return _is_letter_code(code) or (48 <= code <= 57) or code == 95 or code == 46


def _validate_username_locally(username: str) -> tuple[bool, str | None]:
    """Return ``(True, None)`` or ``(False, error_type)`` in WA Web's own rule order."""
    for index in range(len(username)):
        if not _is_allowed_code(ord(username[index])):
            return False, "INVALID_CHARACTER"
    if len(username) < WA_USERNAME_LIMITS["MIN_LENGTH"]:
        return False, "INVALID_LENGTH"
    if len(username) > WA_USERNAME_LIMITS["MAX_LENGTH"]:
        return False, "INVALID_LENGTH"
    if not any(_is_letter_code(ord(char)) for char in username):
        return False, "INVALID_NO_LETTERS"
    if username.startswith(".") or username.endswith(".") or ".." in username:
        return False, "INVALID_PERIODS"
    lowered = username.lower()
    if lowered.startswith("www."):
        return False, "INVALID_WWW_PREFIX"
    for suffix in _DOMAIN_SUFFIXES:
        if lowered.endswith(suffix):
            return False, "INVALID_DOMAIN_SUFFIX"
    for word in _RESERVED_WORDS:
        if word in lowered:
            return False, "INVALID_WORD"
    return True, None


def _is_username_key(key: str) -> bool:
    """Whether ``key`` is the 4-digit numeric username recovery key."""
    if len(key) != WA_USERNAME_LIMITS["KEY_LENGTH"]:
        return False
    return all(48 <= ord(char) <= 57 for char in key)


def _normalize_username(username: str) -> str:
    """Strip the display-only ``@`` prefix."""
    return username[1:] if username[:1] == "@" else username


def _split_username_handle(value: str) -> tuple[str, str | None]:
    """Split ``@user``, ``user`` or ``@user:1234`` into handle plus key."""
    without_prefix = _normalize_username(value.strip())
    colon_index = without_prefix.find(":")
    if colon_index == -1:
        return without_prefix, None
    return without_prefix[:colon_index], without_prefix[colon_index + 1 :]


def _parse_optional_signed_int(value: str | None) -> int | None:
    """Parse an optional signed all-digit string; anything else is ``None``."""
    if not value:
        return None
    if not re.fullmatch(r"-?[0-9]+", value):
        return None
    parsed = int(value, 10)
    if abs(parsed) > 2**53 - 1:
        return None
    return parsed


def _try_as_string(value: Any) -> str | None:
    """Lenient string coercion for external JSON payloads; else ``None``."""
    return value if isinstance(value, str) and len(value) > 0 else None


def _try_as_number(value: Any) -> float | None:
    """Lenient number coercion for external JSON payloads; else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            return None
        try:
            return int(normalized)
        except ValueError:
            pass
        try:
            parsed = float(normalized)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None
    return None


def _try_as_record(value: Any) -> dict[str, Any] | None:
    """Lenient record coercion for external JSON payloads; else ``None``."""
    return value if isinstance(value, dict) else None


# TEMPORARY (sibling transport layer not yet ported): minimal verbatim port
# of ``dispatchMexQuery``/``runMexQuery`` from
# ``src/transport/node/mex/client.ts`` covering the JSON response path every
# profile operation uses. The argo binary path belongs to the mex worker;
# encountering it raises instead of misdecoding.
_MEX_DEFAULT_TIMEOUT_MS = 32_000


class WaMexQuerySocket(Protocol):
    """Structural mex socket (mirrors ``WaMexQuerySocket``)."""

    async def query(self, node: BinaryNode, timeout_ms: int) -> BinaryNode: ...


async def _run_mex_query(
    socket: WaMexQuerySocket,
    op_name: str,
    doc_id: str,
    variables: dict[str, Any],
) -> Any | None:
    """Run one mex operation and return its ``data`` payload (or ``None``)."""
    body = json.dumps(
        {"queryId": doc_id, "variables": variables}, separators=(",", ":")
    )
    node = BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": _defaults.HOST_DOMAIN,
            "type": WA_IQ_TYPES["GET"],
            "xmlns": WA_XMLNS["MEX"],
        },
        content=[BinaryNode(tag="query", attrs={"query_id": doc_id}, content=body)],
    )
    response = await socket.query(node, _MEX_DEFAULT_TIMEOUT_MS)
    assert_iq_result(response, f"mex/{op_name}")
    result = find_node_child(response, "result")
    if result is None:
        raise ValueError(f"mex/{op_name} response missing <result>")
    if result.attrs.get("format", "json") != "json":
        raise NotImplementedError(
            "zapy._client.coordinators.profile: mex argo payloads are not "
            "ported yet, see PORTING_STATUS.md"
        )
    raw = result.content
    if isinstance(raw, list) or raw is None:
        raise ValueError(f"mex/{op_name} response missing <result>")
    payload: Any = json.loads(
        raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    )
    if not isinstance(payload, dict):
        return None
    errors = payload.get("errors")
    if isinstance(errors, list) and len(errors) > 0:
        parts: list[str] = []
        for entry in errors:
            if not isinstance(entry, dict):
                parts.append("?: ? @")
                continue
            extensions = entry.get("extensions")
            code = (
                extensions.get("error_code") if isinstance(extensions, dict) else None
            )
            path = entry.get("path")
            path_text = (
                ".".join(str(part) for part in path) if isinstance(path, list) else ""
            )
            parts.append(
                f"{code if code is not None else '?'}: "
                f"{entry.get('message') or '?'} @{path_text}"
            )
        raise ValueError(f"mex/{op_name} errors: {'; '.join(parts)}")
    data = payload.get("data")
    return data


def _is_mex_not_found_error(error: Exception) -> bool:
    return re.search(r"errors?:\s*404", str(error)) is not None


# Persist IDs vendored from ``spec/mex`` (``WA_MEX_PERSIST_IDS``); doc and
# client-doc IDs are identical for every operation used here.
_MEX_PERSIST_IDS: dict[str, str] = {
    "GetUsername": "25347099718279209",
    "SetUsername": "25757341163897635",
    "UpdateTextStatus": "9152604461510864",
    "UsernameAvailability": "26122779627399568",
    "SetUsernameKey": "9749436995157074",
}


@dataclass(frozen=True, slots=True)
class WaProfilePictureResult:
    """Profile-picture envelope (URL plus direct path and id)."""

    url: str | None = None
    direct_path: str | None = None
    id: str | None = None
    type: str | None = None


@dataclass(frozen=True, slots=True)
class WaProfileStatusResult:
    """Legacy ``About`` status for one JID."""

    status: str | None = None


@dataclass(frozen=True, slots=True)
class WaProfileInfo:
    """Batched picture id plus status for one JID."""

    jid: str = ""
    picture_id: int | None = None
    status: str | None = None


@dataclass(frozen=True, slots=True)
class WaDisappearingModeResult:
    """Disappearing-mode duration and timestamp for one JID."""

    duration: int = 0
    timestamp: int = 0
    ephemerality_disabled: bool = False


@dataclass(frozen=True, slots=True)
class WaTextStatusResult:
    """Modern text status (emoji plus text) for one JID."""

    jid: str = ""
    text: str | None = None
    emoji: str | None = None
    ephemeral_duration_sec: int | None = None
    last_update_time: int | None = None


@dataclass(frozen=True, slots=True)
class WaSetTextStatusInput:
    """New text status; ``text=None`` (or ``''``) clears the status."""

    text: str | None = None
    emoji: str | None = None
    ephemeral_duration_sec: int | None = None


@dataclass(frozen=True, slots=True)
class WaUsernameResult:
    """Username handle for one JID (``None`` when unset)."""

    jid: str = ""
    username: str | None = None


@dataclass(frozen=True, slots=True)
class WaOwnUsernameResult:
    """Current account's username record."""

    username: str | None = None
    state: str | None = None
    pin: str | None = None


@dataclass(frozen=True, slots=True)
class WaSetUsernameInput:
    """Username to reserve/set on the current account."""

    username: str = ""
    reserved: bool = False
    session_id: str = ""
    source: str = "USER_INPUT"


@dataclass(frozen=True, slots=True)
class WaUsernameAvailabilityResult:
    """Whether a username is available plus server suggestions."""

    available: bool = False
    suggestions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaUsernameLookupFound:
    """A username handle that resolved to an account LID."""

    status: str = "found"
    jid: str = ""
    username: str | None = None
    is_business: bool = False
    pn_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaUsernameLookupKeyRequired:
    """The server withheld the JID; repeat the call with ``username_key``."""

    status: str = "key-required"
    username: str | None = None


@dataclass(frozen=True, slots=True)
class WaUsernameLookupNotFound:
    """The handle did not resolve."""

    status: str = "not-found"


WaUsernameLookupResult = (
    WaUsernameLookupFound | WaUsernameLookupKeyRequired | WaUsernameLookupNotFound
)


@dataclass(frozen=True, slots=True)
class WaResolveUsernameInput:
    """A ``@handle`` (or bare handle), with optional lookup ``username_key``."""

    username: str = ""
    username_key: str | None = None


class WaProfileMutations(Protocol):
    """App-state mutation surface used for the push-name write."""

    async def set(self, input: Mapping[str, Any]) -> Any: ...


@dataclass(frozen=True, slots=True)
class WaProfileCoordinatorOptions:
    """Dependencies for :func:`create_profile_coordinator`."""

    query_with_context: Callable[..., Awaitable[BinaryNode]]
    generate_sid: Callable[[], Awaitable[str]]
    mex_socket: WaMexQuerySocket
    query_lids_by_phone_jids: Callable[[list[str]], Awaitable[Any]]
    mutations: WaProfileMutations
    apply_own_push_name: Callable[[str], Awaitable[None]]
    resolve_privacy_token_node: Callable[[str], Awaitable[BinaryNode | None]]
    logger: Logger


class WaProfileCoordinator(Protocol):
    """Own/peer profile queries and mutations (mirrors ``WaProfileCoordinator``)."""

    async def get_profile_picture(
        self,
        jid: str,
        type: str = "preview",
        existing_id: str | None = None,
    ) -> WaProfilePictureResult: ...
    async def set_profile_picture(
        self, image_bytes: bytes | bytearray, target_jid: str | None = None
    ) -> str | None: ...
    async def delete_profile_picture(self, target_jid: str | None = None) -> None: ...
    async def get_status(self, jid: str) -> WaProfileStatusResult: ...
    async def set_status(self, text: str) -> None: ...
    async def set_push_name(self, name: str) -> None: ...
    async def get_profiles(self, jids: list[str]) -> list[WaProfileInfo]: ...
    async def get_disappearing_mode(
        self, jids: list[str]
    ) -> list[WaDisappearingModeResult]: ...
    async def set_disappearing_mode(self, duration_seconds: int) -> None: ...
    async def get_text_statuses(self, jids: list[str]) -> list[WaTextStatusResult]: ...
    async def set_text_status(self, input: WaSetTextStatusInput) -> None: ...
    async def get_usernames(self, jids: list[str]) -> list[WaUsernameResult]: ...
    async def resolve_username(
        self, input: WaResolveUsernameInput
    ) -> WaUsernameLookupResult: ...
    async def get_own_username(self) -> WaOwnUsernameResult: ...
    async def set_username(self, input: WaSetUsernameInput) -> bool: ...
    async def delete_username(self) -> bool: ...
    async def get_about_status(self, jid: str) -> str | None: ...
    async def check_username_availability(
        self, username: str
    ) -> WaUsernameAvailabilityResult: ...
    async def set_username_key(self, pin: str) -> bool: ...
    async def get_lids_by_phone_numbers(self, phone_numbers: list[str]) -> Any: ...


def _parse_profile_picture(result: BinaryNode) -> WaProfilePictureResult:
    picture = find_node_child(result, WA_NODE_TAGS["PICTURE"])
    if picture is None:
        return WaProfilePictureResult()
    return WaProfilePictureResult(
        url=picture.attrs.get("url"),
        direct_path=picture.attrs.get("direct_path"),
        id=picture.attrs.get("id"),
        type=picture.attrs.get("type"),
    )


def _parse_set_picture_result(result: BinaryNode) -> str | None:
    picture = find_node_child(result, WA_NODE_TAGS["PICTURE"])
    return picture.attrs.get("id") if picture is not None else None


def _parse_usync_profiles(result: BinaryNode) -> list[WaProfileInfo]:
    users = iterate_usync_users(result) or []
    profiles: list[WaProfileInfo] = []
    for user in users:
        jid = user.attrs.get("jid")
        if not jid:
            continue
        picture_id: int | None = None
        status: str | None = None
        has_status = False
        if isinstance(user.content, list):
            for child in user.content:
                if child.tag == WA_NODE_TAGS["PICTURE"]:
                    parsed = parse_optional_int(child.attrs.get("id"))
                    if parsed is not None:
                        picture_id = parsed
                elif child.tag == WA_NODE_TAGS["STATUS"]:
                    has_status = True
                    if parse_optional_int(child.attrs.get("code")) == 401:
                        status = ""
                    else:
                        status = get_node_text_content(child) or None
        profiles.append(
            WaProfileInfo(
                jid=jid,
                picture_id=picture_id,
                status=status if has_status else None,
            )
        )
    return profiles


def _parse_usync_disappearing_modes(
    result: BinaryNode,
) -> list[WaDisappearingModeResult]:
    users = iterate_usync_users(result) or []
    results: list[WaDisappearingModeResult] = []
    for user in users:
        if not isinstance(user.content, list):
            continue
        for child in user.content:
            if child.tag != WA_NODE_TAGS["DISAPPEARING_MODE"]:
                continue
            if find_node_child(child, WA_NODE_TAGS["ERROR"]) is not None:
                continue
            results.append(
                WaDisappearingModeResult(
                    duration=parse_optional_int(child.attrs.get("duration")) or 0,
                    timestamp=parse_optional_int(child.attrs.get("t")) or 0,
                    ephemerality_disabled=child.attrs.get("ephemerality_disabled")
                    == "true",
                )
            )
    return results


def _parse_usync_text_statuses(result: BinaryNode) -> list[WaTextStatusResult]:
    users = iterate_usync_users(result) or []
    results: list[WaTextStatusResult] = []
    for user in users:
        jid = user.attrs.get("jid")
        if not jid:
            continue
        entry = WaTextStatusResult(jid=jid)
        if isinstance(user.content, list):
            text_status = find_node_child(user, WA_NODE_TAGS["TEXT_STATUS"])
            if text_status is not None and (
                not isinstance(text_status.content, list)
                or find_node_child(text_status, WA_NODE_TAGS["ERROR"]) is None
            ):
                emoji_node = find_node_child(text_status, "emoji")
                entry = WaTextStatusResult(
                    jid=jid,
                    text=text_status.attrs.get("text"),
                    emoji=emoji_node.attrs.get("content")
                    if emoji_node is not None
                    else None,
                    ephemeral_duration_sec=_parse_optional_signed_int(
                        text_status.attrs.get("ephemeral_duration_sec")
                    ),
                    last_update_time=parse_optional_int(
                        text_status.attrs.get("last_update_time")
                    ),
                )
        results.append(entry)
    return results


def _parse_usync_usernames(result: BinaryNode) -> list[WaUsernameResult]:
    users = iterate_usync_users(result) or []
    results: list[WaUsernameResult] = []
    for user in users:
        jid = user.attrs.get("jid")
        if not jid:
            continue
        username_node = (
            find_node_child(user, WA_NODE_TAGS["USERNAME"])
            if isinstance(user.content, list)
            else None
        )
        has_error = username_node is not None and (
            isinstance(username_node.content, list)
            and find_node_child(username_node, WA_NODE_TAGS["ERROR"]) is not None
        )
        raw: str | None = None
        if username_node is not None and not has_error:
            raw = get_node_text_content(username_node) or None
        results.append(
            WaUsernameResult(
                jid=jid,
                username=_normalize_username(raw) if raw is not None else None,
            )
        )
    return results


def _assert_valid_username(username: str) -> None:
    valid, error_type = _validate_username_locally(username)
    if not valid:
        raise ValueError(f"invalid username: {error_type}")


def _assert_valid_username_key(key: str | None) -> None:
    if key is not None and not _is_username_key(key):
        raise ValueError(
            f"invalid username key: expected {WA_USERNAME_LIMITS['KEY_LENGTH']} digits"
        )


def _parse_username_lookup(result: BinaryNode) -> WaUsernameLookupResult:
    users = iterate_usync_users(result) or []
    if len(users) != 1:
        return WaUsernameLookupNotFound()
    user = users[0]
    contact = (
        find_node_child(user, WA_NODE_TAGS["CONTACT"])
        if isinstance(user.content, list)
        else None
    )
    if contact is not None and (
        isinstance(contact.content, list)
        and find_node_child(contact, WA_NODE_TAGS["ERROR"]) is not None
    ):
        return WaUsernameLookupNotFound()
    raw_username = contact.attrs.get("username") if contact is not None else None
    username = _normalize_username(raw_username) if raw_username is not None else None
    if contact is not None and contact.attrs.get("type") == "out":
        return WaUsernameLookupNotFound()
    jid = user.attrs.get("jid")
    if not jid:
        return WaUsernameLookupKeyRequired(username=username)
    business = (
        find_node_child(user, WA_NODE_TAGS["BUSINESS"])
        if isinstance(user.content, list)
        else None
    )
    is_business = business is not None and not (
        isinstance(business.content, list)
        and find_node_child(business, WA_NODE_TAGS["ERROR"]) is not None
    )
    return WaUsernameLookupFound(
        jid=jid,
        username=username,
        is_business=is_business,
        pn_jid=business.attrs.get("pn_jid") if business is not None else None,
    )


def _parse_own_username_mex_response(data: Any) -> WaOwnUsernameResult:
    record = _try_as_record(data)
    info = _try_as_record((record or {}).get("xwa2_username_get"))
    inner = _try_as_record((info or {}).get("username_info"))
    return WaOwnUsernameResult(
        username=_try_as_string((inner or {}).get("username")),
        state=_try_as_string((inner or {}).get("state")),
        pin=_try_as_string((inner or {}).get("pin")),
    )


def _is_mex_set_username_success(data: Any) -> bool:
    record = _try_as_record(data) or {}
    inner = _try_as_record(record.get("xwa2_username_set")) or {}
    return inner.get("result") == "SUCCESS"


def _parse_username_availability_mex_response(
    data: Any,
) -> WaUsernameAvailabilityResult:
    record = _try_as_record(data) or {}
    check = record.get("xwa2_username_check")
    check_record = _try_as_record(check) or {}
    suggestions_raw = check_record.get("suggestions")
    suggestions = tuple(
        item
        for item in (suggestions_raw if isinstance(suggestions_raw, list) else [])
        if isinstance(item, str)
    )
    return WaUsernameAvailabilityResult(
        available=check_record.get("result") == "SUCCESS",
        suggestions=suggestions,
    )


def _is_mex_username_key_set_success(data: Any) -> bool:
    record = _try_as_record(data) or {}
    pin_set = _try_as_record(record.get("xwa2_username_pin_set")) or {}
    return pin_set.get("result") == "SUCCESS"


def _parse_usync_status(result: BinaryNode) -> WaProfileStatusResult:
    profiles = _parse_usync_profiles(result)
    if len(profiles) == 0:
        return WaProfileStatusResult(status=None)
    return WaProfileStatusResult(status=profiles[0].status)


def _build_text_status_mutation_input(
    input: WaSetTextStatusInput,
) -> dict[str, Any]:
    text = None if input.text in (None, "") else input.text
    emoji = input.emoji
    ephemeral = input.ephemeral_duration_sec or 0
    if text is None and emoji is None and ephemeral != 0:
        ephemeral = 0
    body: dict[str, Any] = {"text": text, "ephemeral_duration_sec": ephemeral}
    if emoji is not None:
        body["emoji"] = {"content": emoji}
    return body


class _ProfileCoordinator:
    """Concrete ``WaProfileCoordinator`` built by :func:`create_profile_coordinator`."""

    def __init__(self, options: WaProfileCoordinatorOptions) -> None:
        self._query_with_context = options.query_with_context
        self._generate_sid = options.generate_sid
        self._mex_socket = options.mex_socket
        self._query_lids_by_phone_jids = options.query_lids_by_phone_jids
        self._mutations = options.mutations
        self._apply_own_push_name = options.apply_own_push_name
        self._resolve_privacy_token_node = options.resolve_privacy_token_node
        self._logger = options.logger

    async def get_profile_picture(
        self,
        jid: str,
        type: str = "preview",
        existing_id: str | None = None,
    ) -> WaProfilePictureResult:
        privacy_token = await self._resolve_privacy_token_node(jid)
        node = build_get_profile_picture_iq(jid, type, existing_id, privacy_token)
        result = await self._query_with_context(
            "profile.getPicture", node, None, {"jid": jid, "type": type}
        )
        assert_iq_result(result, "profile.getPicture")
        return _parse_profile_picture(result)

    async def set_profile_picture(
        self, image_bytes: bytes | bytearray, target_jid: str | None = None
    ) -> str | None:
        node = build_set_profile_picture_iq(image_bytes, target_jid)
        result = await self._query_with_context(
            "profile.setPicture",
            node,
            None,
            {"targetJid": target_jid, "size": len(image_bytes)},
        )
        assert_iq_result(result, "profile.setPicture")
        return _parse_set_picture_result(result)

    async def delete_profile_picture(self, target_jid: str | None = None) -> None:
        node = build_delete_profile_picture_iq(target_jid)
        result = await self._query_with_context(
            "profile.deletePicture", node, None, {"targetJid": target_jid}
        )
        assert_iq_result(result, "profile.deletePicture")

    async def get_status(self, jid: str) -> WaProfileStatusResult:
        sid = await self._generate_sid()
        query_nodes = build_get_status_usync_query_nodes()
        privacy_token = await self._resolve_privacy_token_node(jid)
        user = BuildUsyncUserNodeInput(
            jid=jid,
            content=[privacy_token] if privacy_token is not None else None,
        )
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid, query_protocol_nodes=(query_nodes[1],), users=(user,)
            )
        )
        result = await self._query_with_context(
            "profile.getStatus", node, None, {"jid": jid}
        )
        assert_iq_result(result, "profile.getStatus")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result), self._logger, "profile.getStatus"
        )
        return _parse_usync_status(result)

    async def set_status(self, text: str) -> None:
        node = build_set_status_iq(text)
        result = await self._query_with_context(
            "profile.setStatus", node, None, None, {"useSystemId": True}
        )
        assert_iq_result(result, "profile.setStatus")

    async def set_push_name(self, name: str) -> None:
        await self._apply_own_push_name(name)
        await self._mutations.set({"schema": "SettingPushName", "name": name})

    async def get_profiles(self, jids: list[str]) -> list[WaProfileInfo]:
        if len(jids) == 0:
            return []
        sid = await self._generate_sid()
        query_nodes = build_get_status_usync_query_nodes()
        users: list[BuildUsyncUserNodeInput] = []
        for jid in jids:
            privacy_token = await self._resolve_privacy_token_node(jid)
            users.append(
                BuildUsyncUserNodeInput(
                    jid=jid,
                    content=[privacy_token] if privacy_token is not None else None,
                )
            )
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid,
                query_protocol_nodes=tuple(query_nodes),
                users=tuple(users),
            )
        )
        result = await self._query_with_context(
            "profile.getProfiles", node, None, {"count": len(jids)}
        )
        assert_iq_result(result, "profile.getProfiles")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result), self._logger, "profile.getProfiles"
        )
        return _parse_usync_profiles(result)

    async def get_disappearing_mode(
        self, jids: list[str]
    ) -> list[WaDisappearingModeResult]:
        if len(jids) == 0:
            return []
        sid = await self._generate_sid()
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid,
                query_protocol_nodes=(build_get_disappearing_mode_usync_query_node(),),
                users=tuple(BuildUsyncUserNodeInput(jid=jid) for jid in jids),
            )
        )
        result = await self._query_with_context(
            "profile.getDisappearingMode", node, None, {"count": len(jids)}
        )
        assert_iq_result(result, "profile.getDisappearingMode")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result),
            self._logger,
            "profile.getDisappearingMode",
        )
        return _parse_usync_disappearing_modes(result)

    async def set_disappearing_mode(self, duration_seconds: int) -> None:
        if (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, int)
            or abs(duration_seconds) > 2**53 - 1
            or duration_seconds < 0
        ):
            raise ValueError(f"invalid durationSeconds: {duration_seconds}")
        node = build_set_disappearing_mode_iq(duration_seconds)
        result = await self._query_with_context(
            "profile.setDisappearingMode",
            node,
            None,
            {"durationSeconds": duration_seconds},
        )
        assert_iq_result(result, "profile.setDisappearingMode")

    async def get_text_statuses(self, jids: list[str]) -> list[WaTextStatusResult]:
        if len(jids) == 0:
            return []
        sid = await self._generate_sid()
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid,
                query_protocol_nodes=(build_get_text_status_usync_query_node(),),
                users=tuple(BuildUsyncUserNodeInput(jid=jid) for jid in jids),
            )
        )
        result = await self._query_with_context(
            "profile.getTextStatuses", node, None, {"count": len(jids)}
        )
        assert_iq_result(result, "profile.getTextStatuses")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result),
            self._logger,
            "profile.getTextStatuses",
        )
        return _parse_usync_text_statuses(result)

    async def set_text_status(self, input: WaSetTextStatusInput) -> None:
        await _run_mex_query(
            self._mex_socket,
            "UpdateTextStatus",
            _MEX_PERSIST_IDS["UpdateTextStatus"],
            {"input": _build_text_status_mutation_input(input)},
        )

    async def get_usernames(self, jids: list[str]) -> list[WaUsernameResult]:
        if len(jids) == 0:
            return []
        sid = await self._generate_sid()
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid,
                query_protocol_nodes=(build_get_username_usync_query_node(),),
                users=tuple(BuildUsyncUserNodeInput(jid=jid) for jid in jids),
            )
        )
        result = await self._query_with_context(
            "profile.getUsernames", node, None, {"count": len(jids)}
        )
        assert_iq_result(result, "profile.getUsernames")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result), self._logger, "profile.getUsernames"
        )
        return _parse_usync_usernames(result)

    async def resolve_username(
        self, input: WaResolveUsernameInput
    ) -> WaUsernameLookupResult:
        username, username_key = _split_username_handle(input.username)
        _assert_valid_username(username)
        key = input.username_key if input.username_key is not None else username_key
        _assert_valid_username_key(key)
        sid = await self._generate_sid()
        contact = build_username_lookup_contact_node(
            BuildUsernameLookupContactNodeInput(username=username, username_key=key)
        )
        node = build_usync_iq(
            BuildUsyncIqInput(
                sid=sid,
                query_protocol_nodes=tuple(build_username_lookup_usync_query_nodes()),
                users=(BuildUsyncUserNodeInput(content=[contact]),),
            )
        )
        result = await self._query_with_context(
            "profile.resolveUsername",
            node,
            None,
            {"username": username, "withKey": key is not None},
        )
        assert_iq_result(result, "profile.resolveUsername")
        log_usync_protocol_errors(
            parse_usync_result_envelope(result),
            self._logger,
            "profile.resolveUsername",
        )
        return _parse_username_lookup(result)

    async def get_own_username(self) -> WaOwnUsernameResult:
        try:
            data = await _run_mex_query(
                self._mex_socket, "GetUsername", _MEX_PERSIST_IDS["GetUsername"], {}
            )
        except Exception as error:
            if _is_mex_not_found_error(to_error(error)):
                return WaOwnUsernameResult()
            raise
        return _parse_own_username_mex_response(data)

    async def set_username(self, input: WaSetUsernameInput) -> bool:
        username = _normalize_username(input.username.strip())
        _assert_valid_username(username)
        data = await _run_mex_query(
            self._mex_socket,
            "SetUsername",
            _MEX_PERSIST_IDS["SetUsername"],
            {
                "input": username,
                "reserved": input.reserved,
                "session_id": input.session_id,
                "source": input.source,
            },
        )
        return _is_mex_set_username_success(data)

    async def delete_username(self) -> bool:
        data = await _run_mex_query(
            self._mex_socket, "SetUsername", _MEX_PERSIST_IDS["SetUsername"], {}
        )
        return _is_mex_set_username_success(data)

    async def get_about_status(self, jid: str) -> str | None:
        status = (await self.get_status(_to_user_jid(jid, canonicalize=True))).status
        return status or None

    async def check_username_availability(
        self, username: str
    ) -> WaUsernameAvailabilityResult:
        data = await _run_mex_query(
            self._mex_socket,
            "UsernameAvailability",
            _MEX_PERSIST_IDS["UsernameAvailability"],
            {"input": username},
        )
        return _parse_username_availability_mex_response(data)

    async def set_username_key(self, pin: str) -> bool:
        _assert_valid_username_key(pin)
        data = await _run_mex_query(
            self._mex_socket,
            "SetUsernameKey",
            _MEX_PERSIST_IDS["SetUsernameKey"],
            {"pin": pin},
        )
        return _is_mex_username_key_set_success(data)

    async def get_lids_by_phone_numbers(self, phone_numbers: list[str]) -> Any:
        if len(phone_numbers) == 0:
            return []
        normalized = [parse_phone_jid(item) for item in phone_numbers]
        self._logger.trace("profile.getLidsByPhoneNumbers", {"phones": len(normalized)})
        return await self._query_lids_by_phone_jids(normalized)


def create_profile_coordinator(
    options: WaProfileCoordinatorOptions,
) -> WaProfileCoordinator:
    """Build a :class:`WaProfileCoordinator` from its IQ/MEX/SID dependencies."""
    return _ProfileCoordinator(options)


__all__ = [
    "WA_USERNAME_LIMITS",
    "WaDisappearingModeResult",
    "WaOwnUsernameResult",
    "WaProfileCoordinator",
    "WaProfileCoordinatorOptions",
    "WaProfileInfo",
    "WaProfileMutations",
    "WaProfilePictureResult",
    "WaProfileStatusResult",
    "WaResolveUsernameInput",
    "WaSetTextStatusInput",
    "WaSetUsernameInput",
    "WaTextStatusResult",
    "WaUsernameAvailabilityResult",
    "WaUsernameLookupFound",
    "WaUsernameLookupKeyRequired",
    "WaUsernameLookupNotFound",
    "WaUsernameLookupResult",
    "WaUsernameResult",
    "create_profile_coordinator",
]
