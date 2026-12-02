"""Business coordinator (mirrors ``WaBusinessCoordinator``).

Reads/writes WhatsApp Business profiles, verified names, and cover photos.
Reads work from any account; writes are business-only and the server rejects
them on regular accounts.

DEVIATION: the business-profile/verified-name event parsers
(``src/client/events/business.ts``), the plaintext media upload helpers
(``src/client/media.ts``), and the usync log plumbing live in sibling layers
that are not ported yet. They arrive as injected callables
(``parse_business_profile``, ``parse_verified_name``,
``upload_cover_photo_bytes``) so this module stays decoupled until those
layers land; the IQ shapes already match the canonical ones.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._infra.log import Logger
from zapy._transport.node.builders.business import (
    BuildCoverPhotoDeleteInput,
    BuildCoverPhotoUpdateInput,
    WaEditBusinessProfileInput,
    build_cover_photo_iq,
    build_edit_business_profile_iq,
    build_get_business_profile_iq,
    build_get_business_usync_query_node,
    build_get_verified_name_iq,
)
from zapy._transport.node.builders.usync import (
    BuildUsyncIqInput,
    BuildUsyncUserNodeInput,
    build_usync_iq,
    iterate_usync_users,
    log_usync_protocol_errors,
    parse_usync_result_envelope,
)
from zapy._transport.node.helpers import find_node_child, get_node_children
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/notification.ts`` (business tags).
BUSINESS_PROFILE_TAG: str = "business_profile"
VERIFIED_NAME_TAG: str = "verified_name"
ERROR_TAG: str = "error"


@dataclass(frozen=True, slots=True)
class WaVerifiedNameBatchEntry:
    """One verified-name lookup result: JID plus record (or ``None``)."""

    jid: str = ""
    verified_name: object = None


class WaBusinessCoordinator(Protocol):
    """Business-profile surface: reads, edits, and cover photos."""

    async def get_business_profile(
        self, jids: Sequence[str]
    ) -> Sequence[Mapping[str, Any]]: ...
    async def edit_business_profile(
        self, input: WaEditBusinessProfileInput
    ) -> None: ...
    async def get_verified_name(self, jid: str) -> Mapping[str, Any] | None: ...
    async def get_verified_names(
        self, jids: Sequence[str]
    ) -> Sequence[WaVerifiedNameBatchEntry]: ...
    async def update_cover_photo(self, media: bytes) -> Mapping[str, str]: ...
    async def delete_cover_photo(self, id: str) -> None: ...


def _parse_business_profiles(
    result: BinaryNode,
    parse_business_profile: Callable[[BinaryNode], Mapping[str, Any] | None],
) -> list[Mapping[str, Any]]:
    biz_node = find_node_child(result, BUSINESS_PROFILE_TAG)
    if biz_node is None:
        return []
    out: list[Mapping[str, Any]] = []
    for profile_node in get_node_children(biz_node):
        parsed = parse_business_profile(profile_node)
        if parsed is not None:
            out.append(parsed)
    return out


def _parse_verified_name(
    result: BinaryNode,
    parse_verified_name_node: Callable[[BinaryNode], Mapping[str, Any] | None],
) -> Mapping[str, Any] | None:
    vn_node = find_node_child(result, VERIFIED_NAME_TAG)
    if vn_node is None:
        return None
    return parse_verified_name_node(vn_node)


def _parse_usync_verified_names(
    result: BinaryNode,
    parse_verified_name_node: Callable[[BinaryNode], Mapping[str, Any] | None],
) -> list[WaVerifiedNameBatchEntry]:
    user_nodes = iterate_usync_users(result) or []
    out: list[WaVerifiedNameBatchEntry] = []
    for user_node in user_nodes:
        jid = user_node.attrs.get("jid")
        if not jid:
            continue
        business_node = find_node_child(user_node, "business")
        error_node = (
            find_node_child(business_node, ERROR_TAG)
            if business_node is not None
            else None
        )
        vn_node = (
            find_node_child(business_node, VERIFIED_NAME_TAG)
            if business_node is not None and error_node is None
            else None
        )
        out.append(
            WaVerifiedNameBatchEntry(
                jid=jid,
                verified_name=(
                    parse_verified_name_node(vn_node) if vn_node is not None else None
                ),
            )
        )
    return out


def create_business_coordinator(
    *,
    query_with_context: Callable[..., Awaitable[BinaryNode]],
    get_media_conn: Callable[[], Awaitable[object]],
    logger: Logger,
    generate_sid: Callable[[], Awaitable[str]],
    parse_business_profile: Callable[[BinaryNode], Mapping[str, Any] | None],
    parse_verified_name_node: Callable[[BinaryNode], Mapping[str, Any] | None],
    upload_cover_photo_bytes: Callable[[bytes, object], Awaitable[Mapping[str, Any]]],
) -> WaBusinessCoordinator:
    """Build a business coordinator from its IQ/media dependencies."""

    class _Coordinator:
        async def get_business_profile(
            self, jids: Sequence[str]
        ) -> Sequence[Mapping[str, Any]]:
            if len(jids) == 0:
                return []
            node = build_get_business_profile_iq(list(jids))
            result = await query_with_context(
                "business.getProfile", node, None, {"count": len(jids)}
            )
            assert_iq_result(result, "business.getProfile")
            return _parse_business_profiles(result, parse_business_profile)

        async def edit_business_profile(
            self, input: WaEditBusinessProfileInput
        ) -> None:
            node = build_edit_business_profile_iq(input)
            result = await query_with_context("business.editProfile", node)
            assert_iq_result(result, "business.editProfile")

        async def get_verified_name(self, jid: str) -> Mapping[str, Any] | None:
            node = build_get_verified_name_iq(jid)
            result = await query_with_context(
                "business.getVerifiedName", node, None, {"jid": jid}
            )
            assert_iq_result(result, "business.getVerifiedName")
            return _parse_verified_name(result, parse_verified_name_node)

        async def get_verified_names(
            self, jids: Sequence[str]
        ) -> Sequence[WaVerifiedNameBatchEntry]:
            if len(jids) == 0:
                return []
            sid = await generate_sid()
            usync_node = build_usync_iq(
                BuildUsyncIqInput(
                    sid=sid,
                    query_protocol_nodes=(build_get_business_usync_query_node(),),
                    users=tuple(BuildUsyncUserNodeInput(jid=jid) for jid in jids),
                )
            )
            result = await query_with_context(
                "business.getVerifiedNames", usync_node, None, {"count": len(jids)}
            )
            assert_iq_result(result, "business.getVerifiedNames")
            log_usync_protocol_errors(
                parse_usync_result_envelope(result), logger, "business.getVerifiedNames"
            )
            return _parse_usync_verified_names(result, parse_verified_name_node)

        async def update_cover_photo(self, media: bytes) -> Mapping[str, str]:
            media_conn = await get_media_conn()
            upload = await upload_cover_photo_bytes(bytes(media), media_conn)
            status = upload.get("status")
            response_bytes = upload.get("response_bytes")
            if status != "ok" or not isinstance(response_bytes, (bytes, bytearray)):
                raise ValueError("business cover photo upload failed")
            parsed = _parse_upload_response_json(bytes(response_bytes))
            fbid = parsed.get("fbid")
            ts = parsed.get("ts")
            token = parsed.get("meta_hmac")
            if not fbid or not ts or not token:
                raise ValueError(
                    "business cover photo upload response missing fbid/ts/meta_hmac"
                )
            node = build_cover_photo_iq(
                BuildCoverPhotoUpdateInput(
                    id=str(fbid), timestamp=str(ts), token=str(token)
                )
            )
            result = await query_with_context(
                "business.updateCoverPhoto", node, None, {"id": str(fbid)}
            )
            assert_iq_result(result, "business.updateCoverPhoto")
            return {"id": str(fbid)}

        async def delete_cover_photo(self, id: str) -> None:
            node = build_cover_photo_iq(BuildCoverPhotoDeleteInput(id=id))
            result = await query_with_context(
                "business.deleteCoverPhoto", node, None, {"id": id}
            )
            assert_iq_result(result, "business.deleteCoverPhoto")

    return _Coordinator()


def _parse_upload_response_json(response_bytes: bytes) -> Mapping[str, Any]:
    import json

    try:
        parsed = json.loads(response_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("business cover photo upload response is not JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError("business cover photo upload response is not an object")
    return parsed


__all__ = [
    "WaBusinessCoordinator",
    "WaVerifiedNameBatchEntry",
    "create_business_coordinator",
]
