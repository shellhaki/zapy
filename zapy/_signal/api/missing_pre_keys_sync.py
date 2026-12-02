"""Missing-prekey bundle fetch (mirrors ``SignalMissingPreKeysSyncApi``).

TEMPORARY (sibling layers not yet ported): ``_split_jid`` and ``_to_user_jid``
below are verbatim ports of the matching ``src/protocol/jid.ts`` pieces. They
move to their canonical module once that lands.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._signal.api.codec import (
    decode_exact_length,
    parse_signal_key_bundle_from_node,
    parse_uint,
)
from zapy._signal.types import SignalPreKeyBundle
from zapy._signal.api.constants import SIGNAL_REGISTRATION_ID_LENGTH
from zapy._signal.api.prekeys import (
    MissingPreKeysDeviceTarget as SignalMissingPreKeysDeviceTarget,
)
from zapy._signal.api.prekeys import (
    MissingPreKeysFetchTarget as SignalMissingPreKeysTarget,
)
from zapy._signal.api.prekeys import build_missing_pre_keys_fetch_iq
from zapy._signal.api.result_map import (
    register_parsed_result_by_raw_and_canonical_key,
)
from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]

_HOSTED_SERVER: str = "hosted"
_HOSTED_LID_SERVER: str = "hosted.lid"
_SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS: float = 20_000

__all__ = [
    "SignalMissingPreKeysDeviceTarget",
    "SignalMissingPreKeysTarget",
    "SignalMissingPreKeysDeviceBundle",
    "SignalMissingPreKeysUserDevices",
    "SignalMissingPreKeysUserError",
    "SignalMissingPreKeysUserResult",
    "SignalMissingPreKeysSyncApi",
]


def _find_at_index(jid: str) -> int:
    """Index of ``@``, throwing on malformed JIDs."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return at_index


def _split_jid(jid: str) -> tuple[str, str]:
    """Split a JID into ``(user, server)`` parts."""
    at_index = _find_at_index(jid)
    return (jid[:at_index], jid[at_index + 1 :])


def _parse_signal_address_parts(jid: str) -> tuple[str, str, int]:
    """Parse a JID into ``(user, server, device)``; ``device`` is ``0`` when absent."""
    at_index = _find_at_index(jid)
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return (jid[:at_index], server, 0)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        if char < "0" or char > "9":
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + (ord(char) - 48)
        if device > 2**53 - 1:
            raise ValueError(f"invalid jid device: {jid}")
    return (jid[:colon_index], server, device)


def _to_user_jid(jid: str, canonicalize_signal_server: bool = False) -> str:
    """Strip the ``:device`` segment, optionally canonicalizing hosted servers."""
    at_index = jid.find("@")
    if at_index >= 1 and at_index < len(jid) - 1:
        colon_index = jid.find(":")
        server = jid[at_index + 1 :]
        hosted = server == _HOSTED_SERVER or server == _HOSTED_LID_SERVER
        if (colon_index == -1 or colon_index > at_index) and not (
            canonicalize_signal_server and hosted
        ):
            return jid
    user, server, _ = _parse_signal_address_parts(jid)
    if canonicalize_signal_server:
        if server == _HOSTED_SERVER:
            server = _defaults.HOST_DOMAIN
        elif server == _HOSTED_LID_SERVER:
            server = "lid"
    return f"{user}@{server}"


def _parse_js_int(text: str) -> int | None:
    """Leading-digit integer like ``Number.parseInt(text, 10)``, else ``None``."""
    stripped = text.lstrip()
    digits = ""
    for char in stripped:
        if "0" <= char <= "9":
            digits += char
        else:
            break
    if not digits:
        return None
    value = int(digits, 10)
    return value if value <= 2**53 - 1 else None


@dataclass(frozen=True, slots=True)
class SignalMissingPreKeysDeviceBundle:
    """Fetched bundle for one ``(user, device)`` pair."""

    device_jid: str
    bundle: SignalPreKeyBundle
    device_identity: bytes | None = None


@dataclass(frozen=True, slots=True)
class SignalMissingPreKeysUserDevices:
    """Per-device bundle list for one user."""

    user_jid: str
    devices: tuple[SignalMissingPreKeysDeviceBundle, ...]


@dataclass(frozen=True, slots=True)
class SignalMissingPreKeysUserError:
    """Per-user error envelope when no bundle could be fetched."""

    user_jid: str
    error_text: str
    error_code: int | None = None


SignalMissingPreKeysUserResult = (
    SignalMissingPreKeysUserDevices | SignalMissingPreKeysUserError
)
"""One fetch entry per user: a per-device bundle list or an error."""


def _is_missing_pre_keys_user_result_preferred(
    result: SignalMissingPreKeysUserResult,
) -> bool:
    return isinstance(result, SignalMissingPreKeysUserDevices)


class SignalMissingPreKeysSyncApi:
    """Fetches missing pre-key bundles for ``(user, device, reg id)`` triples.

    Used during message encryption when a Signal session is missing.

    Example:
        >>> api = SignalMissingPreKeysSyncApi(logger=logger, query=send_iq)
        >>> out = await api.fetch_missing_pre_keys([SignalMissingPreKeysTarget(
        ...     user_jid=user, devices=(SignalMissingPreKeysDeviceTarget(
        ...         device_id=device, registration_id=reg),))])
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        default_timeout_ms: float | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._default_timeout_ms = (
            _SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )

    async def fetch_missing_pre_keys(
        self,
        targets: Sequence[SignalMissingPreKeysTarget],
        timeout_ms: float | None = None,
    ) -> list[SignalMissingPreKeysUserResult]:
        """Fetch bundles for ``targets`` in one IQ; errors stay per-user."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        if not targets:
            return []
        self._logger.debug(
            "signal fetch missing prekeys request",
            {"users": len(targets), "timeoutMs": effective_timeout},
        )
        response = await self._query(
            build_missing_pre_keys_fetch_iq(list(targets)), effective_timeout
        )
        parsed = self._parse_fetch_missing_pre_keys_response(response, targets)
        self._logger.debug(
            "signal fetch missing prekeys success", {"users": len(parsed)}
        )
        return parsed

    def _parse_fetch_missing_pre_keys_response(
        self,
        node: BinaryNode,
        requested_targets: Sequence[SignalMissingPreKeysTarget],
    ) -> list[SignalMissingPreKeysUserResult]:
        assert_iq_result(node, "missing prekeys")

        list_node = find_node_child(node, WA_NODE_TAGS["LIST"])
        if list_node is None:
            raise ValueError("missing prekeys response missing list node")
        users = get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])
        parsed_by_jid: dict[str, SignalMissingPreKeysUserResult] = {}
        parsed_by_canonical_jid: dict[str, SignalMissingPreKeysUserResult] = {}

        for user_node in users:
            user_jid = user_node.attrs.get("jid")
            if not user_jid:
                continue
            canonical_user_jid = _to_user_jid(user_jid, canonicalize_signal_server=True)

            user_error_node = find_node_child(user_node, WA_NODE_TAGS["ERROR"])
            if user_error_node is not None:
                parsed_code = _parse_js_int(user_error_node.attrs.get("code", ""))
                register_parsed_result_by_raw_and_canonical_key(
                    parsed_by_jid,
                    parsed_by_canonical_jid,
                    user_jid,
                    canonical_user_jid,
                    SignalMissingPreKeysUserError(
                        user_jid=user_jid,
                        error_text=user_error_node.attrs.get("text")
                        or user_error_node.attrs.get("type")
                        or "unknown",
                        error_code=parsed_code,
                    ),
                    _is_missing_pre_keys_user_result_preferred,
                )
                continue

            register_parsed_result_by_raw_and_canonical_key(
                parsed_by_jid,
                parsed_by_canonical_jid,
                user_jid,
                canonical_user_jid,
                SignalMissingPreKeysUserDevices(
                    user_jid=user_jid,
                    devices=tuple(
                        self._parse_user_devices(user_node, canonical_user_jid)
                    ),
                ),
                _is_missing_pre_keys_user_result_preferred,
            )

        results: list[SignalMissingPreKeysUserResult] = []
        for target in requested_targets:
            hit = parsed_by_jid.get(target.user_jid)
            if hit is None:
                hit = parsed_by_canonical_jid.get(
                    _to_user_jid(target.user_jid, canonicalize_signal_server=True)
                )
            if hit is None:
                hit = SignalMissingPreKeysUserError(
                    user_jid=target.user_jid,
                    error_text="missing user in key_fetch response",
                )
            results.append(hit)
        return results

    def _parse_user_devices(
        self, node: BinaryNode, user_jid: str
    ) -> list[SignalMissingPreKeysDeviceBundle]:
        user, server = _split_jid(user_jid)
        devices = get_node_children_by_tag(node, WA_NODE_TAGS["DEVICE"])
        bundles: list[SignalMissingPreKeysDeviceBundle] = []
        for index, device_node in enumerate(devices):
            device_id_value = device_node.attrs.get("id")
            if not device_id_value:
                raise ValueError(f"missing prekeys device[{index}].id is missing")
            device_id = _parse_js_int(device_id_value)
            if device_id is None or device_id < 0 or device_id > 2**53 - 1:
                raise ValueError(f"missing prekeys device[{index}].id is invalid")

            registration_node = find_node_child(
                device_node, WA_NODE_TAGS["REGISTRATION"]
            )
            if registration_node is None:
                raise ValueError(
                    f"missing prekeys device payload is incomplete for {user_jid}"
                )
            reg_id = parse_uint(
                decode_exact_length(
                    registration_node.content,
                    "missing prekeys device registration",
                    SIGNAL_REGISTRATION_ID_LENGTH,
                ),
                "missing prekeys device registration",
            )

            parsed = parse_signal_key_bundle_from_node(
                device_node, "missing prekeys device"
            )

            bundle = SignalPreKeyBundle(
                reg_id=reg_id,
                identity=parsed.identity,
                signed_key=parsed.signed_key,
                one_time_key=parsed.one_time_key,
            )
            device_jid = user_jid if device_id == 0 else f"{user}:{device_id}@{server}"
            bundles.append(
                SignalMissingPreKeysDeviceBundle(
                    device_jid=device_jid,
                    bundle=bundle,
                    device_identity=parsed.device_identity,
                )
            )
        return bundles
