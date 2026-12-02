"""Per-device pre-key bundle fetch for session setup (mirrors ``SignalSessionSyncApi``).

TEMPORARY (sibling layers not yet ported): ``_canonicalize_signal_jid`` below
is a verbatim port of the matching ``src/protocol/jid.ts`` piece. It moves to
its canonical module once that lands.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._signal.api.codec import (
    decode_exact_length,
    parse_signal_key_bundle_from_node,
    parse_uint,
)
from zapy._signal.types import SignalAddress, SignalPreKeyBundle
from zapy._signal.api.constants import SIGNAL_REGISTRATION_ID_LENGTH
from zapy._signal.api.result_map import (
    register_parsed_result_by_raw_and_canonical_key,
)
from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]

_LID_SERVER: str = "lid"
_HOSTED_SERVER: str = "hosted"
_HOSTED_LID_SERVER: str = "hosted.lid"
_SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS: float = 20_000


def _parse_signal_address_from_jid(jid: str) -> SignalAddress:
    """Parse a JID into a ``(user, server, device)`` Signal address."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return SignalAddress(user=jid[:at_index], server=server, device=0)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        if char < "0" or char > "9":
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + (ord(char) - 48)
        if device > 2**53 - 1:
            raise ValueError(f"invalid jid device: {jid}")
    return SignalAddress(user=jid[:colon_index], server=server, device=device)


def _canonicalize_signal_server(server: str, host_domain: str) -> str:
    """Map hosted-account server variants back to their canonical server."""
    if server == _HOSTED_SERVER:
        return host_domain
    if server == _HOSTED_LID_SERVER:
        return _LID_SERVER
    return server


def _canonicalize_signal_jid(jid: str, host_domain: str) -> str:
    """Rewrite a JID with its server canonicalized for Signal session lookup."""
    address = _parse_signal_address_from_jid(jid)
    server = _canonicalize_signal_server(
        address.server if address.server is not None else host_domain, host_domain
    )
    if address.device == 0:
        return f"{address.user}@{server}"
    return f"{address.user}:{address.device}@{server}"


@dataclass(frozen=True, slots=True)
class SignalSessionKeyBundleTarget:
    """One key-bundle fetch target, with an optional identity-retry reason."""

    jid: str
    reason_identity: bool = False


@dataclass(frozen=True, slots=True)
class SignalSessionKeyBundleSuccess:
    """Fetched bundle (plus device identity when the server sent one)."""

    jid: str
    bundle: SignalPreKeyBundle
    device_identity: bytes | None = None


@dataclass(frozen=True, slots=True)
class SignalSessionKeyBundleError:
    """Per-user error envelope when a bundle could not be fetched."""

    jid: str
    error_text: str
    error_code: str | None = None


SignalSessionKeyBundleResult = (
    SignalSessionKeyBundleSuccess | SignalSessionKeyBundleError
)
"""One batched key-bundle entry: a bundle or a per-user error."""


def _is_key_bundle_result_preferred(result: SignalSessionKeyBundleResult) -> bool:
    return isinstance(result, SignalSessionKeyBundleSuccess)


@dataclass(frozen=True, slots=True)
class _ParsedUserBundle:
    """Bundle plus device identity parsed from one ``<user>`` node."""

    bundle: SignalPreKeyBundle
    device_identity: bytes | None = None


class SignalSessionSyncApi:
    """Fetches per-device pre-key bundles to start Signal sessions.

    Use ``fetch_key_bundle`` for single-JID calls or ``fetch_key_bundles``
    for batched encryption.

    Example:
        >>> api = SignalSessionSyncApi(logger=logger, query=send_iq)
        >>> got = await api.fetch_key_bundle(SignalSessionKeyBundleTarget(jid=jid))
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        default_timeout_ms: float | None = None,
        host_domain: str | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._default_timeout_ms = (
            _SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )
        self._host_domain = (
            _defaults.HOST_DOMAIN if host_domain is None else host_domain
        )

    async def fetch_key_bundle(
        self,
        target: SignalSessionKeyBundleTarget,
        timeout_ms: float | None = None,
    ) -> SignalSessionKeyBundleSuccess:
        """Fetch a single bundle; throws on server error envelopes."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        results = await self.fetch_key_bundles([target], effective_timeout)
        first = results[0] if results else None
        if not isinstance(first, SignalSessionKeyBundleSuccess):
            error_code = (
                first.error_code
                if isinstance(first, SignalSessionKeyBundleError)
                and first.error_code is not None
                else "unknown"
            )
            error_text = (
                first.error_text
                if isinstance(first, SignalSessionKeyBundleError)
                else "unknown"
            )
            raise ValueError(
                f"key bundle user error ({target.jid}): {error_code} {error_text}"
            )

        self._logger.debug(
            "signal fetch key bundle success",
            {
                "requestJid": target.jid,
                "responseJid": first.jid,
                "hasOneTimeKey": first.bundle.one_time_key is not None,
                "hasDeviceIdentity": first.device_identity is not None,
            },
        )
        return first

    async def fetch_key_bundles(
        self,
        targets: Sequence[SignalSessionKeyBundleTarget],
        timeout_ms: float | None = None,
    ) -> list[SignalSessionKeyBundleResult]:
        """Batched bundle fetch; one bundle or error entry per JID."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        if not targets:
            return []
        merged_by_jid: dict[str, SignalSessionKeyBundleTarget] = {}
        for target in targets:
            previous = merged_by_jid.get(target.jid)
            merged_by_jid[target.jid] = SignalSessionKeyBundleTarget(
                jid=target.jid,
                reason_identity=bool(previous is not None and previous.reason_identity)
                or target.reason_identity,
            )
        merged_targets = list(merged_by_jid.values())
        user_nodes = [
            BinaryNode(
                tag=WA_NODE_TAGS["USER"],
                attrs=(
                    {"jid": target.jid, "reason": "identity"}
                    if target.reason_identity
                    else {"jid": target.jid}
                ),
            )
            for target in merged_targets
        ]
        self._logger.debug(
            "signal fetch key bundles request",
            {"targets": len(merged_targets), "timeoutMs": effective_timeout},
        )
        response_node = await self._query(
            BinaryNode(
                tag=WA_NODE_TAGS["IQ"],
                attrs={
                    "to": self._host_domain,
                    "type": WA_IQ_TYPES["GET"],
                    "xmlns": WA_XMLNS["SIGNAL"],
                },
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["KEY"],
                        attrs={},
                        content=user_nodes,
                    )
                ],
            ),
            effective_timeout,
        )
        return self._parse_fetch_key_bundle_response(response_node, merged_targets)

    def _parse_fetch_key_bundle_response(
        self,
        node: BinaryNode,
        requested_targets: Sequence[SignalSessionKeyBundleTarget],
    ) -> list[SignalSessionKeyBundleResult]:
        assert_iq_result(node, "key bundle")

        list_node = find_node_child(node, WA_NODE_TAGS["LIST"])
        if list_node is None:
            raise ValueError("key bundle response missing list node")
        user_nodes = get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])
        if not user_nodes:
            raise ValueError("key bundle response list is empty")

        parsed_by_jid: dict[str, SignalSessionKeyBundleResult] = {}
        parsed_by_canonical_jid: dict[str, SignalSessionKeyBundleResult] = {}
        for user_node in user_nodes:
            jid = user_node.attrs.get("jid")
            if not jid:
                continue

            user_error_node = find_node_child(user_node, WA_NODE_TAGS["ERROR"])
            if user_error_node is not None:
                register_parsed_result_by_raw_and_canonical_key(
                    parsed_by_jid,
                    parsed_by_canonical_jid,
                    jid,
                    _canonicalize_signal_jid(jid, self._host_domain),
                    SignalSessionKeyBundleError(
                        jid=jid,
                        error_text=user_error_node.attrs.get("text", "unknown"),
                        error_code=user_error_node.attrs.get("code"),
                    ),
                    _is_key_bundle_result_preferred,
                )
                continue

            parsed = self._parse_user_key_bundle(user_node)
            register_parsed_result_by_raw_and_canonical_key(
                parsed_by_jid,
                parsed_by_canonical_jid,
                jid,
                _canonicalize_signal_jid(jid, self._host_domain),
                SignalSessionKeyBundleSuccess(
                    jid=jid,
                    bundle=parsed.bundle,
                    device_identity=parsed.device_identity,
                ),
                _is_key_bundle_result_preferred,
            )

        output: list[SignalSessionKeyBundleResult] = []
        for target in requested_targets:
            hit = parsed_by_jid.get(target.jid)
            if hit is None:
                hit = parsed_by_canonical_jid.get(
                    _canonicalize_signal_jid(target.jid, self._host_domain)
                )
            if hit is None:
                hit = SignalSessionKeyBundleError(
                    jid=target.jid,
                    error_text="missing key bundle user in response",
                )
            output.append(hit)
        return output

    def _parse_user_key_bundle(self, node: BinaryNode) -> _ParsedUserBundle:
        registration_node = find_node_child(node, WA_NODE_TAGS["REGISTRATION"])
        if registration_node is None:
            raise ValueError("key bundle user missing registration node")
        reg_id = parse_uint(
            decode_exact_length(
                registration_node.content,
                "key bundle registration",
                SIGNAL_REGISTRATION_ID_LENGTH,
            ),
            "key bundle registration",
        )

        parsed = parse_signal_key_bundle_from_node(node, "key bundle")

        return _ParsedUserBundle(
            bundle=SignalPreKeyBundle(
                reg_id=reg_id,
                identity=parsed.identity,
                signed_key=parsed.signed_key,
                one_time_key=parsed.one_time_key,
            ),
            device_identity=parsed.device_identity,
        )
