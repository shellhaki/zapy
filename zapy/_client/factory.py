"""Client wiring (mirrors ``src/client/WaClientFactory.ts``).


:func:`resolve_wa_client_base` is fully implemented.
:func:`build_wa_client_dependencies` mirrors the oracle's coordinator graph
one-to-one, but the coordinator,
connection, app-state, media-transfer, message-dispatch and plugin modules
it wires are owned by sibling workers and do not exist yet. To keep this
module importable (and the gates green) until they land, those pieces are
loaded with :mod:`importlib` inside the function body instead of static
imports; every reference carries the oracle path it will resolve to.
"""

from __future__ import annotations

import dataclasses
import importlib
import inspect
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from dataclasses import dataclass, field
from typing import Any

from zapy._auth.types import WaAuthClientOptions, WaSuccessPersistAttributes
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.device_identity import (
    WaDeviceIdentityOptions,
    resolve_wa_device_identity,
)
from zapy._store.create_store import WaStoreSession
from zapy._transport.comms import WaComms
from zapy._transport.proxy import is_proxy_agent, is_proxy_dispatcher
from zapy._transport.types import BinaryNode

from zapy._client.types import WaClientOptions, WaIncomingNodeHandlerRegistration

__all__ = [
    "WaClientBase",
    "WaClientBuildRuntime",
    "WaClientDependencies",
    "resolve_wa_client_base",
    "build_wa_client_dependencies",
]


def _missing_default(name: str, oracle_value: int) -> int:
    """Read a timeout from ``zapy._protocol.defaults`` (oracle ``WA_DEFAULTS``).

    The full defaults table belongs to the protocol worker; until it lands,
    fall back to the value copied verbatim from
    ``src/protocol/defaults.ts`` so resolution never invents behavior.
    """
    return int(getattr(_defaults, name, oracle_value))


@dataclass(frozen=True, slots=True)
class WaClientBase:
    """Validated options plus the per-session store bundle."""

    options: WaClientOptions
    logger: Logger
    session_store: WaStoreSession


@dataclass(frozen=True, slots=True)
class WaClientBuildRuntime:
    """Callbacks the client hands to the dependency graph (mirrors TS)."""

    send_node: Callable[[BinaryNode], Awaitable[None]]
    query: Callable[[BinaryNode, float | None, Any], Awaitable[BinaryNode]]
    query_with_context: Callable[..., Awaitable[BinaryNode]]
    sync_app_state: Callable[[], Awaitable[None]]
    sync_app_state_with_options: Callable[..., Awaitable[Any]]
    emit_event: Callable[..., Any]
    has_event_listener: Callable[[str], bool]
    handle_incoming_message_event: Callable[[Any], Awaitable[None]]
    handle_error: Callable[[Exception], None]
    handle_incoming_frame: Callable[[bytes], Awaitable[None]]
    clear_stored_state: Callable[[], Awaitable[None]]
    resume_incoming_events: Callable[[], None]
    subscribe_protocol_message: Callable[[Callable[[Any], None]], Callable[[], None]]
    persist_contact: Callable[[Any], None]


@dataclass(frozen=True, slots=True)
class WaClientDependencies:
    """Internal coordinator graph (mirrors ``WaClientDependencies``).

    Every field is the coordinator the oracle wires under the same name;
    all are :data:`Any` until the owning sibling modules land.
    """

    node_transport: Any = None
    node_orchestrator: Any = None
    keep_alive: Any = None
    media_transfer: Any = None
    media_message_build_options: Any = None
    message_client: Any = None
    sender_key_manager: Any = None
    signal_protocol: Any = None
    signal_digest_sync: Any = None
    signal_device_sync: Any = None
    signal_identity_sync: Any = None
    signal_missing_pre_keys_sync: Any = None
    signal_rotate_key: Any = None
    signal_session_sync: Any = None
    session_resolver: Any = None
    auth_client: Any = None
    message_dispatch: Any = None
    message_coordinator: Any = None
    presence_coordinator: Any = None
    retry_coordinator: Any = None
    app_state_sync: Any = None
    chat_coordinator: Any = None
    stream_control: Any = None
    incoming_node: Any = None
    low_level_coordinator: Any = None
    passive_tasks: Any = None
    group_coordinator: Any = None
    status_coordinator: Any = None
    broadcast_list_coordinator: Any = None
    newsletter_coordinator: Any = None
    privacy_coordinator: Any = None
    profile_coordinator: Any = None
    business_coordinator: Any = None
    bot_coordinator: Any = None
    email_coordinator: Any = None
    receipt_queue: Any = None
    connection_manager: Any = None
    trusted_contact_token: Any = None
    ab_props_coordinator: Any = None
    peer_data_operation: Any = None
    mobile_coordinator: Any = None
    is_mobile_primary: Callable[[], bool] = field(default=lambda: False)


def _is_proxy_transport(value: object) -> bool:
    """Mirror of TS ``isProxyTransport`` (dispatcher or agent)."""
    return is_proxy_dispatcher(value) or is_proxy_agent(value)


def _assert_proxy_transport(value: Any, path: str) -> None:
    if value is None:
        return
    if not _is_proxy_transport(value):
        raise ValueError(
            f"{path} must be a proxy transport instance "
            "(dispatcher with dispatch(...) or agent with addRequest(...))"
        )


def validate_proxy_options(options: WaClientOptions) -> None:
    """Reject proxy shapes that are not dispatcher/agent transports.

    Error strings are identical to the oracle's.
    """
    from zapy._client.types import WaClientProxyOptions

    raw_proxy: Any = options.proxy
    if raw_proxy is None:
        return
    if isinstance(raw_proxy, WaClientProxyOptions):
        _assert_proxy_transport(raw_proxy.ws, "proxy.ws")
        _assert_proxy_transport(raw_proxy.media_upload, "proxy.mediaUpload")
        _assert_proxy_transport(raw_proxy.media_download, "proxy.mediaDownload")
        return
    if not isinstance(raw_proxy, dict):
        raise ValueError(
            "proxy must be an object with optional ws/mediaUpload/mediaDownload"
        )
    _assert_proxy_transport(raw_proxy.get("ws"), "proxy.ws")
    _assert_proxy_transport(raw_proxy.get("mediaUpload"), "proxy.mediaUpload")
    _assert_proxy_transport(raw_proxy.get("mediaDownload"), "proxy.mediaDownload")


def resolve_wa_client_base(options: WaClientOptions, logger: Logger) -> WaClientBase:
    """Validate options and resolve defaults (mirrors ``resolveWaClientBase``)."""
    validate_proxy_options(options)

    device = resolve_wa_device_identity(
        WaDeviceIdentityOptions(
            device_browser=options.device_browser,
            device_os_display_name=options.device_os_display_name,
            device_os_version=options.device_os_version,
            device_platform=options.device_platform,
        )
    )
    session_id = options.session_id.strip()
    if not session_id:
        raise ValueError("sessionId must be a non-empty string")

    session_store = options.store.session(session_id)
    normalized = dataclasses.replace(
        options,
        session_id=session_id,
        device_browser=device.browser,
        device_os_display_name=device.os_display_name,
        device_os_version=device.os_version,
        device_platform=device.platform,
        urls=(
            options.urls
            if options.urls is not None
            else (
                options.chat_socket_urls
                if options.chat_socket_urls is not None
                else list(_defaults.CHAT_SOCKET_URLS)
            )
        ),
        iq_timeout_ms=(
            options.iq_timeout_ms
            if options.iq_timeout_ms is not None
            else _missing_default("IQ_TIMEOUT_MS", 15_000)
        ),
        node_query_timeout_ms=(
            options.node_query_timeout_ms
            if options.node_query_timeout_ms is not None
            else _missing_default("NODE_QUERY_TIMEOUT_MS", 15_000)
        ),
        keep_alive_interval_ms=(
            options.keep_alive_interval_ms
            if options.keep_alive_interval_ms is not None
            else _missing_default("HEALTH_CHECK_INTERVAL_MS", 15_000)
        ),
        dead_socket_timeout_ms=(
            options.dead_socket_timeout_ms
            if options.dead_socket_timeout_ms is not None
            else _missing_default("DEAD_SOCKET_TIMEOUT_MS", 20_000)
        ),
        media_timeout_ms=(
            options.media_timeout_ms
            if options.media_timeout_ms is not None
            else _missing_default("MEDIA_TIMEOUT_MS", 30_000)
        ),
        app_state_sync_timeout_ms=(
            options.app_state_sync_timeout_ms
            if options.app_state_sync_timeout_ms is not None
            else _missing_default("APP_STATE_SYNC_TIMEOUT_MS", 30_000)
        ),
        signal_fetch_key_bundles_timeout_ms=(
            options.signal_fetch_key_bundles_timeout_ms
            if options.signal_fetch_key_bundles_timeout_ms is not None
            else _missing_default("SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS", 20_000)
        ),
        message_ack_timeout_ms=(
            options.message_ack_timeout_ms
            if options.message_ack_timeout_ms is not None
            else _missing_default("MESSAGE_ACK_TIMEOUT_MS", 10_000)
        ),
        message_max_attempts=(
            options.message_max_attempts
            if options.message_max_attempts is not None
            else _missing_default("MESSAGE_MAX_ATTEMPTS", 3)
        ),
        message_retry_delay_ms=(
            options.message_retry_delay_ms
            if options.message_retry_delay_ms is not None
            else _missing_default("MESSAGE_RETRY_DELAY_MS", 750)
        ),
    )
    return WaClientBase(options=normalized, logger=logger, session_store=session_store)


def _load(symbol_path: str) -> Any:
    """Import ``module:attr`` lazily (sibling modules land separately)."""
    module_name, _, attr = symbol_path.partition(":")
    return getattr(importlib.import_module(module_name), attr)


class _MissingSibling:
    """Placeholder for a not-yet-ported layer (L11 media, L12 app-state).

    Instantiation accepts anything so client construction succeeds; any
    real use raises a clear error pointing at the owning layer.
    """

    def __init__(self, path: str) -> None:
        self._path = path

    def __call__(self, *args: Any, **kwargs: Any) -> "_MissingSibling":
        return self

    def __getattr__(self, item: str) -> Any:
        if item.startswith("__") and item.endswith("__"):
            raise AttributeError(item)
        raise NotImplementedError(f"{self._path} is not available in this build")


def _load_or_missing(symbol_path: str, layer: str) -> Any:
    """Like :func:`_load`, but returns a clear placeholder when absent."""
    try:
        return _load(symbol_path)
    except (ImportError, AttributeError):
        return _MissingSibling(layer)


class _PendingMexSocket:
    """Stand-in MEX socket: construction succeeds, use raises."""

    def __init__(self, reason: str = "mex transport is not supported yet") -> None:
        self._reason = reason

    async def run_mex_query(self, op_key: str, variables: dict[str, Any]) -> Any:
        raise NotImplementedError(self._reason)


@dataclasses.dataclass(frozen=True)
class _DirtySyncRuntime:
    """Adapter mapping the factory dict onto :class:`WaDirtySyncRuntime`."""

    logger: Any
    query_with_context: Any
    get_current_credentials: Any
    sync_app_state: Any
    generate_usync_sid: Any
    sync_account_privacy: Any
    emit_blocklist: Any
    newsletter_list_subscribed: Any = None


class _PassiveTasksRuntime:
    """Adapt factory pieces to the passive-tasks runtime (mirrors the TS adapter)."""

    def __init__(
        self,
        *,
        query_with_context: Any,
        auth_client: Any,
        node_orchestrator: Any,
        receipt_queue: Any,
        get_current_credentials: Any,
        ab_props_coordinator: Any,
        mark_online_on_connect: bool,
    ) -> None:
        self._query_with_context = query_with_context
        self._auth_client = auth_client
        self._node_orchestrator = node_orchestrator
        self._receipt_queue = receipt_queue
        self._get_current_credentials = get_current_credentials
        self._ab_props_coordinator = ab_props_coordinator
        self._mark_online_on_connect = mark_online_on_connect

    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
        options: Any = None,
    ) -> BinaryNode:
        result = await self._query_with_context(
            context, node, timeout_ms, context_data, options
        )
        assert isinstance(result, BinaryNode)
        return result

    def get_current_credentials(self) -> Any:
        return self._get_current_credentials()

    async def persist_server_has_pre_keys(self, value: bool) -> None:
        await self._auth_client.persist_server_has_pre_keys(value)

    async def send_node_direct(self, node: BinaryNode) -> None:
        await self._node_orchestrator.send_node(node)

    def take_dangling_receipts(self) -> list[BinaryNode]:
        taken = self._receipt_queue.take()
        assert isinstance(taken, list)
        return taken

    def requeue_dangling_receipt(self, node: BinaryNode) -> None:
        self._receipt_queue.enqueue(node)

    def should_queue_dangling_receipt(
        self, node: BinaryNode, error: BaseException
    ) -> bool:
        return bool(self._receipt_queue.should_queue(node, error))

    def sync_ab_props(self) -> None:
        self._ab_props_coordinator.sync()

    async def send_initial_presence(self) -> None:
        from zapy._transport.node.builders.presence import (
            BuildPresenceNodeInput,
            build_presence_node,
        )

        credentials = self._get_current_credentials()
        name = (
            credentials.get("me_display_name")
            if isinstance(credentials, dict)
            else getattr(credentials, "me_display_name", None)
        )
        if self._mark_online_on_connect:
            node = build_presence_node(BuildPresenceNodeInput(name=name))
        else:
            node = build_presence_node(
                BuildPresenceNodeInput(type="unavailable", name=name)
            )
        await self._node_orchestrator.send_node(node)


@dataclasses.dataclass(frozen=True)
class _AuthSocketShim:
    """Adapt runtime send/query callables to :class:`AuthClientSocket`."""

    _send: Any
    _query_fn: Any

    async def send_node(self, node: BinaryNode) -> None:
        result = self._send(node)
        if inspect.isawaitable(result):
            await result

    async def query(
        self, node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        result = await self._query_fn(node, timeout_ms)
        assert isinstance(result, BinaryNode)
        return result


def build_wa_client_dependencies(
    base: WaClientBase, runtime: WaClientBuildRuntime
) -> WaClientDependencies:
    """Wire the coordinator graph (mirrors ``buildWaClientDependencies``).

    Every coordinator class is loaded lazily from its canonical
    ``zapy`` path. Not-yet-ported layers (L11 media, L12 app-state) resolve
    to placeholders that raise :class:`NotImplementedError` only when used;
    mobile transport raises immediately as an explicit non-goal.
    Construction arguments mirror the oracle one-to-one (snake_cased).
    """
    options = base.options
    logger = base.logger
    session_store = base.session_store

    WaReceiptQueue = _load("zapy._client.connection.receipt_queue:WaReceiptQueue")
    create_server_clock = _load("zapy._message.messaging:create_server_clock")
    WaNodeTransport = _load("zapy._transport.node.transport:WaNodeTransport")
    WaNodeOrchestrator = _load("zapy._transport.node.orchestrator:WaNodeOrchestrator")
    WaKeepAlive = _load("zapy._transport.keepalive.keep_alive:WaKeepAlive")
    WaKeepAliveOptions = _load(
        "zapy._transport.keepalive.keep_alive:WaKeepAliveOptions"
    )
    WaMediaTransferClient = _load_or_missing(
        "zapy._media.transfer.client:WaMediaTransferClient", "zapy._media (L11)"
    )
    WaMediaTransferClientOptions = _load_or_missing(
        "zapy._media.types:WaMediaTransferClientOptions", "zapy._media (L11)"
    )
    WaMessageClient = _load("zapy._message.client:WaMessageClient")
    SenderKeyManager = _load("zapy._signal.group.manager:SenderKeyManager")
    SignalProtocol = _load("zapy._signal.session.protocol:SignalProtocol")
    SignalProtocolStores = _load("zapy._signal.session.protocol:SignalProtocolStores")
    SignalDigestSyncApi = _load("zapy._signal.api.digest_sync:SignalDigestSyncApi")
    SignalDeviceSyncApi = _load("zapy._signal.api.device_sync:SignalDeviceSyncApi")
    SignalIdentitySyncApi = _load(
        "zapy._signal.api.identity_sync:SignalIdentitySyncApi"
    )
    SignalMissingPreKeysSyncApi = _load(
        "zapy._signal.api.missing_pre_keys_sync:SignalMissingPreKeysSyncApi"
    )
    SignalRotateKeyApi = _load("zapy._signal.api.rotate_key:SignalRotateKeyApi")
    SignalSessionSyncApi = _load("zapy._signal.api.session_sync:SignalSessionSyncApi")
    create_signal_session_resolver = _load(
        "zapy._signal.session.resolver:create_signal_session_resolver"
    )
    WaAuthClient = _load("zapy._auth.auth_client:WaAuthClient")
    WaAuthClientCallbacks = _load("zapy._auth.auth_client:WaAuthClientCallbacks")
    WaAuthClientDeps = _load("zapy._auth.auth_client:WaAuthClientDeps")
    WaMessageDispatchCoordinator = _load(
        "zapy._client.coordinators.message_dispatch:WaMessageDispatchCoordinator"
    )
    WaMessageDispatchOptions = _load(
        "zapy._client.coordinators.message_dispatch:WaMessageDispatchOptions"
    )
    WaMessageCoordinator = _load(
        "zapy._client.coordinators.message:WaMessageCoordinator"
    )
    WaMessageCoordinatorDeps = _load(
        "zapy._client.coordinators.message:WaMessageCoordinatorDeps"
    )
    create_presence_coordinator = _load(
        "zapy._client.coordinators.presence:create_presence_coordinator"
    )
    WaRetryCoordinator = _load("zapy._client.coordinators.retry:WaRetryCoordinator")
    WaRetryCoordinatorOptions = _load(
        "zapy._client.coordinators.retry:WaRetryCoordinatorOptions"
    )
    WaAppStateSyncClient = _load_or_missing(
        "zapy._appstate.sync.client:WaAppStateSyncClient", "zapy._appstate (L12)"
    )
    WaAppStateMutationCoordinator = _load(
        "zapy._client.coordinators.app_state_mutation:WaAppStateMutationCoordinator"
    )
    create_stream_control_handler = _load(
        "zapy._client.coordinators.stream_control:create_stream_control_handler"
    )
    WaIncomingNodeCoordinator = _load(
        "zapy._client.coordinators.incoming_node:WaIncomingNodeCoordinator"
    )
    create_low_level_coordinator = _load(
        "zapy._client.coordinators.low_level:create_low_level_coordinator"
    )
    WaPassiveTasksCoordinator = _load(
        "zapy._client.coordinators.passive_tasks:WaPassiveTasksCoordinator"
    )
    WaConnectionManager = _load("zapy._client.connection.manager:WaConnectionManager")
    WaTrustedContactTokenCoordinator = _load(
        "zapy._client.coordinators.trusted_contact_token:"
        "WaTrustedContactTokenCoordinator"
    )
    WaAbPropsCoordinator = _load(
        "zapy._client.coordinators.ab_props:WaAbPropsCoordinator"
    )
    WaOfflineResumeCoordinator = _load(
        "zapy._client.coordinators.offline_resume:WaOfflineResumeCoordinator"
    )
    create_group_coordinator = _load(
        "zapy._client.coordinators.group:create_group_coordinator"
    )
    create_status_coordinator = _load(
        "zapy._client.coordinators.status:create_status_coordinator"
    )
    create_broadcast_list_coordinator = _load(
        "zapy._client.coordinators.broadcast_list:create_broadcast_list_coordinator"
    )
    create_newsletter_coordinator_from_options = _load(
        "zapy._client.coordinators.newsletter:"
        "create_newsletter_coordinator_from_options"
    )
    WA_ABPROPS = _load("zapy._protocol.abprops_spec:WA_ABPROPS")
    WA_ABPROPS_BY_CODE = _load("zapy._protocol.abprops_spec:WA_ABPROPS_BY_CODE")
    PeerDataOperationRequesterOptions = _load(
        "zapy._message.primitives.peer_data_operation:PeerDataOperationRequesterOptions"
    )
    MediaRetryRequesterOptions = _load(
        "zapy._message.primitives.media_retry:WaMediaRetryRequesterOptions"
    )
    WaProfileCoordinatorOptions = _load(
        "zapy._client.coordinators.profile:WaProfileCoordinatorOptions"
    )
    WaIncomingNodeCoordinatorOptions = _load(
        "zapy._client.coordinators.incoming_node:WaIncomingNodeCoordinatorOptions"
    )
    create_privacy_coordinator = _load(
        "zapy._client.coordinators.privacy:create_privacy_coordinator"
    )
    create_profile_coordinator = _load(
        "zapy._client.coordinators.profile:create_profile_coordinator"
    )
    create_business_coordinator = _load(
        "zapy._client.coordinators.business:create_business_coordinator"
    )
    create_bot_coordinator = _load(
        "zapy._client.coordinators.bot:create_bot_coordinator"
    )
    create_email_coordinator = _load(
        "zapy._client.coordinators.email:create_email_coordinator"
    )
    create_device_fanout_resolver = _load(
        "zapy._message.messaging.fanout:create_device_fanout_resolver"
    )
    create_group_metadata_cache = _load(
        "zapy._message.messaging.group_metadata:create_group_metadata_cache"
    )
    create_app_state_sync_key_protocol = _load(
        "zapy._message.messaging.key_protocol:create_app_state_sync_key_protocol"
    )
    resolve_link_preview = _load(
        "zapy._message.messaging.link_preview:resolve_link_preview"
    )
    build_media_message_content = _load(
        "zapy._message.messaging.messages:build_media_message_content"
    )
    WaMediaMessageOptions = _load(
        "zapy._message.messaging.messages:WaMediaMessageOptions"
    )
    get_client_media_conn = _load_or_missing(
        "zapy._message.messaging.messages:get_media_conn",
        "zapy._message.messaging.messages:get_media_conn (L11)",
    )
    create_default_link_preview_fetcher = _load(
        "zapy._message.addons.link_preview.fetcher:create_default_link_preview_fetcher"
    )
    DefaultLinkPreviewFetcherOptions = _load(
        "zapy._message.addons.link_preview.fetcher:DefaultLinkPreviewFetcherOptions"
    )

    async def _unported_link_preview_download(request: Any) -> Any:
        raise NotImplementedError(
            "link preview download needs the media transfer layer (L11); "
            "inject link_preview.fetcher to override"
        )

    process_newsletter_live_updates = _load(
        "zapy._message.kinds.newsletter:process_newsletter_live_updates"
    )
    handle_incoming_message_ack = _load(
        "zapy._message.primitives.incoming:handle_incoming_message_ack"
    )
    WaIncomingMessageAckHandlerOptions = _load(
        "zapy._message.primitives.incoming:WaIncomingMessageAckHandlerOptions"
    )
    create_media_retry_requester = _load(
        "zapy._message.primitives.media_retry:create_media_retry_requester"
    )
    create_peer_data_operation_requester = _load(
        "zapy._message.primitives.peer_data_operation:"
        "create_peer_data_operation_requester"
    )
    create_outbound_retry_tracker = _load(
        "zapy._retry.tracker:create_outbound_retry_tracker"
    )
    to_proxy_agent = _load("zapy._transport.proxy:to_proxy_agent")
    build_ack_node = _load("zapy._transport.node.builders.global_:build_ack_node")
    find_node_child = _load("zapy._transport.node.helpers:find_node_child")
    get_first_node_child = _load("zapy._transport.node.helpers:get_first_node_child")
    create_usync_sid_generator = _load(
        "zapy._transport.node.usync:create_usync_sid_generator"
    )
    parse_device_notification = _load(
        "zapy._client.events.devices:parse_device_notification"
    )
    handle_dirty_bits = _load("zapy._client.events.dirty:handle_dirty_bits")
    parse_dirty_bits = _load("zapy._client.events.dirty:parse_dirty_bits")
    parse_identity_change_notification = _load(
        "zapy._client.events.identity:parse_identity_change_notification"
    )
    parse_privacy_token_notification = _load(
        "zapy._client.events.privacy_token:parse_privacy_token_notification"
    )
    parse_own_username_notification = _load(
        "zapy._client.events.username:parse_own_username_notification"
    )

    def to_error(error: Any) -> Exception:
        return error if isinstance(error, Exception) else Exception(str(error))

    receipt_queue = WaReceiptQueue()

    connection_manager: Any = None
    passive_tasks: Any = None
    media_conn_cache_fallback: Any = None
    ab_props_coordinator: Any = None
    message_dispatch: Any = None
    offline_resume: Any = None

    def _await_server_restart_after_pairing() -> Any:
        return None

    server_clock = create_server_clock(
        lambda: (
            connection_manager.get_clock_skew_ms()
            if connection_manager is not None
            else None
        )
    )

    node_transport = WaNodeTransport(logger)
    node_orchestrator = WaNodeOrchestrator(
        send_node=node_transport.send_node,
        logger=logger,
        default_timeout_ms=options.node_query_timeout_ms,
        host_domain=_defaults.HOST_DOMAIN,
        mobile_iq_id_format=lambda: is_mobile_primary(),
    )
    keep_alive = WaKeepAlive(
        WaKeepAliveOptions(
            logger=logger,
            node_orchestrator=node_orchestrator,
            get_comms=lambda: (
                connection_manager.get_comms()
                if connection_manager is not None
                else None
            ),
            interval_ms=options.keep_alive_interval_ms,
            get_interval_ms=lambda: (
                ab_props_coordinator.get_config_value("heartbeat_interval_s") * 1_000
            ),
            timeout_ms=options.dead_socket_timeout_ms,
            host_domain=_defaults.HOST_DOMAIN,
            on_clock_skew_ms=lambda clock_skew_ms: (
                connection_manager.set_clock_skew_ms(clock_skew_ms, "keepalive")
                if connection_manager is not None
                else None
            ),
        )
    )
    media_transfer = WaMediaTransferClient(
        WaMediaTransferClientOptions(
            logger=logger,
            default_timeout_ms=options.media_timeout_ms,
            default_upload_agent=to_proxy_agent(
                options.proxy.get("mediaUpload")
                if isinstance(options.proxy, dict)
                else getattr(options.proxy, "media_upload", None)
            )
            if options.proxy is not None
            else None,
            default_download_agent=to_proxy_agent(
                options.proxy.get("mediaDownload")
                if isinstance(options.proxy, dict)
                else getattr(options.proxy, "media_download", None)
            )
            if options.proxy is not None
            else None,
            skip_mac_verification=bool(
                options.dangerous
                and getattr(options.dangerous, "disable_media_mac_verification", False)
            ),
        )
    )

    link_preview_options = options.link_preview or {}
    link_preview_fetcher = (
        link_preview_options.get("fetcher")
        if isinstance(link_preview_options, dict)
        else getattr(link_preview_options, "fetcher", None)
    ) or create_default_link_preview_fetcher(
        DefaultLinkPreviewFetcherOptions(
            download=_unported_link_preview_download,
        )
    )

    def _link_preview_resolver(surface: Any = None) -> Any:
        def resolve(content: Any) -> Any:
            return resolve_link_preview(
                getattr(content, "text", ""),
                getattr(content, "link_preview", None),
                {
                    "logger": logger,
                    "media_transfer": media_transfer,
                    "get_media_conn": lambda: get_client_media_conn(
                        media_message_build_options
                    ),
                    "fetcher": link_preview_fetcher,
                    "options": link_preview_options,
                    "server_clock": server_clock,
                    "surface": surface,
                },
            )

        return resolve

    media_message_build_options = WaMediaMessageOptions(
        logger=logger,
        media_transfer=media_transfer,
        iq_timeout_ms=options.iq_timeout_ms,
        query_with_context=runtime.query_with_context,
        get_media_conn_cache=lambda: (
            connection_manager.get_media_conn_cache()
            if connection_manager is not None
            else media_conn_cache_fallback
        ),
        set_media_conn_cache=lambda media_conn: (
            connection_manager.set_media_conn_cache(media_conn)
            if connection_manager is not None
            else None
        ),
        server_clock=server_clock,
        media=options.media,
        link_preview_resolver=_link_preview_resolver(),
    )

    message_client = WaMessageClient(
        logger=logger,
        send_node=runtime.send_node,
        query=runtime.query,
        default_ack_timeout_ms=options.message_ack_timeout_ms,
        default_max_attempts=options.message_max_attempts,
        default_retry_delay_ms=options.message_retry_delay_ms,
    )
    sender_key_manager = SenderKeyManager(
        session_store.sender_key,
        get_future_messages_max=lambda: ab_props_coordinator.get_config_value(
            "web_signal_future_messages_max"
        ),
        skip_signature_verification=bool(
            options.dangerous
            and getattr(
                options.dangerous,
                "disable_sender_key_signature_verification",
                False,
            )
        ),
    )
    signal_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=session_store.signal,
            pre_key=session_store.pre_key,
            session=session_store.session,
            identity=session_store.identity,
        ),
        logger,
    )

    async def _signal_system_query(
        node: BinaryNode, timeout_ms: float | None = None, _options: Any = None
    ) -> BinaryNode:
        return await runtime.query(node, timeout_ms, {"use_system_id": True})

    signal_digest_sync = SignalDigestSyncApi(
        logger=logger,
        query=_signal_system_query,
        signal_store=session_store.signal,
        pre_key_store=session_store.pre_key,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
    )
    generate_usync_sid = create_usync_sid_generator()
    signal_device_sync = SignalDeviceSyncApi(
        logger=logger,
        query=runtime.query,
        device_list_store=session_store.device_list,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
        generate_sid=generate_usync_sid,
    )
    signal_identity_sync = SignalIdentitySyncApi(
        logger=logger,
        query=_signal_system_query,
        identity_store=session_store.identity,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
    )
    signal_missing_pre_keys_sync = SignalMissingPreKeysSyncApi(
        logger=logger,
        query=_signal_system_query,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
    )
    signal_rotate_key = SignalRotateKeyApi(
        logger=logger,
        query=_signal_system_query,
        signal_store=session_store.signal,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
    )
    signal_session_sync = SignalSessionSyncApi(
        logger=logger,
        query=_signal_system_query,
        default_timeout_ms=options.signal_fetch_key_bundles_timeout_ms,
    )

    auth_client = WaAuthClient(
        WaAuthClientOptions(
            device_browser=options.device_browser,
            device_os_display_name=options.device_os_display_name,
            device_os_version=options.device_os_version,
            device_platform=options.device_platform,
            require_full_sync=(
                options.history.require_full_sync
                if options.history is not None
                and options.history.require_full_sync is not None
                else options.require_full_sync
            ),
            version=options.version,
            dangerous=options.dangerous,
            mobile_transport=options.mobile_transport,
        ),
        WaAuthClientDeps(
            logger=logger,
            auth_store=session_store.auth,
            signal_store=session_store.signal,
            pre_key_store=session_store.pre_key,
            socket=_AuthSocketShim(_send=runtime.send_node, _query_fn=runtime.query),
            is_connected=lambda: (
                connection_manager.is_connected()
                if connection_manager is not None
                else False
            ),
            callbacks=WaAuthClientCallbacks(
                on_qr=lambda qr, ttl_ms: runtime.emit_event(
                    "auth_qr", {"qr": qr, "ttl_ms": ttl_ms}
                ),
                on_pairing_code=lambda code: runtime.emit_event(
                    "auth_pairing_code", {"code": code}
                ),
                on_pairing_refresh=lambda force_manual: runtime.emit_event(
                    "auth_pairing_required", {"force_manual": force_manual}
                ),
                on_paired=lambda credentials: (
                    runtime.emit_event("auth_paired", {"credentials": credentials}),
                    _await_server_restart_after_pairing(),
                ),
                on_error=runtime.handle_error,
                on_passkey_required=lambda has_signer: runtime.emit_event(
                    "auth_passkey_required", {"has_signer": has_signer}
                ),
                sign_passkey_assertion=options.sign_passkey_assertion,
            ),
        ),
    )
    get_current_credentials = auth_client.get_current_credentials

    def is_mobile_primary() -> bool:
        credentials = get_current_credentials()
        return options.mobile_transport is not None or bool(
            credentials and credentials.get("device_info")
            if isinstance(credentials, dict)
            else getattr(credentials, "device_info", None)
        )

    group_coordinator = create_group_coordinator(
        query_with_context=runtime.query_with_context,
    )
    newsletter_coordinator = create_newsletter_coordinator_from_options(
        {
            "mex_socket": None,
            "send_node": runtime.send_node,
            "publish_message_node": lambda node, opts: (
                message_dispatch.publish_message_node(node, opts)
            ),
            "query_with_context": runtime.query_with_context,
            "generate_stanza_id": lambda: (
                message_dispatch.generate_outgoing_message_id()
            ),
            "media_transfer": media_transfer,
            "get_media_conn": lambda: get_client_media_conn(
                media_message_build_options
            ),
            "link_preview_resolver": _link_preview_resolver("newsletter"),
            "get_ab_prop_string": lambda name: ab_props_coordinator.get_config_value(
                name
            ),
            "logger": logger,
        }
    )
    privacy_coordinator = create_privacy_coordinator(
        logger=logger,
        contact_store=session_store.contacts,
        query_with_context=runtime.query_with_context,
        resolve_user_jid_pair=lambda user_jid: signal_device_sync.resolve_user_jid_pair(
            user_jid
        ),
        get_self_lid=lambda: (
            lambda creds: creds.get("me_lid") if isinstance(creds, dict) else None
        )(get_current_credentials()),
        emit_privacy=lambda event: runtime.emit_event("privacy", event),
        is_username_privacy_list_identifier_enabled=lambda: bool(
            ab_props_coordinator.get_config_value(
                "username_contact_privacy_setting_allow_uncontact_set_enable"
            )
        ),
    )

    async def _unported_cover_upload(photo: bytes, context: object) -> dict[str, Any]:
        raise NotImplementedError(
            "business cover-photo upload needs the media transfer layer (L11)"
        )

    parse_business_profile_node = _load(
        "zapy._client.events.business:parse_business_profile_node"
    )
    parse_verified_name_node = _load(
        "zapy._client.events.business:parse_verified_name_node"
    )

    def _business_profile_to_mapping(
        node: BinaryNode,
    ) -> dict[str, Any] | None:
        result = parse_business_profile_node(node)
        return dataclasses.asdict(result) if result is not None else None

    def _verified_name_to_mapping(
        node: BinaryNode,
    ) -> dict[str, Any] | None:
        result = parse_verified_name_node(node)
        return dataclasses.asdict(result) if result is not None else None

    business_coordinator = create_business_coordinator(
        query_with_context=runtime.query_with_context,
        get_media_conn=lambda: get_client_media_conn(media_message_build_options),
        logger=logger,
        generate_sid=generate_usync_sid,
        parse_business_profile=lambda node: _business_profile_to_mapping(
            parse_business_profile_node(node)
        ),
        parse_verified_name_node=lambda node: _verified_name_to_mapping(
            parse_verified_name_node(node)
        ),
        upload_cover_photo_bytes=_unported_cover_upload,
    )
    email_coordinator = create_email_coordinator(
        **{"query_with_context": runtime.query_with_context}
    )
    retry_tracker = create_outbound_retry_tracker(
        **{"retry_store": session_store.retry, "logger": logger}
    )
    session_resolver = create_signal_session_resolver(
        **{
            "signal_protocol": signal_protocol,
            "session_store": session_store.session,
            "identity_store": session_store.identity,
            "signal_identity_sync": signal_identity_sync,
            "signal_session_sync": signal_session_sync,
            "logger": logger,
        }
    )
    fanout_resolver = create_device_fanout_resolver(
        **{
            "signal_device_sync": signal_device_sync,
            "get_current_credentials": get_current_credentials,
            "logger": logger,
        }
    )
    group_metadata_cache = create_group_metadata_cache(
        **{
            "group_metadata_store": session_store.group_metadata,
            "query_group_metadata": lambda group_jid: (
                group_coordinator.query_group_metadata(group_jid)
            ),
            "logger": logger,
        }
    )
    trusted_contact_token = WaTrustedContactTokenCoordinator(
        logger=logger,
        store=session_store.privacy_token,
        runtime={
            "query_with_context": runtime.query_with_context,
            "emit_event": runtime.emit_event,
            "get_current_credentials": get_current_credentials,
        },
        server_clock=server_clock,
        duration_s=getattr(options.privacy_token, "tc_token_duration_s", None)
        if options.privacy_token is not None
        else None,
        num_buckets=getattr(options.privacy_token, "tc_token_num_buckets", None)
        if options.privacy_token is not None
        else None,
        sender_duration_s=getattr(
            options.privacy_token, "tc_token_sender_duration_s", None
        )
        if options.privacy_token is not None
        else None,
        sender_num_buckets=getattr(
            options.privacy_token, "tc_token_sender_num_buckets", None
        )
        if options.privacy_token is not None
        else None,
        max_duration_s=getattr(options.privacy_token, "tc_token_max_duration_s", None)
        if options.privacy_token is not None
        else None,
        get_config_overrides=lambda: {
            "duration_s": ab_props_coordinator.get_config_value("tctoken_duration"),
            "num_buckets": ab_props_coordinator.get_config_value("tctoken_num_buckets"),
            "sender_duration_s": ab_props_coordinator.get_config_value(
                "tctoken_duration_sender"
            ),
            "sender_num_buckets": ab_props_coordinator.get_config_value(
                "tctoken_num_buckets_sender"
            ),
        },
    )
    ab_props_coordinator = WaAbPropsCoordinator(
        logger=logger,
        query_with_context=runtime.query_with_context,
        props_table=WA_ABPROPS,
        resolve_name_by_code=lambda code: WA_ABPROPS_BY_CODE.get(code),
    )

    def _publish_protocol_message_to_device(
        device_jid: Any, protocol_message: Any, opts: Any
    ) -> Any:
        return message_dispatch.publish_protocol_message_to_device(
            device_jid, protocol_message, opts
        )

    def _send_newsletter_message(
        newsletter_jid: Any,
        content: Any,
        send_options: Any,
        context_info: Any,
    ) -> Any:
        return newsletter_coordinator.send(
            newsletter_jid,
            content,
            {
                "stanza_id": send_options.get("id"),
                "context_info": context_info,
                "additional_attributes": send_options.get("additional_attributes"),
            },
        )

    app_state_sync_key_protocol = create_app_state_sync_key_protocol(
        **{
            "publish_protocol_message_to_device": (_publish_protocol_message_to_device),
            "fanout_resolver": fanout_resolver,
            "get_current_credentials": get_current_credentials,
            "logger": logger,
        }
    )
    message_dispatch = WaMessageDispatchCoordinator(
        WaMessageDispatchOptions(
            logger=logger,
            emit_message_send=lambda event: runtime.emit_event("message_send", event),
            message_client=message_client,
            retry_tracker=retry_tracker,
            session_resolver=session_resolver,
            fanout_resolver=fanout_resolver,
            group_metadata_cache=group_metadata_cache,
            app_state_sync_key_protocol=app_state_sync_key_protocol,
            build_message_content=lambda content, ctx: build_media_message_content(
                media_message_build_options, content, ctx
            ),
            sender_key_manager=sender_key_manager,
            signal_protocol=signal_protocol,
            signal_store=session_store.signal,
            session_store=session_store.session,
            identity_store=session_store.identity,
            device_list_store=session_store.device_list,
            thread_store=session_store.threads,
            chat_metadata_store=session_store.chat_metadata,
            signal_device_sync=signal_device_sync,
            message_secret_store=session_store.message_secret,
            persist_all_message_secrets=bool(
                options.addons is not None
                and options.addons.persist_all_secrets is True
            ),
            get_current_credentials=get_current_credentials,
            resolve_privacy_token_node=lambda recipient_jid: (
                trusted_contact_token.resolve_token_for_message(recipient_jid)
            ),
            on_direct_message_sent=lambda recipient_jid: (
                trusted_contact_token.maybe_issue_sender_token(recipient_jid)
            ),
            send_newsletter_message=_send_newsletter_message,
            get_icdc_hash_length=lambda: ab_props_coordinator.get_config_value(
                "md_icdc_hash_length"
            ),
            mobile_message_id_format=is_mobile_primary,
            server_clock=server_clock,
        )
    )

    presence_coordinator = create_presence_coordinator(
        **{
            "send_node": lambda node: node_orchestrator.send_node(node, False),
            "get_current_credentials": get_current_credentials,
            "resolve_privacy_token_node": lambda jid: (
                trusted_contact_token.resolve_receiver_token_node(jid)
            ),
        }
    )
    peer_data_operation = create_peer_data_operation_requester(
        PeerDataOperationRequesterOptions(
            logger=logger,
            publish_protocol_message_to_device=(_publish_protocol_message_to_device),
            get_current_credentials=get_current_credentials,
            generate_outgoing_message_id=lambda: (
                message_dispatch.generate_outgoing_message_id()
            ),
            subscribe_to_protocol_message=runtime.subscribe_protocol_message,
        )
    )
    media_retry_requester = create_media_retry_requester(
        MediaRetryRequesterOptions(
            logger=logger,
            send_node=lambda node: node_orchestrator.send_node(node, False),
            get_current_credentials=get_current_credentials,
        )
    )
    message_coordinator = WaMessageCoordinator(
        WaMessageCoordinatorDeps(
            message_dispatch=message_dispatch,
            media_transfer=media_transfer,
            media_retry=media_retry_requester,
            media_upload_options=media_message_build_options,
            logger=logger,
            message_store=session_store.messages,
            message_secret_store=session_store.message_secret,
            trusted_contact_token=trusted_contact_token,
            emit_addon=lambda event: runtime.emit_event("message_addon", event),
            mex_socket=_PendingMexSocket(
                "message coordinator mex is not supported yet"
            ),
            peer_data_operation=peer_data_operation,
            is_group_history_send_enabled=lambda: ab_props_coordinator.get_config_value(
                "group_history_send"
            ),
            get_ab_prop_number=lambda name: ab_props_coordinator.get_config_value(name),
        )
    )
    retry_coordinator = WaRetryCoordinator(
        WaRetryCoordinatorOptions(
            logger=logger,
            retry_store=session_store.retry,
            signal_store=session_store.signal,
            pre_key_store=session_store.pre_key,
            session_store=session_store.session,
            sender_key_store=session_store.sender_key,
            signal_protocol=signal_protocol,
            session_resolver=session_resolver,
            signal_device_sync=signal_device_sync,
            signal_missing_pre_keys_sync=signal_missing_pre_keys_sync,
            message_client=message_client,
            send_node=runtime.send_node,
            get_current_credentials=get_current_credentials,
            resolve_user_icdc=lambda user_jid: message_dispatch.resolve_user_icdc(
                user_jid
            ),
            resolve_privacy_token_node=lambda recipient_jid: (
                trusted_contact_token.resolve_token_for_message(recipient_jid)
            ),
            peer_data_operation=peer_data_operation,
            emit_incoming_message=lambda event: runtime.handle_incoming_message_event(
                event
            ),
            is_mobile_primary=is_mobile_primary,
            get_ab_prop_number=lambda name: ab_props_coordinator.get_config_value(name),
        )
    )
    bot_coordinator = create_bot_coordinator(
        **{
            "logger": logger,
            "query_with_context": runtime.query_with_context,
            "build_message_content": lambda content: build_media_message_content(
                media_message_build_options, content
            ),
            "send_message": lambda to, content, send_options: (
                message_dispatch.send_message(to, content, send_options or {})
            ),
            "message_store": session_store.messages,
            "message_secret_store": session_store.message_secret,
            "get_current_credentials": get_current_credentials,
            "emit_bot_chunk": lambda event: runtime.emit_event(
                "message_bot_chunk", event
            ),
            "generate_sid": generate_usync_sid,
        }
    )
    app_state_sync = WaAppStateSyncClient(
        logger=logger,
        query=runtime.query,
        get_current_me_jid=lambda: (
            lambda creds: (
                creds.get("me_jid")
                if isinstance(creds, dict)
                else getattr(creds, "me_jid", None)
            )
        )(get_current_credentials()),
        default_timeout_ms=options.app_state_sync_timeout_ms,
        store=session_store.app_state,
        server_clock=server_clock,
        on_missing_keys=lambda key_ids: message_dispatch.request_app_state_sync_keys(
            key_ids
        ),
        skip_mac_verification=bool(
            options.dangerous
            and getattr(options.dangerous, "disable_app_state_mac_verification", False)
        ),
        mobile_primary=is_mobile_primary,
        send_key_share=lambda to_device_jid, keys, missing_key_ids: (
            message_dispatch.send_app_state_sync_key_share(
                to_device_jid, keys, missing_key_ids
            )
        ),
        trigger_sync=lambda: runtime.sync_app_state(),
    )

    async def _apply_own_push_name(name: str) -> None:
        credentials = get_current_credentials()
        current = (
            credentials.get("me_display_name")
            if isinstance(credentials, dict)
            else getattr(credentials, "me_display_name", None)
        )
        if current == name:
            return
        await auth_client.persist_success_attributes(
            WaSuccessPersistAttributes(me_display_name=name)
        )
        if connection_manager is not None and connection_manager.is_connected():
            await presence_coordinator.send()

    app_state_mutations = WaAppStateMutationCoordinator(
        logger=logger,
        message_store=session_store.messages,
        app_state_sync=app_state_sync,
        media_transfer=media_transfer,
        is_connected=lambda: (
            connection_manager.is_connected()
            if connection_manager is not None
            else False
        ),
        server_clock=server_clock,
        emit_snapshot_mutations=bool(
            options.chat_events is not None
            and options.chat_events.emit_snapshot_mutations is True
        ),
        emit_mutation=lambda event: runtime.emit_event("mutation", event),
        emit_mutation_send=lambda event: runtime.emit_event("mutation_send", event),
        nct_salt_sink=lambda salt: trusted_contact_token.handle_nct_salt_sync(salt),
        contact_sink=runtime.persist_contact,
        push_name_sink=lambda name: _apply_own_push_name(name),
    )
    profile_coordinator = create_profile_coordinator(
        WaProfileCoordinatorOptions(
            query_with_context=runtime.query_with_context,
            generate_sid=generate_usync_sid,
            mex_socket=_PendingMexSocket("profile mex queries are not supported yet"),
            query_lids_by_phone_jids=lambda phone_jids: (
                signal_device_sync.query_lids_by_phone_jids(phone_jids)
            ),
            mutations=app_state_mutations,
            apply_own_push_name=_apply_own_push_name,
            resolve_privacy_token_node=lambda jid: (
                trusted_contact_token.resolve_receiver_token_node(jid)
            ),
            logger=logger,
        )
    )
    status_coordinator = create_status_coordinator(
        **{
            "app_state_mutations": app_state_mutations,
            "build_message_content": lambda content: build_media_message_content(
                media_message_build_options, content
            ),
            "publish_status_message": lambda input: (
                message_dispatch.publish_status_message(input)
            ),
        }
    )
    broadcast_list_coordinator = create_broadcast_list_coordinator(
        **{
            "app_state_mutations": app_state_mutations,
            "build_message_content": lambda content: build_media_message_content(
                media_message_build_options, content
            ),
            "publish_broadcast_list_message": lambda input: (
                message_dispatch.publish_broadcast_list_message(input)
            ),
        }
    )

    connection_manager = WaConnectionManager(
        logger=logger,
        options=options,
        create_comms=lambda comms_config, comms_logger: WaComms(
            comms_config, comms_logger
        ),
        auth_client=auth_client,
        keep_alive=keep_alive,
        node_orchestrator=node_orchestrator,
        node_transport=node_transport,
        get_passive_tasks=lambda: passive_tasks,
        clear_stored_credentials=runtime.clear_stored_state,
        on_post_pair_reconnected=lambda: runtime.emit_event(
            "connection",
            {
                "status": "open",
                "reason": "connected",
                "code": None,
                "is_logout": False,
                "is_new_login": True,
            },
        ),
    )
    if media_conn_cache_fallback is not None:
        connection_manager.set_media_conn_cache(media_conn_cache_fallback)

    def _bind_connection_manager() -> None:
        nonlocal _await_server_restart_after_pairing

        def _restart() -> Any:
            manager: Any = connection_manager
            return manager.await_server_restart_after_pairing()

        _await_server_restart_after_pairing = _restart

    _bind_connection_manager()

    async def _disconnect_with_client_side_effects(
        reason: str, is_logout: bool, code: Any
    ) -> None:
        ab_props_coordinator.reset()
        offline_resume.reset()
        privacy_coordinator.stop_account_sync_refresh()
        if connection_manager is not None:
            await connection_manager.disconnect()
        runtime.emit_event(
            "connection",
            {
                "status": "close",
                "reason": reason,
                "code": code,
                "is_logout": is_logout,
                "is_new_login": False,
            },
        )

    async def _connect_with_client_side_effects(reason: str) -> None:
        runtime.resume_incoming_events()
        if connection_manager is not None:
            await connection_manager.connect(runtime.handle_incoming_frame)
        credentials = get_current_credentials()
        me_jid = (
            credentials.get("me_jid")
            if isinstance(credentials, dict)
            else getattr(credentials, "me_jid", None)
        )
        if not me_jid:
            return
        runtime.emit_event(
            "connection",
            {
                "status": "open",
                "reason": reason,
                "code": None,
                "is_logout": False,
                "is_new_login": False,
            },
        )

    async def _clear_stored_credentials_with_client_side_effects() -> None:
        if connection_manager is not None:
            await connection_manager.clear_stored_credentials()

    stream_control = create_stream_control_handler(
        **{
            "logger": logger,
            "get_comms": lambda: (
                connection_manager.get_comms()
                if connection_manager is not None
                else None
            ),
            "clear_pending_queries": lambda error: node_orchestrator.clear_pending(
                error
            ),
            "clear_media_conn_cache": lambda: (
                connection_manager.set_media_conn_cache(None)
                if connection_manager is not None
                else None
            ),
            "disconnect": _disconnect_with_client_side_effects,
            "clear_stored_credentials": (
                _clear_stored_credentials_with_client_side_effects
            ),
            "connect": _connect_with_client_side_effects,
            "handle_pairing_restart": lambda: (
                connection_manager.handle_server_restart_request()
                if connection_manager is not None
                else False
            ),
        }
    )

    async def _handle_client_dirty_bits(dirty_bits: Any) -> None:
        await handle_dirty_bits(
            _DirtySyncRuntime(
                logger=logger,
                query_with_context=runtime.query_with_context,
                get_current_credentials=get_current_credentials,
                sync_app_state=runtime.sync_app_state,
                generate_usync_sid=generate_usync_sid,
                sync_account_privacy=lambda: (
                    privacy_coordinator.refresh_from_account_sync()
                ),
                emit_blocklist=lambda blocklist: runtime.emit_event(
                    "blocklist", blocklist
                ),
                newsletter_list_subscribed=lambda: (
                    newsletter_coordinator.list_subscribed()
                ),
            ),
            dirty_bits,
        )

    incoming_message_ack_options = WaIncomingMessageAckHandlerOptions(
        **{
            "logger": logger,
            "send_node": runtime.send_node,
            "get_me_jid": lambda: (
                lambda creds: creds.get("me_jid") if isinstance(creds, dict) else None
            )(get_current_credentials()),
            "get_me_lid": lambda: (
                lambda creds: creds.get("me_lid") if isinstance(creds, dict) else None
            )(get_current_credentials()),
            "signal_protocol": signal_protocol,
            "sender_key_manager": sender_key_manager,
            "on_decrypt_failure": lambda context, error: (
                retry_coordinator.on_decrypt_failure(context, error)
            ),
            "request_placeholder_resend": lambda context: (
                retry_coordinator.on_unavailable_message(context)
            ),
            "emit_incoming_message": lambda event: (
                runtime.handle_incoming_message_event(event)
            ),
            "emit_newsletter_message_update": lambda event: runtime.emit_event(
                "newsletter_message_update", event
            ),
            "emit_unavailable_message": lambda event: runtime.emit_event(
                "message_unavailable", event
            ),
            "emit_unhandled_stanza": lambda event: runtime.emit_event(
                "debug_unhandled_stanza", event
            ),
            "emit_decrypted_payload": lambda build: (
                None
                if not runtime.has_event_listener("debug_decrypted_payload")
                else runtime.emit_event("debug_decrypted_payload", build())
            ),
        }
    )
    offline_resume = WaOfflineResumeCoordinator(
        logger=logger,
        runtime={
            "send_node": lambda node: node_orchestrator.send_node(node, False),
            "emit_offline_resume": lambda event: runtime.emit_event(
                "offline_resume", event
            ),
        },
    )
    incoming_node = WaIncomingNodeCoordinator(
        WaIncomingNodeCoordinatorOptions(
            logger=logger,
            offline_resume=offline_resume,
            runtime=SimpleNamespace(
                **{
                    "handle_stream_control_result": (
                        stream_control.handle_stream_control_result
                    ),
                    "persist_success_attributes": lambda attributes: (
                        auth_client.persist_success_attributes(
                            attributes, counts_as_login=True
                        )
                    ),
                    "emit_success_node": lambda node: runtime.emit_event(
                        "debug_connection_success", {"node": node}
                    ),
                    "update_clock_skew_from_success": lambda server_unix_seconds: (
                        connection_manager.update_clock_skew_from_success(
                            server_unix_seconds
                        )
                    ),
                    "should_warmup_media_conn": lambda: bool(
                        (
                            lambda creds: (
                                creds.get("me_jid")
                                if isinstance(creds, dict)
                                else getattr(creds, "me_jid", None)
                            )
                        )(get_current_credentials())
                        and connection_manager.is_connected()
                    ),
                    "warmup_media_conn": lambda: get_client_media_conn(
                        media_message_build_options, True
                    ),
                    "persist_routing_info": lambda routing_info: (
                        auth_client.persist_routing_info(routing_info)
                    ),
                    "try_resolve_pending_node": lambda node: (
                        node_orchestrator.try_resolve_pending(node)
                    ),
                    "handle_generic_incoming_node": lambda node: (
                        node_orchestrator.handle_incoming_node(node)
                    ),
                    "handle_incoming_iq_set_node": lambda node: (
                        auth_client.handle_incoming_iq_set(node)
                    ),
                    "handle_link_code_notification_node": lambda node: (
                        auth_client.handle_link_code_notification(node)
                    ),
                    "handle_companion_reg_refresh_notification_node": lambda node: (
                        auth_client.handle_companion_reg_refresh_notification(node)
                    ),
                    "handle_incoming_message_node": lambda node: (
                        handle_incoming_message_ack(node, incoming_message_ack_options)
                    ),
                    "send_node": runtime.send_node,
                    "handle_incoming_retry_receipt": lambda node: (
                        retry_coordinator.handle_incoming_retry_receipt(node)
                    ),
                    "handle_media_retry_notification": lambda node: (
                        media_retry_requester.handle_notification(node)
                    ),
                    "track_outbound_receipt": lambda node: (
                        retry_coordinator.track_outbound_receipt(node)
                    ),
                    "emit_incoming_receipt": lambda event: runtime.emit_event(
                        "receipt", event
                    ),
                    "emit_incoming_presence": lambda event: runtime.emit_event(
                        "presence", event
                    ),
                    "emit_incoming_chatstate": lambda event: runtime.emit_event(
                        "chatstate", event
                    ),
                    "emit_incoming_call": lambda event: runtime.emit_event(
                        "call", event
                    ),
                    "get_current_credentials": get_current_credentials,
                    "emit_incoming_failure": lambda event: runtime.emit_event(
                        "stream_failure", event
                    ),
                    "emit_incoming_error_stanza": lambda event: runtime.emit_event(
                        "stanza_error", event
                    ),
                    "emit_incoming_notification": lambda event: runtime.emit_event(
                        "debug_notification", event
                    ),
                    "emit_offline_thread_metadata": lambda event: runtime.emit_event(
                        "offline_thread_metadata", event
                    ),
                    "emit_mex_notification": lambda event: runtime.emit_event(
                        "mex_notification", event
                    ),
                    "emit_registration_code": lambda event: runtime.emit_event(
                        "mobile_registration_code", event
                    ),
                    "emit_account_takeover_notice": lambda event: runtime.emit_event(
                        "mobile_account_takeover_notice", event
                    ),
                    "emit_group_event": lambda event: runtime.emit_event(
                        "group", event
                    ),
                    "emit_business_event": lambda event: runtime.emit_event(
                        "business", event
                    ),
                    "emit_picture_event": lambda event: runtime.emit_event(
                        "picture", event
                    ),
                    "emit_unhandled_incoming_node": lambda event: runtime.emit_event(
                        "debug_unhandled_stanza", event
                    ),
                    "sync_app_state": runtime.sync_app_state,
                    "stop_comms": lambda: (
                        connection_manager.get_comms().stop_comms()
                        if connection_manager is not None
                        else None
                    ),
                    "disconnect": _disconnect_with_client_side_effects,
                    "clear_stored_credentials": (
                        _clear_stored_credentials_with_client_side_effects
                    ),
                    "parse_dirty_bits": lambda nodes: parse_dirty_bits(nodes, logger),
                    "handle_dirty_bits": _handle_client_dirty_bits,
                }
            ),
        )
    )

    async def _handle_newsletter_notification(node: BinaryNode) -> bool:
        is_newsletter_jid = _load("zapy._protocol.jid:is_newsletter_jid")

        newsletter_jid = node.attrs.get("from", "")
        if not newsletter_jid or not is_newsletter_jid(newsletter_jid):
            return False
        first_child = get_first_node_child(node)
        child_tag = first_child.tag if first_child is not None else None
        action = "live_updates" if child_tag == "live_updates" else "unknown"
        runtime.emit_event(
            "newsletter",
            {
                "raw_node": node,
                "stanza_id": node.attrs.get("id"),
                "chat_jid": newsletter_jid,
                "stanza_type": node.attrs.get("type"),
                "offline": "offline" in node.attrs,
                "newsletter_jid": newsletter_jid,
                "action": action,
                "sub_type": child_tag,
            },
        )
        if action == "live_updates":
            process_newsletter_live_updates(
                node,
                {
                    "logger": logger,
                    "emit_incoming_message": (
                        incoming_message_ack_options.emit_incoming_message
                    ),
                    "emit_newsletter_message_update": (
                        incoming_message_ack_options.emit_newsletter_message_update
                    ),
                    "emit_unhandled_stanza": (
                        incoming_message_ack_options.emit_unhandled_stanza
                    ),
                },
            )
        return False

    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="newsletter",
            prepend=True,
            handler=_handle_newsletter_notification,
        )
    )

    def _attr(obj: Any, name: str, default: Any = None) -> Any:
        if isinstance(obj, dict):
            return obj.get(name, default)
        return getattr(obj, name, default)

    async def _handle_encrypt_notification(node: BinaryNode) -> bool:
        first_child = get_first_node_child(node)
        if first_child is None:
            return False
        child_tag = first_child.tag
        if child_tag == "count":
            ack_node = build_ack_node(
                kind="notification", node=node, include_type=False
            )
            await runtime.send_node(ack_node)
            if passive_tasks is None:
                logger.warn("encrypt-count: passive tasks not available")
                return True
            try:
                await passive_tasks.handle_pre_key_low_notification()
            except Exception as error:
                logger.warn(
                    "encrypt-count: prekey upload failed",
                    {"message": str(to_error(error))},
                )
            return True
        if child_tag == "digest":
            ack_node = build_ack_node(
                kind="notification", node=node, include_type=False
            )
            await runtime.send_node(ack_node)
            if passive_tasks is None:
                logger.warn("encrypt-digest: passive tasks not available")
                return True
            try:
                await passive_tasks.handle_digest_notification()
            except Exception as error:
                logger.warn(
                    "encrypt-digest: digest sync failed",
                    {"message": str(to_error(error))},
                )
            return True
        if child_tag == "identity":
            parsed = parse_identity_change_notification(node)
            if not parsed:
                return False
            ack_node = build_ack_node(
                kind="notification", node=node, include_type=False
            )
            await runtime.send_node(ack_node)
            parse_signal_address_from_jid = _load(
                "zapy._protocol.jid:parse_signal_address_from_jid"
            )
            to_user_jid = _load("zapy._protocol.jid:to_user_jid")
            from_jid = _attr(parsed, "from_jid")
            address = parse_signal_address_from_jid(from_jid)
            if _attr(address, "device", 0) != 0:
                logger.debug(
                    "identity-change: ignoring companion device", {"jid": from_jid}
                )
                return True
            credentials = get_current_credentials()
            me_jid = _attr(credentials, "me_jid")
            if me_jid and to_user_jid(me_jid) == to_user_jid(from_jid):
                logger.error("self primary identity changed, disconnecting")
                comms = (
                    connection_manager.get_comms()
                    if connection_manager is not None
                    else None
                )
                if comms is not None:
                    comms.stop_comms()
                await _disconnect_with_client_side_effects(
                    "primary_identity_key_change", True, None
                )
                await _clear_stored_credentials_with_client_side_effects()
                return True
            old_identity = await session_store.identity.get_remote_identity(address)
            if old_identity:
                logger.info("identity-change: clearing session", {"jid": from_jid})
                await session_store.session.delete_session(address)
                user_jid = to_user_jid(from_jid)
                try:
                    await trusted_contact_token.reissue_on_identity_change(user_jid)
                except Exception as error:
                    logger.warn(
                        "identity-change: reissue tc token failed",
                        {"message": str(to_error(error))},
                    )
            runtime.emit_event(
                "debug_notification",
                {
                    "raw_node": node,
                    "stanza_id": _attr(parsed, "stanza_id"),
                    "chat_jid": from_jid,
                    "stanza_type": "encrypt",
                    "offline": "offline" in node.attrs,
                    "notification_type": "encrypt",
                    "classification": "core",
                    "details": {
                        "kind": "identity_change",
                        "display_name": _attr(parsed, "display_name"),
                        "lid": _attr(parsed, "lid"),
                        "had_previous_identity": bool(old_identity),
                    },
                },
            )
            return True
        return False

    async def _handle_account_sync_notification(node: BinaryNode) -> bool:
        if find_node_child(node, "privacy") is not None:
            privacy_coordinator.schedule_account_sync_refresh()
        username_event = parse_own_username_notification(node)
        if username_event is not None:
            runtime.emit_event("own_username", username_event)
        return False

    async def _handle_devices_notification(node: BinaryNode) -> bool:
        parsed = parse_device_notification(node)
        if not parsed:
            return False
        ack_node = build_ack_node(kind="notification", node=node, include_type=False)
        await runtime.send_node(ack_node)
        parse_signal_address_from_jid = _load(
            "zapy._protocol.jid:parse_signal_address_from_jid"
        )
        to_user_jid = _load("zapy._protocol.jid:to_user_jid")
        from_jid = _attr(parsed, "from_jid")
        user_jid = to_user_jid(from_jid)
        if _attr(parsed, "action") == "remove":
            base_address = parse_signal_address_from_jid(from_jid)
            for device in _attr(parsed, "devices") or ():
                address = {
                    "user": _attr(base_address, "user"),
                    "server": _attr(base_address, "server"),
                    "device": _attr(device, "device_id"),
                }
                try:
                    await session_store.session.delete_session(address)
                except Exception as error:
                    logger.warn(
                        "devices-notification: delete session failed",
                        {"message": str(to_error(error))},
                    )
        device_list_store = getattr(session_store, "device_list", None)
        if device_list_store is not None:
            try:
                await device_list_store.delete_user_devices(user_jid)
            except Exception as error:
                logger.warn(
                    "devices-notification: invalidate cache failed",
                    {"message": str(to_error(error))},
                )
        if _attr(parsed, "action") == "update":
            try:
                await signal_device_sync.sync_device_list([user_jid])
            except Exception as error:
                logger.warn(
                    "devices-notification: sync device list failed",
                    {"message": str(to_error(error))},
                )
        runtime.emit_event(
            "debug_notification",
            {
                "raw_node": node,
                "stanza_id": _attr(parsed, "stanza_id"),
                "chat_jid": from_jid,
                "stanza_type": "devices",
                "offline": "offline" in node.attrs,
                "notification_type": "devices",
                "classification": "core",
                "details": {
                    "kind": "device_list_change",
                    "action": _attr(parsed, "action"),
                    "devices": _attr(parsed, "devices"),
                },
            },
        )
        return True

    async def _handle_privacy_token_notification(node: BinaryNode) -> bool:
        from_jid = node.attrs.get("from") or node.attrs.get("sender_lid")
        if not from_jid:
            return False
        tokens = parse_privacy_token_notification(node)
        if not tokens:
            return False
        await trusted_contact_token.handle_incoming_token(from_jid, tokens)
        ack_node = build_ack_node(
            kind="notification", node=node, type_override="privacy_token"
        )
        await runtime.send_node(ack_node)
        return True

    async def _handle_server_notification(node: BinaryNode) -> bool:
        first_child = get_first_node_child(node)
        if first_child is None or first_child.tag != "abprops":
            return False
        ack_node = build_ack_node(kind="notification", node=node, include_type=False)
        await runtime.send_node(ack_node)
        ab_props_coordinator.sync()
        return True

    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="encrypt",
            prepend=True,
            handler=_handle_encrypt_notification,
        )
    )
    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="account_sync",
            prepend=True,
            # The stanza carries the changed category inline, but it is a
            # trigger only: the whole set is refetched instead. Observer only.
            handler=_handle_account_sync_notification,
        )
    )
    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="devices",
            prepend=True,
            handler=_handle_devices_notification,
        )
    )
    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="privacy_token",
            prepend=True,
            handler=_handle_privacy_token_notification,
        )
    )
    incoming_node.register_incoming_handler(
        WaIncomingNodeHandlerRegistration(
            tag="notification",
            subtype="server",
            prepend=True,
            handler=_handle_server_notification,
        )
    )

    passive_tasks = WaPassiveTasksCoordinator(
        logger=logger,
        signal_store=session_store.signal,
        pre_key_store=session_store.pre_key,
        signal_digest_sync=signal_digest_sync,
        signal_rotate_key=signal_rotate_key,
        runtime=_PassiveTasksRuntime(
            query_with_context=runtime.query_with_context,
            auth_client=auth_client,
            node_orchestrator=node_orchestrator,
            receipt_queue=receipt_queue,
            get_current_credentials=get_current_credentials,
            ab_props_coordinator=ab_props_coordinator,
            mark_online_on_connect=bool(options.mark_online_on_connect),
        ),
        mobile_primary=is_mobile_primary,
        app_state_sync=app_state_sync,
    )
    low_level_coordinator = create_low_level_coordinator(
        **{
            "logger": logger,
            "node_orchestrator": node_orchestrator,
            "incoming_node": incoming_node,
            "receipt_queue": receipt_queue,
            "is_connected": lambda: (
                connection_manager.is_connected()
                if connection_manager is not None
                else False
            ),
            "default_iq_timeout_ms": options.iq_timeout_ms,
        }
    )

    if is_mobile_primary():
        raise NotImplementedError(
            "mobile transport (WaMobile*) is an explicit non-goal; "
            "use the web companion path"
        )
    mobile_coordinator = None

    return WaClientDependencies(
        node_transport=node_transport,
        node_orchestrator=node_orchestrator,
        keep_alive=keep_alive,
        media_transfer=media_transfer,
        media_message_build_options=media_message_build_options,
        message_client=message_client,
        sender_key_manager=sender_key_manager,
        signal_protocol=signal_protocol,
        signal_digest_sync=signal_digest_sync,
        signal_device_sync=signal_device_sync,
        signal_identity_sync=signal_identity_sync,
        signal_missing_pre_keys_sync=signal_missing_pre_keys_sync,
        signal_rotate_key=signal_rotate_key,
        signal_session_sync=signal_session_sync,
        session_resolver=session_resolver,
        auth_client=auth_client,
        message_dispatch=message_dispatch,
        message_coordinator=message_coordinator,
        presence_coordinator=presence_coordinator,
        retry_coordinator=retry_coordinator,
        app_state_sync=app_state_sync,
        chat_coordinator=app_state_mutations,
        stream_control=stream_control,
        incoming_node=incoming_node,
        low_level_coordinator=low_level_coordinator,
        passive_tasks=passive_tasks,
        group_coordinator=group_coordinator,
        status_coordinator=status_coordinator,
        broadcast_list_coordinator=broadcast_list_coordinator,
        newsletter_coordinator=newsletter_coordinator,
        privacy_coordinator=privacy_coordinator,
        profile_coordinator=profile_coordinator,
        business_coordinator=business_coordinator,
        bot_coordinator=bot_coordinator,
        email_coordinator=email_coordinator,
        receipt_queue=receipt_queue,
        connection_manager=connection_manager,
        trusted_contact_token=trusted_contact_token,
        ab_props_coordinator=ab_props_coordinator,
        peer_data_operation=peer_data_operation,
        mobile_coordinator=mobile_coordinator,
        is_mobile_primary=is_mobile_primary,
    )
