"""Top-level WhatsApp client (mirrors ``src/client/WaClient.ts``).

Owns the transport, auth, signal and per-feature coordinators (exposed via
getters) and re-emits every :data:`WA_CLIENT_EVENT_NAMES` event. Coordinator,
persistence, plugin and protocol-helper modules owned by sibling workers are
loaded lazily (see :mod:`zapy._client.factory`) so this module stays
importable until they land.
"""

from __future__ import annotations

import asyncio
import importlib
from collections.abc import Awaitable, Callable
from typing import Any

from zapy._client.plugins.install import WaClientPluginInstallInput
from zapy._infra.log import Logger, get_logger
from zapy._transport.node.query import assert_iq_result, query_with_context
from zapy._transport.types import BinaryNode

from zapy._client.factory import (
    WaClientBuildRuntime,
    WaClientDependencies,
    build_wa_client_dependencies,
    resolve_wa_client_base,
)
from zapy._client.types import (
    WaClientOptions,
    WaIgnoreKey,
    WaIgnoreKeyPredicate,
    WaIncomingMessageEvent,
)

__all__ = ["WaClient"]

# Sync-related protocol traffic that is logged and dropped (mirrors the
# oracle's ``SYNC_RELATED_PROTOCOL_TYPES``; resolved from the generated
# protobuf enum at runtime).
_SYNC_RELATED_PROTOCOL_TYPE_NAMES: tuple[str, ...] = (
    "APP_STATE_SYNC_KEY_REQUEST",
    "APP_STATE_FATAL_EXCEPTION_NOTIFICATION",
    "PEER_DATA_OPERATION_REQUEST_MESSAGE",
    "PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE",
)

_HISTORY_SYNC_NOTIFICATION = "HISTORY_SYNC_NOTIFICATION"
_APP_STATE_SYNC_KEY_REQUEST = "APP_STATE_SYNC_KEY_REQUEST"
_APP_STATE_SYNC_KEY_SHARE = "APP_STATE_SYNC_KEY_SHARE"
_EPHEMERAL_SETTING = "EPHEMERAL_SETTING"


def _load(symbol_path: str) -> Any:
    """Import ``module:attr`` lazily (sibling modules land separately)."""
    module_name, _, attr = symbol_path.partition(":")
    return getattr(importlib.import_module(module_name), attr)


_protocol_type_cache: dict[str, int] = {}


def _protocol_type_value(name: str) -> int | None:
    """Numeric ``ProtocolMessage.Type`` value, read from generated bindings."""
    if name in _protocol_type_cache:
        return _protocol_type_cache[name]
    try:
        from zapy._proto import WAProto_pb2

        value = int(WAProto_pb2.Message.ProtocolMessage.Type.Value(name))
    except Exception:
        return None
    _protocol_type_cache[name] = value
    return value


def _get(obj: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from a dataclass/attribute object or a mapping."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _to_error(error: Any) -> Exception:
    if isinstance(error, Exception):
        return error
    return Exception(str(error))


class _EventEmitter:
    """Node ``EventEmitter`` semantics: sync dispatch, listener order."""

    def __init__(self) -> None:
        self._listeners: dict[str, list[Callable[..., Any]]] = {}

    def on(self, event: str, listener: Callable[..., Any]) -> None:
        self._listeners.setdefault(event, []).append(listener)

    def once(self, event: str, listener: Callable[..., Any]) -> None:
        def wrapper(*args: Any, **kwargs: Any) -> None:
            self.off(event, wrapper)
            listener(*args, **kwargs)

        self._listeners.setdefault(event, []).append(wrapper)

    def off(self, event: str, listener: Callable[..., Any]) -> None:
        listeners = self._listeners.get(event)
        if listeners:
            try:
                listeners.remove(listener)
            except ValueError:
                pass

    def emit(self, event: str, *args: Any) -> bool:
        listeners = list(self._listeners.get(event, ()))
        for listener in listeners:
            listener(*args)
        return bool(listeners)

    def listener_count(self, event: str) -> int:
        return len(self._listeners.get(event, ()))


class WaClient:
    """Top-level WhatsApp client (mirrors ``WaClient``).

    Lifecycle: construct with :class:`WaClientOptions`, call
    :meth:`connect`, react to ``connection``/``auth_qr``/``auth_pairing_code``
    events, then drive the session through the coordinator getters. Call
    :meth:`disconnect` to shut down cleanly or :meth:`logout` to remove the
    companion device.
    """

    def __init__(self, options: WaClientOptions, logger: Logger | None = None) -> None:
        self._emitter = _EventEmitter()
        base = resolve_wa_client_base(options, logger or get_logger(__name__))
        self._options: WaClientOptions = base.options
        self._logger: Logger = base.logger
        self._stores: Any = base.session_store
        WriteBehindPersistence = _load(
            "zapy._client.persistence.write_behind_persistence:WriteBehindPersistence"
        )
        WriteBehindStores = _load(
            "zapy._client.persistence.write_behind_persistence:WriteBehindStores"
        )
        WaEphemeralObserverOptions = _load(
            "zapy._client.persistence.ephemeral_setting:WaEphemeralObserverOptions"
        )
        self._write_behind: Any = WriteBehindPersistence(
            WriteBehindStores(
                message_store=self._stores.messages,
                thread_store=self._stores.threads,
                contact_store=self._stores.contacts,
            ),
            self._logger,
            self._options.write_behind,
        )
        create_ephemeral_observer = _load(
            "zapy._client.persistence.ephemeral_setting:create_ephemeral_observer"
        )
        self._observe_ephemeral_setting: Callable[[Any], None] = (
            create_ephemeral_observer(
                WaEphemeralObserverOptions(
                    logger=self._logger,
                    chat_metadata_store=self._stores.chat_metadata,
                )
            )
        )
        self._connect_promise: asyncio.Task[None] | None = None
        self._accepting_incoming_events = True
        self._active_incoming_handlers = 0
        self._incoming_handlers_drained_waiters: list[Callable[..., None]] = []
        self._dispose_plugins: Callable[[], Awaitable[None]] | None = None

        async def _send_node(node: BinaryNode) -> None:
            await self._deps.low_level_coordinator.send_node(node)

        async def _runtime_query(
            node: BinaryNode,
            timeout_ms: float | None = None,
            query_options: Any = None,
        ) -> BinaryNode:
            result: BinaryNode = await self._deps.low_level_coordinator.query(
                node, timeout_ms, query_options
            )
            return result

        runtime = WaClientBuildRuntime(
            send_node=_send_node,
            query=_runtime_query,
            query_with_context=self._query_with_context,
            sync_app_state=lambda: self._deps.chat_coordinator.sync(),
            sync_app_state_with_options=lambda sync_options=None: (
                self._deps.chat_coordinator.sync(sync_options)
            ),
            emit_event=self.emit,
            has_event_listener=lambda event: self.listener_count(event) > 0,
            handle_incoming_message_event=self._handle_incoming_message_event,
            handle_error=self._handle_error,
            handle_incoming_frame=self._handle_incoming_frame,
            clear_stored_state=self._clear_stored_state,
            resume_incoming_events=self._resume_incoming_events,
            subscribe_protocol_message=self._subscribe_protocol_message,
            persist_contact=lambda record: self._write_behind.persist_contact(record),
        )
        self._deps: WaClientDependencies = build_wa_client_dependencies(base, runtime)
        self._app_state_sync: Any = self._deps.app_state_sync
        self._media_transfer: Any = self._deps.media_transfer
        self._plugin_install_input = WaClientPluginInstallInput(
            options=self._options,
            logger=self._logger,
            stores=self._stores,
            deps=self._deps,
            query_with_context=self._query_with_context,
        )
        self._install_plugins()
        self._bind_node_transport_events()
        self.on(
            "connection",
            lambda event: self._maybe_recover_client_too_old(event),
        )
        self.on(
            "connection",
            lambda event: self._maybe_reconcile_companions(event),
        )

    # -- events --------------------------------------------------------

    def on(self, event: str, listener: Callable[..., Any]) -> WaClient:
        """Subscribe to an event (mirrors ``EventEmitter#on``)."""
        self._emitter.on(event, listener)
        return self

    def once(self, event: str, listener: Callable[..., Any]) -> WaClient:
        """Subscribe for a single emission (mirrors ``EventEmitter#once``)."""
        self._emitter.once(event, listener)
        return self

    def off(self, event: str, listener: Callable[..., Any]) -> WaClient:
        """Unsubscribe (mirrors ``EventEmitter#off``)."""
        self._emitter.off(event, listener)
        return self

    def emit(self, event: str, *args: Any) -> bool:
        """Emit an event payload to local listeners synchronously."""
        return self._emitter.emit(event, *args)

    def listener_count(self, event: str) -> int:
        """Number of listeners registered for ``event``."""
        return self._emitter.listener_count(event)

    # -- state ---------------------------------------------------------

    def get_state(self) -> Any:
        """Auth state snapshot (credentials, registration, connection flag)."""
        connected = self._deps.connection_manager.is_connected()
        self._logger.trace("wa client state requested", {"connected": connected})
        return self._deps.auth_client.get_state(connected)

    def get_credentials(self) -> Any:
        """Persisted credentials, or ``None`` before pairing."""
        return self._deps.auth_client.get_current_credentials()

    def get_clock_skew_ms(self) -> float | None:
        """Measured server clock skew in ms, or ``None`` before handshake."""
        skew: Any = self._deps.connection_manager.get_clock_skew_ms()
        return float(skew) if skew is not None else None

    # -- lifecycle -----------------------------------------------------

    async def connect(self) -> None:
        """Open the transport and run the noise/auth handshake.

        A call in flight is reused. Pairing prompts surface via the
        ``auth_qr`` / ``auth_pairing_code`` events while this awaits.
        """
        if self._connect_promise is not None:
            self._logger.trace("wa client connect already in-flight")
            return await self._connect_promise
        if self._dispose_plugins is None:
            self._install_plugins()
        self._write_behind.restart()
        self._accepting_incoming_events = True

        async def _run() -> None:
            await self._deps.connection_manager.connect(self._handle_incoming_frame)
            credentials = self._deps.auth_client.get_current_credentials()
            if _get(credentials, "me_jid") is None:
                return
            self.emit(
                "connection",
                {
                    "status": "open",
                    "reason": "connected",
                    "code": None,
                    "is_logout": False,
                    "is_new_login": False,
                },
            )

        task = asyncio.ensure_future(_run())

        def _clear(_task: asyncio.Task[None]) -> None:
            self._connect_promise = None

        task.add_done_callback(_clear)
        self._connect_promise = task
        await task

    async def disconnect(self) -> None:
        """Close the transport gracefully (mirrors ``disconnect``).

        Pauses incoming events, flushes write-behind persistence, disposes
        plugins and emits ``connection`` close with reason
        ``client_disconnected``. No auto-reconnect.
        """
        self._deps.privacy_coordinator.stop_account_sync_refresh()
        await self._pause_incoming_events_and_wait_drain()
        write_behind_options = _get(self._options, "write_behind")
        flush_timeout = (
            _get(write_behind_options, "flush_timeout_ms")
            if write_behind_options is not None
            else None
        )
        flush = await self._write_behind.flush(flush_timeout)
        if _get(flush, "remaining", 0) > 0:
            self._logger.warn(
                "disconnect continuing with pending write-behind entries",
                {"remaining": _get(flush, "remaining")},
            )
        if self._dispose_plugins is not None:
            dispose = self._dispose_plugins
            self._dispose_plugins = None
            await dispose()
        await self._deps.connection_manager.disconnect()
        self.emit(
            "connection",
            {
                "status": "close",
                "reason": "client_disconnected",
                "code": None,
                "is_logout": False,
                "is_new_login": False,
            },
        )

    def ignore_key(
        self, ignore: WaIgnoreKey | WaIgnoreKeyPredicate
    ) -> Callable[[], None]:
        """Drop matching inbound stanzas before any handler runs.

        Accepts a descriptor or a predicate; ``category='peer'`` protocol
        traffic between our own devices is never dropped. Returns an
        ``unregister`` function.
        """
        create_ignore_key_filter = _load(
            "zapy._client.messaging.ignore_key:create_ignore_key_filter"
        )
        validate_ignore_key = _load(
            "zapy._client.messaging.ignore_key:validate_ignore_key"
        )
        if not callable(ignore):
            validate_ignore_key(ignore)
        key_filter = create_ignore_key_filter(
            ignore,
            lambda: self._deps.auth_client.get_current_credentials(),
        )
        unregister: Callable[[], None] = (
            self._deps.incoming_node.register_incoming_stanza_filter(key_filter)
        )
        return unregister

    # -- coordinator getters -------------------------------------------

    @property
    def auth(self) -> Any:
        """Auth client: pairing, credentials, registration state."""
        return self._deps.auth_client

    @property
    def message(self) -> Any:
        """Message coordinator: send/receive, receipts, addons, media."""
        return self._deps.message_coordinator

    @property
    def presence(self) -> Any:
        """Presence coordinator: own/peer presence subscriptions."""
        return self._deps.presence_coordinator

    @property
    def lowlevel(self) -> Any:
        """Low-level coordinator: raw node send/query escape hatch."""
        return self._deps.low_level_coordinator

    @property
    def chat(self) -> Any:
        """App-state mutation coordinator: chat-side settings."""
        return self._deps.chat_coordinator

    @property
    def group(self) -> Any:
        """Group coordinator: create/query/manage groups and communities."""
        return self._deps.group_coordinator

    @property
    def status(self) -> Any:
        """Status coordinator: status broadcast send and reactions."""
        return self._deps.status_coordinator

    @property
    def broadcast_list(self) -> Any:
        """Broadcast-list coordinator (business-only writes)."""
        return self._deps.broadcast_list_coordinator

    @property
    def newsletter(self) -> Any:
        """Newsletter coordinator: channels create/query/follow/admin/send."""
        return self._deps.newsletter_coordinator

    @property
    def privacy(self) -> Any:
        """Privacy coordinator: categories, blocklist, disallowed list."""
        return self._deps.privacy_coordinator

    @property
    def profile(self) -> Any:
        """Profile coordinator: own/peer profile fields."""
        return self._deps.profile_coordinator

    @property
    def business(self) -> Any:
        """Business coordinator (writes are business-only)."""
        return self._deps.business_coordinator

    @property
    def bot(self) -> Any:
        """Bot coordinator: Meta-AI bot profiles, prompt/chunk decryption."""
        return self._deps.bot_coordinator

    @property
    def email(self) -> Any:
        """Email coordinator (mobile-only; every method throws otherwise)."""
        return self._deps.email_coordinator

    @property
    def mobile(self) -> Any:
        """Mobile coordinator: host/manage linked companion devices."""
        return self._deps.mobile_coordinator

    async def logout(self, reason: str = "user_initiated") -> None:
        """Unpair this companion device by removing it server-side.

        Throws when no ``meJid`` is present. Does not disconnect or clear
        local stores itself; the server-initiated close (``is_logout``)
        wipes persisted state honoring ``logout_store_clear``.
        """
        credentials = self._deps.auth_client.get_current_credentials()
        me_jid = _get(credentials, "me_jid")
        if not me_jid:
            raise ValueError("cannot logout: client is not authenticated")
        normalize_device_jid = _load("zapy._protocol.jid:normalize_device_jid")
        build_remove_companion_device_iq = _load(
            "zapy._transport.node.builders.device:build_remove_companion_device_iq"
        )
        device_jid = normalize_device_jid(me_jid)
        node = build_remove_companion_device_iq(device_jid, reason)
        result = await self._query_with_context(
            "client.logout", node, None, {"jid": device_jid, "reason": reason}
        )
        assert_iq_result(result, "client.logout")

    # -- internals -----------------------------------------------------

    def _install_plugins(self) -> None:
        install_plugins = _load(
            "zapy._client.plugins.install:install_wa_client_plugins"
        )
        self._dispose_plugins = install_plugins(
            self,
            self._plugin_install_input,
            list(self._options.plugins),
        )

    def _maybe_recover_client_too_old(self, event: Any) -> None:
        status = _get(event, "status")
        reason = _get(event, "reason")
        if status != "close" or not self._options.recover_from_client_too_old:
            return
        if reason != "failure_client_too_old":
            return
        self._logger.warn(
            "wa rejected the connect with client_too_old: the zapy default "
            "WA version is outdated. Auto-recovering by fetching the current "
            "version from the public source – please upgrade zapy so the "
            "shipped default catches up."
        )

        async def _recover() -> None:
            try:
                if self._connect_promise is not None:
                    try:
                        await self._connect_promise
                    except Exception:
                        pass
                is_mobile = bool(self._deps.is_mobile_primary())
                if is_mobile:
                    fetch_latest = _load(
                        "zapy._transport.wa_version_fetcher:"
                        "fetch_latest_wa_mobile_version"
                    )
                else:
                    fetch_latest = _load(
                        "zapy._transport.wa_version_fetcher:fetch_latest_wa_web_version"
                    )
                latest = await fetch_latest()
                version = _get(latest, "version")
                self._logger.info(
                    "client_too_old auto-recover: reconnecting",
                    {
                        "transport": "mobile" if is_mobile else "web",
                        "version": version,
                    },
                )
                if is_mobile:
                    self._deps.auth_client.set_next_connect_mobile_app_version(version)
                else:
                    self._deps.auth_client.set_next_connect_version(version)
                await self.connect()
            except Exception as error:
                err = _to_error(error)
                self._logger.warn(
                    "client_too_old auto-recover failed",
                    {"message": str(err)},
                )

        asyncio.ensure_future(_recover())

    def _maybe_reconcile_companions(self, event: Any) -> None:
        if _get(event, "status") != "open":
            return

        async def _reconcile() -> None:
            try:
                await self._deps.mobile_coordinator.reconcile_companions()
            except Exception as error:
                self._logger.debug(
                    "companion reconcile on connect failed",
                    {"message": str(_to_error(error))},
                )

        asyncio.ensure_future(_reconcile())

    def _bind_node_transport_events(self) -> None:
        transport = self._deps.node_transport
        transport.on(
            "frame_in",
            lambda frame: self.emit("debug_transport_frame_in", {"frame": frame}),
        )
        transport.on(
            "frame_out",
            lambda frame: self.emit("debug_transport_frame_out", {"frame": frame}),
        )
        transport.on(
            "node_in",
            lambda node, frame: self.emit(
                "debug_transport_node_in", {"node": node, "frame": frame}
            ),
        )
        transport.on(
            "node_out",
            lambda node, frame: self.emit(
                "debug_transport_node_out", {"node": node, "frame": frame}
            ),
        )

        def _on_decode_error(error: Exception, frame: bytes) -> None:
            self.emit("debug_transport_decode_error", {"error": error, "frame": frame})
            self._handle_error(error)

        transport.on("decode_error", _on_decode_error)

    def _subscribe_protocol_message(
        self, handler: Callable[[Any], None]
    ) -> Callable[[], None]:
        self.on("message_protocol", handler)

        def _unsubscribe() -> None:
            self.off("message_protocol", handler)

        return _unsubscribe

    def _resume_incoming_events(self) -> None:
        self._accepting_incoming_events = True

    def _try_enter_incoming_handler(self) -> bool:
        if not self._accepting_incoming_events:
            return False
        self._active_incoming_handlers += 1
        if self._accepting_incoming_events:
            return True
        self._leave_incoming_handler()
        return False

    def _leave_incoming_handler(self) -> None:
        if self._active_incoming_handlers <= 0:
            return
        self._active_incoming_handlers -= 1
        if self._active_incoming_handlers == 0:
            self._notify_incoming_handlers_drained()

    async def _pause_incoming_events_and_wait_drain(self) -> None:
        self._accepting_incoming_events = False
        if self._active_incoming_handlers == 0:
            return
        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()
        self._incoming_handlers_drained_waiters.append(future.set_result)
        await future

    def _notify_incoming_handlers_drained(self) -> None:
        waiters = self._incoming_handlers_drained_waiters
        if not waiters:
            return
        self._incoming_handlers_drained_waiters = []
        for resolve in waiters:
            resolve(None)

    def _handle_error(self, error: Exception) -> None:
        self._logger.error("wa client error", {"message": str(error)})
        self.emit("debug_client_error", {"error": error})

    async def _query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode:
        resolved_timeout = timeout_ms
        if resolved_timeout is None:
            resolved_timeout = self._options.iq_timeout_ms
        if resolved_timeout is None:
            resolved_timeout = 15_000

        async def _query(query_node: BinaryNode, query_timeout_ms: float) -> BinaryNode:
            inner: BinaryNode = await self._deps.low_level_coordinator.query(
                query_node, query_timeout_ms, options or {}
            )
            return inner

        result: BinaryNode = await query_with_context(
            _query,
            self._logger,
            context,
            node,
            resolved_timeout,
            context_data,
        )
        return result

    async def _handle_incoming_frame(self, frame: bytes) -> None:
        try:
            await self._deps.node_transport.dispatch_incoming_frame(
                frame,
                lambda node: self._deps.incoming_node.handle_incoming_node(node),
            )
        except Exception as error:
            self._handle_error(_to_error(error))

    async def _handle_incoming_message_event(
        self, event: WaIncomingMessageEvent | dict[str, Any]
    ) -> None:
        if not self._try_enter_incoming_handler():
            return
        try:
            self.emit("message", event)
            self._observe_ephemeral_setting(event)
            persist_incoming_mailbox_entities = _load(
                "zapy._client.persistence.mailbox:persist_incoming_mailbox_entities"
            )
            persist_incoming_mailbox_entities(
                {
                    "logger": self._logger,
                    "write_behind": self._write_behind,
                    "message_secret_store": self._stores.message_secret,
                    "persist_all_secrets": bool(
                        self._options.addons is not None
                        and self._options.addons.persist_all_secrets is True
                    ),
                    "event": event,
                }
            )
            message = _get(event, "message")
            addons = self._options.addons
            if (addons is None or addons.auto_decrypt is not False) and message:
                try:
                    await self._deps.message_coordinator.try_decrypt_addon(event)
                except Exception as error:
                    self._logger.warn(
                        "addon auto-decrypt failed",
                        {
                            "id": _get(_get(event, "key"), "id"),
                            "message": str(_to_error(error)),
                        },
                    )
            if message:
                try:
                    await self._deps.bot_coordinator.try_decrypt_chunk(event)
                except Exception as error:
                    self._logger.warn(
                        "bot chunk auto-decrypt failed",
                        {
                            "id": _get(_get(event, "key"), "id"),
                            "message": str(_to_error(error)),
                        },
                    )
            history = self._options.history
            key = _get(event, "key") or {}
            if (
                history is not None
                and history.group_bundles is True
                and message
                and not _get(key, "from_me", False)
            ):
                self._try_process_group_history_bundle(event, message, key)
            protocol_message = _get(message, "protocol_message")
            if protocol_message is None:
                return
            protocol_event = (
                {
                    **(event if isinstance(event, dict) else {}),
                    "protocol_message": protocol_message,
                }
                if isinstance(event, dict)
                else event
            )
            self.emit("message_protocol", protocol_event)
            protocol_type = _get(protocol_message, "type")
            if protocol_type is None:
                self._logger.debug(
                    "incoming protocol message without type",
                    {
                        "id": _get(key, "id"),
                        "from": _get(key, "remote_jid"),
                    },
                )
                return
            if protocol_type == _protocol_type_value(_APP_STATE_SYNC_KEY_REQUEST):
                await self._app_state_sync.handle_incoming_key_request(
                    key, protocol_message
                )
                return
            if protocol_type == _protocol_type_value(_APP_STATE_SYNC_KEY_SHARE):
                await self._app_state_sync.handle_incoming_key_share(
                    key, protocol_message
                )
                return
            if protocol_type == _protocol_type_value(_HISTORY_SYNC_NOTIFICATION):
                history_notification = _get(
                    protocol_message, "history_sync_notification"
                )
                if history_notification is None:
                    return
                await self._handle_history_sync_notification(
                    event, key, history_notification
                )
                return
            if protocol_type == _protocol_type_value(_EPHEMERAL_SETTING):
                persist_incoming_ephemeral_setting = _load(
                    "zapy._client.persistence.ephemeral_setting:"
                    "persist_incoming_ephemeral_setting"
                )
                persist_incoming_ephemeral_setting(
                    {
                        "logger": self._logger,
                        "write_behind": self._write_behind,
                        "chat_metadata_store": self._stores.chat_metadata,
                        "event": event,
                        "protocol_message": protocol_message,
                    }
                )
                return
            sync_related = {
                _protocol_type_value(name) for name in _SYNC_RELATED_PROTOCOL_TYPE_NAMES
            }
            if protocol_type in sync_related:
                self._logger.info(
                    "incoming sync-related protocol message",
                    {
                        "id": _get(key, "id"),
                        "from": _get(key, "remote_jid"),
                        "protocol_type": protocol_type,
                    },
                )
                return
            self._logger.debug(
                "incoming protocol message received",
                {
                    "id": _get(key, "id"),
                    "from": _get(key, "remote_jid"),
                    "protocol_type": protocol_type,
                },
            )
        finally:
            self._leave_incoming_handler()

    async def _handle_history_sync_notification(
        self, event: Any, key: Any, history_notification: Any
    ) -> None:
        peer_remote_jid = _get(key, "remote_jid")
        peer_stanza_id = _get(key, "id")

        async def _send_receipt() -> None:
            try:
                await self.message.send_receipt(
                    peer_remote_jid,
                    peer_stanza_id,
                    {"type": "hist_sync"},
                )
            except Exception as error:
                self._logger.warn(
                    "failed to send hist_sync receipt",
                    {
                        "id": peer_stanza_id,
                        "to": peer_remote_jid,
                        "message": str(_to_error(error)),
                    },
                )

        send_receipt = _send_receipt if peer_remote_jid and peer_stanza_id else None
        history = self._options.history
        if history is not None and history.enabled is False:
            if send_receipt is not None:
                await send_receipt()
            return
        run_history_sync_notification = _load(
            "zapy._client.persistence.history_sync:run_history_sync_notification"
        )
        credentials = self._deps.auth_client.get_current_credentials()
        await run_history_sync_notification(
            {
                "logger": self._logger,
                "media_transfer": self._media_transfer,
                "chat_metadata_store": self._stores.chat_metadata,
                "write_behind": self._write_behind,
                "chunk_id": _get(key, "id"),
                "sink": history.sink if history is not None else None,
                "emit_event": self.emit,
                "on_privacy_tokens": lambda conversations: (
                    self._deps.trusted_contact_token.hydrate_from_history_sync(
                        conversations
                    )
                ),
                "on_nct_salt": lambda salt: (
                    self._deps.trusted_contact_token.hydrate_nct_salt_from_history_sync(
                        salt
                    )
                ),
                "on_processed": send_receipt,
                "me_jid": _get(credentials, "me_jid"),
            },
            history_notification,
        )

    def _try_process_group_history_bundle(
        self, event: Any, message: Any, key: Any
    ) -> None:
        unwrap_message = _load("zapy._message.encode.content:unwrap_message")
        bundle = _get(
            unwrap_message(message if isinstance(message, dict) else {}),
            "message_history_bundle",
        )
        group_jid = _get(key, "remote_jid")
        if not bundle or not group_jid:
            return
        if not self._try_enter_incoming_handler():
            return
        credentials = self._deps.auth_client.get_current_credentials()
        run_group_history_bundle = _load(
            "zapy._client.persistence.group_history:run_group_history_bundle"
        )

        async def _run() -> None:
            try:
                get_ab_prop_number = getattr(
                    self._deps.ab_props_coordinator, "get_config_value", None
                )
                await run_group_history_bundle(
                    {
                        "logger": self._logger,
                        "media_transfer": self._media_transfer,
                        "write_behind": self._write_behind,
                        "emit_event": self.emit,
                        "me_jid": _get(credentials, "me_jid"),
                        "me_lid": _get(credentials, "me_lid"),
                        "get_ab_prop_number": get_ab_prop_number,
                    },
                    {
                        "bundle": bundle,
                        "group_jid": group_jid,
                        "sender_jid": _get(key, "participant"),
                        "bundle_message_id": _get(key, "id"),
                        "sent_at_seconds": _get(event, "timestamp_seconds"),
                    },
                )
            finally:
                self._leave_incoming_handler()

        asyncio.ensure_future(_run())

    async def _clear_stored_state(self) -> None:
        await self._pause_incoming_events_and_wait_drain()
        write_behind_options = _get(self._options, "write_behind")
        flush_timeout = (
            _get(write_behind_options, "flush_timeout_ms")
            if write_behind_options is not None
            else None
        )
        destroyed = await self._write_behind.destroy(flush_timeout)
        if _get(destroyed, "remaining", 0) > 0:
            raise ValueError(
                "clear stored state aborted: write-behind did not fully drain "
                f"(remaining={_get(destroyed, 'remaining')})"
            )
        dangling = self._deps.receipt_queue.take()
        if dangling:
            self._logger.debug(
                "cleared dangling receipts while clearing stored state",
                {"count": len(dangling)},
            )

        def _should_clear(name: str) -> bool:
            clear = self._options.logout_store_clear
            if clear is None:
                return name not in ("messages", "threads", "contacts")
            explicit = getattr(clear, name, None)
            if explicit is not None:
                return bool(explicit)
            return name not in ("messages", "threads", "contacts")

        stores = self._stores
        deps = self._deps
        if _should_clear("auth"):
            await deps.auth_client.clear_stored_credentials()
        if _should_clear("app_state"):
            await stores.app_state.clear()
        if _should_clear("contacts"):
            await stores.contacts.clear()
        if _should_clear("messages"):
            await stores.messages.clear()
        if _should_clear("message_secret"):
            await stores.message_secret.clear()
        if _should_clear("group_metadata"):
            await stores.group_metadata.clear()
        if _should_clear("device_list"):
            await stores.device_list.clear()
        if _should_clear("retry"):
            await stores.retry.clear()
        if _should_clear("signal"):
            await stores.signal.clear()
        if _should_clear("pre_key"):
            await stores.pre_key.clear()
        if _should_clear("session"):
            await stores.session.clear()
        if _should_clear("identity"):
            await stores.identity.clear()
        if _should_clear("sender_key"):
            await stores.sender_key.clear()
        if _should_clear("threads"):
            await stores.threads.clear()
        if _should_clear("privacy_token"):
            await stores.privacy_token.clear()
