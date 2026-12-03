"""Auth + pairing lifecycle owner (mirrors ``WaAuthClient``).

Construct with options + dependencies, call
:meth:`WaAuthClient.load_or_create_credentials` to bring credentials online,
then follow the QR flow (``on_qr``) or :meth:`request_pairing_code`.
"""

from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from zapy._auth.credentials_flow import (
    build_comms_config,
    load_or_create_credentials,
    persist_credentials,
)
from zapy._auth.pairing.flow import (
    PairingAuthStore,
    WaPairingDeviceInfo,
    WaPairingFlow,
    WaPairingFlowCallbacks,
    WaPairingFlowOptions,
)
from zapy._auth.pairing.qr_flow import WaQrFlow
from zapy._auth.pairing.shortcake_flow import (
    WaShortcakeAssertionSigner,
    WaShortcakeFlow,
    WaShortcakeFlowOptions,
)
from zapy._auth.types import (
    WaAuthClientOptions,
    WaAuthCredentials,
    WaAuthSocketOptions,
    WaSuccessPersistAttributes,
)
from zapy._infra.log import Logger
from zapy._protocol.device_identity import (
    WaDeviceIdentityOptions,
    resolve_wa_device_identity,
)
from zapy._protocol.notification import WA_NOTIFICATION_TYPES
from zapy._store.contracts import WaAuthStore, WaPreKeyStore, WaSignalStore
from zapy._transport.comms import WaCommsConfig
from zapy._transport.node.builders.global_ import build_ack_node
from zapy._transport.noise.client_payload import resolve_device_props_platform_type
from zapy._transport.types import BinaryNode
from zapy._util.bytes import uint8_equal
from zapy._util.primitives import to_error

_MOBILE_UNSUPPORTED = (
    "mobile transport is not supported by zapy (explicit non-goal); "
    "use the web companion path"
)


class AuthClientSocket(Protocol):
    """Node send/query surface as the auth client needs it."""

    async def send_node(self, node: BinaryNode) -> None: ...
    async def query(
        self, node: BinaryNode, timeout_ms: float | None = ...
    ) -> BinaryNode: ...


@dataclass
class WaAuthClientCallbacks:
    """User-visible auth events (mirrors the TS inline callbacks)."""

    on_qr: Callable[[str, float], Any] | None = None
    on_pairing_code: Callable[[str], Any] | None = None
    on_pairing_refresh: Callable[[bool], Any] | None = None
    on_paired: Callable[[WaAuthCredentials], Any] | None = None
    on_error: Callable[[Exception], Any] | None = None
    on_passkey_required: Callable[[bool], Any] | None = None
    sign_passkey_assertion: WaShortcakeAssertionSigner | None = None


@dataclass
class WaAuthClientDeps:
    """Runtime dependencies (mirrors ``WaAuthClientDeps``)."""

    logger: Logger
    auth_store: WaAuthStore
    signal_store: WaSignalStore
    pre_key_store: WaPreKeyStore
    socket: AuthClientSocket
    is_connected: Callable[[], bool] | None = None
    callbacks: WaAuthClientCallbacks | None = None


@dataclass
class WaAuthClientState:
    """Snapshot of auth readiness flags."""

    connected: bool
    registered: bool
    has_qr: bool
    has_pairing_code: bool


_T = TypeVar("_T")


class WaAuthClient:
    """Owns the auth/pairing lifecycle and credential persistence."""

    def __init__(self, options: WaAuthClientOptions, deps: WaAuthClientDeps) -> None:
        device = resolve_wa_device_identity(
            WaDeviceIdentityOptions(
                device_browser=options.device_browser,
                device_os_display_name=options.device_os_display_name,
                device_os_version=options.device_os_version,
                device_platform=options.device_platform,
            )
        )
        self._options = options
        self._device = device
        self._logger = deps.logger
        self._callbacks = deps.callbacks or WaAuthClientCallbacks()
        self._auth_store = deps.auth_store
        self._signal_store = deps.signal_store
        self._pre_key_store = deps.pre_key_store
        self._is_connected = deps.is_connected
        self._socket = deps.socket
        self._credentials: WaAuthCredentials | None = None
        self._version_override: str | None = None
        self._mobile_app_version_override: str | None = None
        self._connect_attempt_count = 0

        self._qr_flow = WaQrFlow(
            logger=self._logger,
            get_credentials=lambda: self._credentials,
            get_device_platform=lambda: device.platform,
            emit_qr=self._emit_qr,
        )
        self._pairing_flow = WaPairingFlow(
            WaPairingFlowOptions(
                auth=self._flow_auth(),
                socket=deps.socket,
                logger=self._logger,
                qr_flow=self._qr_flow,
                device=WaPairingDeviceInfo(
                    browser=device.browser,
                    os_display_name=device.os_display_name,
                    platform=device.platform,
                ),
                callbacks=WaPairingFlowCallbacks(
                    on_pairing_code=self._emit_pairing_code,
                    on_pairing_refresh=self._emit_pairing_refresh,
                    on_paired=self._emit_paired,
                ),
                dangerous=options.dangerous,
            )
        )
        sign_assertion = self._callbacks.sign_passkey_assertion
        self._shortcake_flow = (
            WaShortcakeFlow(
                WaShortcakeFlowOptions(
                    logger=self._logger,
                    socket=deps.socket,
                    sign_assertion=sign_assertion,
                    auth=self._flow_auth(),
                    device_type=resolve_device_props_platform_type(device.browser),
                    callbacks=None,
                )
            )
            if sign_assertion is not None
            else None
        )

    def get_state(self, connected: bool = False) -> WaAuthClientState:
        """Snapshot of auth readiness flags."""
        credentials = self._credentials
        return WaAuthClientState(
            connected=connected,
            registered=credentials is not None and credentials.me_jid is not None,
            has_qr=self._qr_flow.has_qr(),
            has_pairing_code=self._pairing_flow.has_pairing_session(),
        )

    def get_current_credentials(self) -> WaAuthCredentials | None:
        """Currently-loaded credentials, or ``None`` before initialization."""
        return self._credentials

    async def load_or_create_credentials(self) -> WaAuthCredentials:
        """Load persisted credentials, or generate + persist a fresh set."""
        return await self._run_handled(self._load_or_create_credentials_inner)

    async def _load_or_create_credentials_inner(self) -> WaAuthCredentials:
        self._logger.debug("auth client loadOrCreateCredentials start")
        dangerous = self._options.dangerous
        self._credentials = await load_or_create_credentials(
            logger=self._logger,
            auth_store=self._auth_store,
            signal_store=self._signal_store,
            pre_key_store=self._pre_key_store,
            skip_signed_pre_key_signature_verification=bool(
                dangerous is not None
                and dangerous.disable_signed_pre_key_signature_verification
            ),
        )
        current = self._credentials
        self._logger.info(
            "auth client credentials ready",
            {"registered": current is not None and current.me_jid is not None},
        )
        return self._credentials

    async def build_comms_config(
        self,
        socket_options: WaAuthSocketOptions,
        overrides: Mapping[str, Any] | None = None,
    ) -> WaCommsConfig:
        """Build a comms config from current credentials + device options.

        ``overrides`` uses the oracle's camelCase keys:
        ``noiseTrustedRootCa`` and ``disableNoiseCertificateChainVerification``.
        """
        self._logger.trace("auth client building comms config")
        override = self._version_override
        self._version_override = None
        mobile_override = self._mobile_app_version_override
        self._mobile_app_version_override = None
        if self._options.mobile_transport is not None or mobile_override is not None:
            raise NotImplementedError(_MOBILE_UNSUPPORTED)
        dangerous = self._options.dangerous
        overrides = overrides or {}
        disable_noise = overrides.get("disableNoiseCertificateChainVerification")
        return await build_comms_config(
            self._logger,
            self._require_credentials(),
            socket_options,
            device_browser=self._options.device_browser,
            device_os_display_name=self._options.device_os_display_name,
            device_os_version=self._options.device_os_version,
            require_full_sync=self._options.require_full_sync,
            version=override if override is not None else self._options.version,
            noise_trusted_root_ca=overrides.get("noiseTrustedRootCa"),
            disable_noise_certificate_chain_verification=(
                bool(disable_noise)
                if disable_noise is not None
                else bool(
                    dangerous is not None
                    and dangerous.disable_noise_certificate_chain_verification
                )
            ),
            connect_attempt_count=self._connect_attempt_count,
        )

    def set_next_connect_version(self, version: str) -> None:
        """One-shot version override for the next ``build_comms_config``."""
        self._version_override = version

    def set_next_connect_mobile_app_version(self, app_version: str) -> None:
        """One-shot mobile app-version override (mobile is unsupported)."""
        self._mobile_app_version_override = app_version

    async def clear_transient_state(self) -> None:
        """Clear in-memory QR/pairing sessions without touching storage."""
        self._logger.trace("auth client clear transient state")
        self._qr_flow.clear()
        self._pairing_flow.clear_session()
        if self._shortcake_flow is not None:
            self._shortcake_flow.clear_session()

    async def clear_stored_credentials(self) -> None:
        """Wipe credentials from memory and the auth store."""
        self._logger.warn("auth client clearing stored credentials")
        self._credentials = None
        await asyncio.gather(self._auth_store.clear(), self.clear_transient_state())

    async def persist_server_static_key(self, server_static_key: bytes) -> None:
        """Store the server's noise static key for subsequent handshakes."""
        self._logger.debug(
            "persisting server static key", {"keyLength": len(server_static_key)}
        )
        await self._patch_credentials(
            lambda credentials: _replace_field(
                credentials, "server_static_key", bytes(server_static_key)
            )
        )

    async def persist_server_has_pre_keys(self, server_has_pre_keys: bool) -> None:
        """Store the server-prekeys flag; persist only when it changes."""

        def should_persist(
            current: WaAuthCredentials, _next: WaAuthCredentials
        ) -> bool:
            return current.server_has_pre_keys != server_has_pre_keys

        def on_persist(_current: WaAuthCredentials, _next: WaAuthCredentials) -> None:
            self._logger.debug(
                "persisting serverHasPreKeys",
                {"serverHasPreKeys": server_has_pre_keys},
            )

        await self._patch_credentials(
            lambda credentials: _replace_field(
                credentials, "server_has_pre_keys", server_has_pre_keys
            ),
            should_persist=should_persist,
            on_persist=on_persist,
        )

    async def persist_routing_info(self, routing_info: bytes) -> None:
        """Store the routing-info blob; skip persistence when unchanged."""
        self._logger.trace("persisting routing info", {"byteLength": len(routing_info)})

        def should_persist(
            current: WaAuthCredentials, _next: WaAuthCredentials
        ) -> bool:
            if current.routing_info is not None and uint8_equal(
                bytes(current.routing_info), bytes(routing_info)
            ):
                self._logger.trace("routing info unchanged, skipping persistence")
                return False
            return True

        await self._patch_credentials(
            lambda credentials: _replace_field(
                credentials, "routing_info", bytes(routing_info)
            ),
            should_persist=should_persist,
        )

    async def clear_routing_info(self) -> WaAuthCredentials:
        """Clear the persisted routing-info blob (used after a routing error)."""

        def should_persist(
            current: WaAuthCredentials, _next: WaAuthCredentials
        ) -> bool:
            return current.routing_info is not None

        def on_persist(_current: WaAuthCredentials, _next: WaAuthCredentials) -> None:
            self._logger.warn("clearing persisted routing info")

        return await self._patch_credentials(
            lambda credentials: _replace_field(credentials, "routing_info", None),
            should_persist=should_persist,
            on_persist=on_persist,
        )

    async def persist_success_attributes(
        self,
        attributes: WaSuccessPersistAttributes,
        *,
        counts_as_login: bool = False,
    ) -> None:
        """Persist per-connection success attributes when anything changed."""
        if counts_as_login:
            self._connect_attempt_count += 1
        diff: dict[str, bool] = {}

        def should_persist(
            current: WaAuthCredentials, updated: WaAuthCredentials
        ) -> bool:
            diff.update(
                {
                    "loginCounterChanged": (
                        updated.login_counter != current.login_counter
                    ),
                    "lidChanged": updated.me_lid != current.me_lid,
                    "displayNameChanged": (
                        updated.me_display_name != current.me_display_name
                    ),
                    "companionChanged": _companion_changed(current, updated),
                    "lastSuccessTsChanged": (
                        updated.last_success_ts != current.last_success_ts
                    ),
                    "propsVersionChanged": (
                        updated.props_version != current.props_version
                    ),
                    "abPropsVersionChanged": (
                        updated.ab_props_version != current.ab_props_version
                    ),
                    "connectionLocationChanged": (
                        updated.connection_location != current.connection_location
                    ),
                    "accountCreationTsChanged": (
                        updated.account_creation_ts != current.account_creation_ts
                    ),
                }
            )
            return any(diff.values())

        def on_persist(_current: WaAuthCredentials, _next: WaAuthCredentials) -> None:
            self._logger.debug("persisting success attributes", diff)

        def build_next(credentials: WaAuthCredentials) -> WaAuthCredentials:
            return WaAuthCredentials(
                noise_key_pair=credentials.noise_key_pair,
                registration_info=credentials.registration_info,
                signed_pre_key=credentials.signed_pre_key,
                adv_secret_key=credentials.adv_secret_key,
                signed_pre_identity=credentials.signed_pre_identity,
                me_jid=credentials.me_jid,
                me_lid=attributes.me_lid
                if attributes.me_lid is not None
                else credentials.me_lid,
                me_display_name=attributes.me_display_name
                if attributes.me_display_name is not None
                else credentials.me_display_name,
                companion_enc_static=attributes.companion_enc_static
                if attributes.companion_enc_static is not None
                else credentials.companion_enc_static,
                platform=credentials.platform,
                server_static_key=credentials.server_static_key,
                server_has_pre_keys=credentials.server_has_pre_keys,
                routing_info=credentials.routing_info,
                last_success_ts=attributes.last_success_ts
                if attributes.last_success_ts is not None
                else credentials.last_success_ts,
                login_counter=(credentials.login_counter or 0) + 1
                if counts_as_login
                else credentials.login_counter,
                props_version=attributes.props_version
                if attributes.props_version is not None
                else credentials.props_version,
                ab_props_version=attributes.ab_props_version
                if attributes.ab_props_version is not None
                else credentials.ab_props_version,
                connection_location=attributes.connection_location
                if attributes.connection_location is not None
                else credentials.connection_location,
                account_creation_ts=attributes.account_creation_ts
                if attributes.account_creation_ts is not None
                else credentials.account_creation_ts,
                device_info=credentials.device_info,
                push_name=credentials.push_name,
                year_class=credentials.year_class,
                mem_class=credentials.mem_class,
            )

        await self._patch_credentials(
            build_next, should_persist=should_persist, on_persist=on_persist
        )

    async def request_pairing_code(
        self,
        phone_number: str,
        should_show_push_notification: bool = True,
        custom_code: str | None = None,
    ) -> str:
        """Request an 8-character pairing code (link-code flow)."""
        self._require_connected()
        self._require_credentials()
        self._logger.debug("auth client requesting pairing code")
        return await self._run_handled(
            lambda: self._pairing_flow.request_pairing_code(
                phone_number, should_show_push_notification, custom_code
            )
        )

    async def fetch_pairing_country_code_iso(self) -> str:
        """Fetch the ISO country code the server resolved for the account."""
        self._require_connected()
        self._require_credentials()
        self._logger.trace("auth client fetching pairing country code ISO")
        return await self._run_handled(
            self._pairing_flow.fetch_pairing_country_code_iso
        )

    async def handle_incoming_iq_set(self, node: BinaryNode) -> bool:
        """Dispatch a pairing-related ``iq type=set``. Returns consumption."""
        self._logger.trace(
            "auth client handleIncomingIqSet", {"id": node.attrs.get("id")}
        )
        return await self._run_handled(
            lambda: self._pairing_flow.handle_incoming_iq_set(node)
        )

    async def handle_link_code_notification(self, node: BinaryNode) -> bool:
        """Dispatch a link-code / shortcake notification. Returns consumption."""
        node_type = node.attrs.get("type")
        if node_type in (
            WA_NOTIFICATION_TYPES["PASSKEY_PROLOGUE_REQUEST"],
            WA_NOTIFICATION_TYPES["CRSC_CONTINUATION"],
        ):
            return await self._run_handled(
                lambda: self._handle_shortcake_notification(node)
            )
        self._logger.trace(
            "auth client handleLinkCodeNotification", {"id": node.attrs.get("id")}
        )
        return await self._run_handled(
            lambda: self._pairing_flow.handle_link_code_notification(node)
        )

    async def handle_companion_reg_refresh_notification(self, node: BinaryNode) -> bool:
        """Dispatch a companion-registration refresh. Returns consumption."""
        self._logger.trace(
            "auth client handleCompanionRegRefreshNotification",
            {"id": node.attrs.get("id")},
        )
        return await self._run_handled(
            lambda: self._pairing_flow.handle_companion_reg_refresh_notification(node)
        )

    async def _handle_shortcake_notification(self, node: BinaryNode) -> bool:
        if node.attrs.get("type") == WA_NOTIFICATION_TYPES["PASSKEY_PROLOGUE_REQUEST"]:
            callbacks = self._callbacks
            if callbacks.on_passkey_required is not None:
                callbacks.on_passkey_required(self._shortcake_flow is not None)
        if self._shortcake_flow is not None:
            return await self._shortcake_flow.handle_incoming_notification(node)
        if node.attrs.get("type") == WA_NOTIFICATION_TYPES["PASSKEY_PROLOGUE_REQUEST"]:
            self._logger.warn(
                "auth client: server requested passkey prologue "
                "but no signPasskeyAssertion configured",
                {"id": node.attrs.get("id")},
            )
            await self._socket.send_node(build_ack_node(kind="notification", node=node))
            return True
        return False

    async def _patch_credentials(
        self,
        build_next: Callable[[WaAuthCredentials], WaAuthCredentials],
        *,
        should_persist: (
            Callable[[WaAuthCredentials, WaAuthCredentials], bool] | None
        ) = None,
        on_persist: (
            Callable[[WaAuthCredentials, WaAuthCredentials], None] | None
        ) = None,
    ) -> WaAuthCredentials:
        current = self._require_credentials()
        updated = build_next(current)
        if should_persist is not None and not should_persist(current, updated):
            return current
        if on_persist is not None:
            on_persist(current, updated)
        await self._update_credentials(updated)
        return updated

    async def _run_handled(self, action: Callable[[], Awaitable[_T]]) -> _T:
        try:
            return await action()
        except Exception as error:
            converted = to_error(error)
            self._logger.error("wa auth client error", {"message": str(converted)})
            if self._callbacks.on_error is not None:
                self._callbacks.on_error(converted)
            raise

    async def _update_credentials(self, credentials: WaAuthCredentials) -> None:
        self._logger.trace(
            "auth client update credentials",
            {"registered": credentials.me_jid is not None},
        )
        self._credentials = credentials
        await persist_credentials(
            logger=self._logger,
            auth_store=self._auth_store,
            signal_store=self._signal_store,
            pre_key_store=self._pre_key_store,
            credentials=credentials,
        )

    def _flow_auth(self) -> PairingAuthStore:
        client = self

        class _FlowAuth:
            def get_credentials(self) -> WaAuthCredentials | None:
                return client.get_current_credentials()

            async def update_credentials(self, credentials: WaAuthCredentials) -> None:
                await client._update_credentials(credentials)

        return _FlowAuth()

    def _require_connected(self) -> None:
        if self._is_connected is not None and not self._is_connected():
            raise ValueError("client is not connected")

    def _require_credentials(self) -> WaAuthCredentials:
        if self._credentials is None:
            raise ValueError("credentials are not initialized")
        return self._credentials

    def _emit_qr(self, qr: str, ttl_ms: float) -> None:
        if self._callbacks.on_qr is not None:
            self._callbacks.on_qr(qr, ttl_ms)

    def _emit_pairing_code(self, code: str) -> None:
        if self._callbacks.on_pairing_code is not None:
            self._callbacks.on_pairing_code(code)

    def _emit_pairing_refresh(self, force_manual: bool) -> None:
        if self._callbacks.on_pairing_refresh is not None:
            self._callbacks.on_pairing_refresh(force_manual)

    def _emit_paired(self, credentials: WaAuthCredentials) -> None:
        if self._callbacks.on_paired is not None:
            self._callbacks.on_paired(credentials)


def _replace_field(
    credentials: WaAuthCredentials, field: str, value: Any
) -> WaAuthCredentials:
    """Copy credentials with one field replaced (mirrors the TS spread)."""
    return dataclasses.replace(credentials, **{field: value})


def _companion_changed(current: WaAuthCredentials, updated: WaAuthCredentials) -> bool:
    current_static = current.companion_enc_static
    updated_static = updated.companion_enc_static
    if (current_static is None) != (updated_static is None):
        return True
    return (
        current_static is not None
        and updated_static is not None
        and not uint8_equal(bytes(current_static), bytes(updated_static))
    )
