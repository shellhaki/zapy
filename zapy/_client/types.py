"""Client options and event payloads (mirrors ``src/client/types.ts``).

Message bodies (``Proto.IMessage`` and friends) are typed as :data:`Any`
here: the generated protobuf bindings are evolving with the sibling message
layer, and this module must stay importable on its own. Where a payload
references a sibling-owned coordinator type it is likewise :data:`Any` with
a comment naming the owning module.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from zapy._store.create_store import WaStore
from zapy._auth.types import (
    WaAuthCredentials,
    WaAuthDangerousOptions,
    WaMobileTransportOptions,
    WaVersionResolver,
)
from zapy._transport.types import BinaryNode

__all__ = [
    "WaClientProxyOptions",
    "WaLogoutStoreClearOptions",
    "WaWriteBehindOptions",
    "WaHistorySyncSink",
    "WaHistorySyncChunkRef",
    "WaHistorySyncChunkEvent",
    "WaHistorySyncItem",
    "WaHistorySyncOptions",
    "WaClientChatEventsOptions",
    "WaPrivacyTokenOptions",
    "WaAddonOptions",
    "WaMediaOptions",
    "WaClientDangerousOptions",
    "WaClientTestHooks",
    "WaClientOptions",
    "WaIgnoreStanzaKind",
    "WaIgnoreKey",
    "WaIgnoreKeyContext",
    "WaIgnoreKeyPredicate",
    "WaIncomingStanzaFilter",
    "WaIncomingNodeHandler",
    "WaIncomingNodeHandlerRegistration",
    "WaIncomingBaseEvent",
    "WaIncomingMessageKey",
    "WaIncomingMessageEvent",
    "WaOutgoingMessageEvent",
    "WaIncomingProtocolMessageEvent",
    "WaReceiptStatus",
    "WaIncomingReceiptEvent",
    "WaIncomingPresenceEvent",
    "WaIncomingChatstateEvent",
    "WaIncomingCallEvent",
    "WaIncomingNotificationEvent",
    "WaMexNotificationEvent",
    "WaRegistrationCodeEvent",
    "WaAccountTakeoverNoticeEvent",
    "WaAddonKind",
    "WaIncomingAddonEvent",
    "WaIncomingBotChunkEvent",
    "WaIncomingFailureEvent",
    "WaIncomingUnhandledStanzaEvent",
    "WaIncomingDecryptedPayloadEvent",
    "WaUnavailableMessageKind",
    "WaIncomingUnavailableMessageEvent",
    "WaIncomingErrorStanzaEvent",
    "WaIncomingNewsletterMessageUpdateEvent",
    "WaNewsletterMessageUpdate",
    "WaIncomingNewsletterEvent",
    "WaNewsletterEventAction",
    "WaGroupEvent",
    "WaGroupEventAction",
    "WaBusinessEvent",
    "WaPictureEvent",
    "WaOwnUsernameNotificationEvent",
    "WaAppStateMutationEvent",
    "WaAppStateMutationSource",
    "WaAppStateMessageKey",
    "WaGroupHistoryBundleEvent",
    "WaOfflineResumeEvent",
    "WaOfflineThreadMetadataEvent",
    "WaPrivacyTokenUpdateEvent",
    "WaConnectionEvent",
    "WaClientEventName",
    "WA_CLIENT_EVENT_NAMES",
    "WaSendMessageOptions",
    "WaPrivacyAccountSyncResult",
    "WaBlocklistResult",
    "WaClearChatOptions",
    "WaDeleteChatOptions",
    "WaDeleteMessageForMeOptions",
    "WaDownloadMediaOptions",
]


@dataclass(frozen=True, slots=True)
class WaClientProxyOptions:
    """Per-leg proxy configuration (mirrors ``WaClientProxyOptions``)."""

    ws: Any | None = None
    media_upload: Any | None = None
    media_download: Any | None = None
    link_preview: Any | None = None


@dataclass(frozen=True, slots=True)
class WaLogoutStoreClearOptions:
    """Per-domain control over what ``logout`` wipes (mirrors TS).

    Defaults (domain left ``None``): ``messages``/``threads``/``contacts``
    are preserved, everything else is cleared. Explicit ``True``/``False``
    always wins.
    """

    auth: bool | None = None
    signal: bool | None = None
    pre_key: bool | None = None
    session: bool | None = None
    identity: bool | None = None
    sender_key: bool | None = None
    app_state: bool | None = None
    retry: bool | None = None
    group_metadata: bool | None = None
    device_list: bool | None = None
    messages: bool | None = None
    message_secret: bool | None = None
    threads: bool | None = None
    contacts: bool | None = None
    privacy_token: bool | None = None


@dataclass(frozen=True, slots=True)
class WaWriteBehindOptions:
    """Write-behind persistence tuning."""

    max_pending_keys: int | None = None
    max_write_concurrency: int | None = None
    flush_timeout_ms: float | None = None


@dataclass(frozen=True, slots=True)
class WaHistorySyncChunkRef:
    """Identifies one history-sync chunk; chunks may process concurrently."""

    id: str
    sync_type: int


WaHistorySyncItem = dict[str, Any]
"""One decoded record of a history-sync chunk (sibling app-state shape)."""


class WaHistorySyncSink(Protocol):
    """Streaming receiver for decoded history-sync content (mirrors TS)."""

    def item(self, item: WaHistorySyncItem, chunk: WaHistorySyncChunkRef) -> Any:
        """Receive one record in wire order; may return an awaitable."""
        ...

    def commit(self, chunk: WaHistorySyncChunkEvent) -> Any:
        """Called once the chunk verified and applied."""
        ...

    def abort(self, chunk: WaHistorySyncChunkRef, error: Exception) -> Any:
        """Called when the chunk fails after items may have been delivered."""
        ...


@dataclass(frozen=True, slots=True)
class WaHistorySyncChunkEvent(WaHistorySyncChunkRef):
    """One chunk of history-sync data."""

    messages_count: int = 0
    conversations_count: int = 0
    pushnames_count: int = 0
    inline_contacts_count: int = 0
    chunk_order: int | None = None
    progress: float | None = None


@dataclass(frozen=True, slots=True)
class WaHistorySyncOptions:
    """History-sync behavior (mirrors ``WaHistorySyncOptions``)."""

    enabled: bool | None = None
    sink: WaHistorySyncSink | None = None
    require_full_sync: bool | None = None
    group_bundles: bool | None = None


@dataclass(frozen=True, slots=True)
class WaClientChatEventsOptions:
    """Chat-event emission tuning."""

    emit_snapshot_mutations: bool | None = None


@dataclass(frozen=True, slots=True)
class WaPrivacyTokenOptions:
    """Trusted-contact-token cache tuning."""

    tc_token_duration_s: float | None = None
    tc_token_num_buckets: int | None = None
    tc_token_sender_duration_s: float | None = None
    tc_token_sender_num_buckets: int | None = None
    tc_token_max_duration_s: float | None = None


@dataclass(frozen=True, slots=True)
class WaAddonOptions:
    """Addon auto-decrypt / secret persistence tuning."""

    auto_decrypt: bool | None = None
    persist_all_secrets: bool | None = None


@dataclass(frozen=True, slots=True)
class WaMediaOptions:
    """Media handling tuning (processor lives in the sibling media layer)."""

    processor: Any | None = None
    generate_thumbnail: bool | None = None
    generate_probe: bool | None = None
    generate_waveform: bool | None = None
    generate_sticker_thumbnail: bool | None = None
    normalize_voice_note: bool | None = None


@dataclass(frozen=True, slots=True)
class WaClientDangerousOptions(WaAuthDangerousOptions):
    """Client escape hatches on top of the auth ones. Do not enable."""

    disable_sender_key_signature_verification: bool = False
    disable_app_state_mac_verification: bool = False
    disable_media_mac_verification: bool = False


@dataclass(frozen=True, slots=True)
class WaClientTestHooks:
    """Test-only overrides (e.g. fake-server root CA). Never bypass checks."""

    noise_root_ca: Any | None = None


@dataclass
class WaClientOptions:
    """Top-level client configuration (mirrors ``WaClientOptions``).

    Flattened view of the TS ``WaAuthClientOptions & WaAuthSocketOptions``
    plus the client-specific knobs. ``store`` is required; ``session_id``
    must be a non-empty string.
    """

    store: WaStore
    session_id: str
    device_browser: str | None = None
    device_platform: str | None = None
    device_os_display_name: str | None = None
    device_os_version: str | None = None
    require_full_sync: bool = False
    version: WaVersionResolver | None = None
    dangerous: WaAuthDangerousOptions | None = None
    mobile_transport: WaMobileTransportOptions | None = None
    url: str | None = None
    urls: list[str] | tuple[str, ...] | None = None
    protocols: list[str] | None = None
    connect_timeout_ms: float | None = None
    reconnect_interval_ms: float | None = None
    timeout_interval_ms: float | None = None
    max_reconnect_attempts: int | None = None
    proxy: WaClientProxyOptions | dict[str, Any] | None = None
    companion_host: dict[str, Any] | None = None
    chat_socket_urls: list[str] | tuple[str, ...] | None = None
    iq_timeout_ms: float | None = None
    node_query_timeout_ms: float | None = None
    keep_alive_interval_ms: float | None = None
    dead_socket_timeout_ms: float | None = None
    media_timeout_ms: float | None = None
    app_state_sync_timeout_ms: float | None = None
    signal_fetch_key_bundles_timeout_ms: float | None = None
    message_ack_timeout_ms: float | None = None
    message_max_attempts: int | None = None
    message_retry_delay_ms: float | None = None
    mark_online_on_connect: bool = False
    recover_from_client_too_old: bool = False
    write_behind: WaWriteBehindOptions | None = None
    history: WaHistorySyncOptions | None = None
    chat_events: WaClientChatEventsOptions | None = None
    privacy_token: WaPrivacyTokenOptions | None = None
    addons: WaAddonOptions | None = None
    logout_store_clear: WaLogoutStoreClearOptions | None = None
    media: WaMediaOptions | None = None
    link_preview: Any | None = None
    plugins: tuple[Any, ...] = ()
    test_hooks: WaClientTestHooks | None = None
    sign_passkey_assertion: Any | None = None


WaIgnoreStanzaKind = Literal[
    "message", "receipt", "notification", "presence", "chatstate", "call"
]


@dataclass(frozen=True, slots=True)
class WaIgnoreKey:
    """Declarative stanza-drop descriptor (mirrors ``WaIgnoreKey``)."""

    remote_jid: str | tuple[str, ...] | list[str] | None = None
    from_me: bool | None = None
    id: str | None = None
    participant: str | None = None
    only: tuple[WaIgnoreStanzaKind, ...] | None = None


@dataclass(frozen=True, slots=True)
class WaIgnoreKeyContext:
    """Parsed inbound stanza view passed to an ignore predicate."""

    kind: WaIgnoreStanzaKind
    remote_jid: str | None
    from_me: bool
    id: str | None
    participant: str | None


WaIgnoreKeyPredicate = Callable[[WaIgnoreKeyContext], bool]
"""Return ``True`` to drop the stanza before any handler runs."""

WaIncomingStanzaFilter = Callable[[BinaryNode], bool | Awaitable[bool]]

WaIncomingNodeHandler = Callable[[BinaryNode], Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class WaIncomingNodeHandlerRegistration:
    """A tag/subtype handler registered on the incoming-node coordinator."""

    tag: str
    handler: WaIncomingNodeHandler
    subtype: str | None = None
    prepend: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingBaseEvent:
    """Fields shared by every inbound stanza event."""

    raw_node: BinaryNode
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingMessageKey:
    """A received message's key plus addressing metadata (mirrors TS)."""

    remote_jid: str
    id: str | None = None
    from_me: bool | None = None
    participant: str | None = None
    is_group: bool = False
    is_broadcast: bool = False
    is_newsletter: bool = False
    remote_jid_alt: str | None = None
    participant_alt: str | None = None
    sender_device: int = 0
    sender_username: str | None = None
    recipient_jid: str | None = None
    recipient_alt: str | None = None
    recipient_username: str | None = None
    server_id: int | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingMessageEvent:
    """A decrypted inbound ``<message>`` stanza (mirrors TS)."""

    key: WaIncomingMessageKey
    raw_node: BinaryNode
    message: Any | None = None
    timestamp_seconds: int | None = None
    expiration_seconds: int | None = None
    push_name: str | None = None
    stanza_id: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaOutgoingMessageEvent:
    """An outbound message with its decrypted proto (mirrors TS)."""

    to: str
    message: Any
    id: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingProtocolMessageEvent(WaIncomingMessageEvent):
    """An inbound message carrying a decoded ``protocolMessage``."""

    protocol_message: Any = None


WaReceiptStatus = Literal["delivered", "read", "played", "inactive"]


@dataclass(frozen=True, slots=True)
class WaIncomingReceiptEvent(WaIncomingBaseEvent):
    """Inbound ``<receipt>`` for an outgoing message."""

    status: WaReceiptStatus = "delivered"
    from_self_device: bool = False
    participant_jid: str | None = None
    participant_username: str | None = None
    recipient_jid: str | None = None
    message_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaIncomingPresenceEvent(WaIncomingBaseEvent):
    """Peer presence (mirrors ``WaIncomingPresenceEvent``)."""

    type: str = "unavailable"
    last_seen: Any | None = None
    group_online_count: int | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingChatstateEvent(WaIncomingBaseEvent):
    """Peer chatstate, e.g. typing / recording (mirrors TS)."""

    state: str = "paused"
    media: str | None = None
    participant_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingCallEvent(WaIncomingBaseEvent):
    """Incoming call signaling (mirrors ``WaIncomingCallEvent``)."""

    type: str = "unknown"
    payload_tag: str | None = None
    call_id: str | None = None
    call_creator_jid: str | None = None
    sender_lid_jid: str | None = None
    caller_pn_jid: str | None = None
    group_jid: str | None = None
    is_video: bool = False
    caller_username: str | None = None
    caller_country_code: str | None = None
    caller_push_name: str | None = None
    peer_platform: str | None = None
    peer_app_version: str | None = None
    timestamp_seconds: int | None = None
    end_timestamp_seconds: int | None = None
    silence_reason: str | None = None
    group_info: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class WaIncomingNotificationEvent(WaIncomingBaseEvent):
    """Debug mirror of an inbound ``<notification>`` stanza."""

    notification_type: str | None = None
    classification: str | None = None
    details: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaMexNotificationEvent(WaIncomingBaseEvent):
    """MEX (GraphQL-over-noise) push notification (mirrors TS)."""

    operation_name: str = "MexNotificationEvent"
    kind: str = "unknown"
    errors: tuple[Any, ...] = ()
    data: Any | None = None


@dataclass(frozen=True, slots=True)
class WaRegistrationCodeEvent(WaIncomingBaseEvent):
    """SMS/voice verification code prompt (mobile flow only)."""

    code: str = ""
    expiry_timestamp_ms: int = 0
    from_device_id: str = ""


@dataclass(frozen=True, slots=True)
class WaAccountTakeoverNoticeEvent(WaIncomingBaseEvent):
    """Account-takeover warning during mobile registration."""

    server_token: str = ""
    attempt_timestamp_ms: int = 0
    new_device_name: str | None = None
    new_device_platform: str | None = None
    new_device_app_version: str | None = None


WaAddonKind = Literal[
    "reaction",
    "poll_vote",
    "event_response",
    "comment",
    "message_edit",
    "event_edit",
    "poll_edit",
    "poll_add_option",
]


@dataclass(frozen=True, slots=True)
class WaIncomingAddonEvent:
    """A decrypted addon attached to a previous message."""

    key: WaIncomingMessageKey
    raw_node: BinaryNode
    kind: WaAddonKind = "reaction"
    target_message_id: str = ""
    decrypted: Any | None = None
    raw: Any | None = None
    stanza_id: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingBotChunkEvent:
    """A streaming bot (Meta-AI) reply piece."""

    key: WaIncomingMessageKey
    raw_node: BinaryNode
    target_message_id: str = ""
    edit_type: str = "full"
    edit_target_id: str | None = None
    salt_id: str = ""
    plaintext: bytes = b""
    message: Any | None = None
    raw: Any | None = None
    stanza_id: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingFailureEvent(WaIncomingBaseEvent):
    """Fatal stream-level server error; the connection closes right after."""

    failure_reason: int | None = None
    failure_code: int | None = None
    failure_message: str | None = None
    failure_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingUnhandledStanzaEvent(WaIncomingBaseEvent):
    """Inbound stanza with no registered handler."""

    reason: str = ""


@dataclass(frozen=True, slots=True)
class WaIncomingDecryptedPayloadEvent(WaIncomingBaseEvent):
    """One decrypted ``<enc>`` payload, surfaced before decoding."""

    enc_index: int = 0
    enc_type: str = ""
    plaintext: bytes = b""


WaUnavailableMessageKind = Literal["view_once", "sender_drop", "hosted", "bot", "other"]


@dataclass(frozen=True, slots=True)
class WaIncomingUnavailableMessageEvent:
    """A message the server delivered as a content-less placeholder."""

    key: WaIncomingMessageKey
    raw_node: BinaryNode
    kind: WaUnavailableMessageKind = "other"
    resend_requested: bool = False
    timestamp_seconds: int | None = None
    push_name: str | None = None
    stanza_id: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingErrorStanzaEvent(WaIncomingBaseEvent):
    """Server-sent error on a specific outgoing stanza."""

    code: int | None = None
    text: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingNewsletterMessageUpdateEvent(WaIncomingBaseEvent):
    """Newsletter message update: edit, react, view-count, poll-vote changes."""

    timestamp_seconds: int | None = None
    parent_message_server_id: int | None = None
    update: Any | None = None


WaNewsletterMessageUpdate = dict[str, Any]

WaNewsletterEventAction = Literal[
    "subscribers_count_change",
    "live_updates",
    "membership_revoke",
    "admin_metadata_update",
    "unknown",
]


@dataclass(frozen=True, slots=True)
class WaIncomingNewsletterEvent(WaIncomingBaseEvent):
    """A newsletter (channel) event."""

    newsletter_jid: str = ""
    action: WaNewsletterEventAction = "unknown"
    sub_type: str | None = None
    details: dict[str, Any] | None = None


WaGroupEventAction = Literal[
    "create",
    "add",
    "delete",
    "remove",
    "promote",
    "demote",
    "linked_group_promote",
    "linked_group_demote",
    "modify",
    "subject",
    "description",
    "restrict",
    "announce",
    "no_frequently_forwarded",
    "invite",
    "ephemeral",
    "revoke_invite",
    "suspend",
    "growth_locked",
    "growth_unlocked",
    "link",
    "unlink",
    "membership_approval_mode",
    "membership_approval_request",
    "created_membership_requests",
    "revoked_membership_requests",
    "allow_non_admin_sub_group_creation",
    "allow_admin_reports",
    "admin_reports",
    "created_sub_group_suggestion",
    "revoked_sub_group_suggestions",
    "change_number",
    "member_add_mode",
    "auto_add_disabled",
    "is_capi_hosted_group",
    "group_safety_check",
    "limit_sharing_enabled",
    "missing_participant_identification",
]


@dataclass(frozen=True, slots=True)
class WaGroupEvent(WaIncomingBaseEvent):
    """Group lifecycle event (mirrors ``WaGroupEvent``)."""

    raw_action_node: BinaryNode | None = None
    group_jid: str | None = None
    author_jid: str | None = None
    timestamp_seconds: int | None = None
    action: str = "modify"
    participants: tuple[Any, ...] = ()
    linked_groups: tuple[Any, ...] = ()
    membership_requests: tuple[Any, ...] = ()
    subgroup_suggestions: tuple[Any, ...] = ()
    context_group_jid: str | None = None
    request_method: str | None = None
    subject: str | None = None
    subject_owner_jid: str | None = None
    description: str | None = None
    description_id: str | None = None
    code: str | None = None
    expiration_seconds: int | None = None
    mode: str | None = None
    enabled: bool | None = None
    reason: str | None = None
    details: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessEvent(WaIncomingBaseEvent):
    """Business profile change (mirrors ``WaBusinessEvent``)."""

    action: str = "profile_update"
    timestamp_seconds: int | None = None
    biz_jid: str | None = None
    biz_hash: str | None = None
    verified_name: Any | None = None
    product_ids: tuple[str, ...] = ()
    collections: tuple[Any, ...] = ()
    subscriptions: tuple[Any, ...] = ()
    feature_flags: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class WaPictureEvent(WaIncomingBaseEvent):
    """Profile/group/community picture change notification."""

    action: str = "set"
    target_jid: str | None = None
    author_jid: str | None = None
    timestamp_seconds: int | None = None
    picture_id: int | None = None
    contact_hash: str | None = None


@dataclass(frozen=True, slots=True)
class WaOwnUsernameNotificationEvent(WaIncomingBaseEvent):
    """The account's own username changed on another device."""

    kind: str = "modify"
    username: str | None = None


WaAppStateMutationSource = Literal["snapshot", "patch", "local"]


@dataclass(frozen=True, slots=True)
class WaAppStateMutationEvent:
    """A parsed app-state mutation (sibling app-state layer owns the union).

    The large TS discriminated union over every collection schema is
    represented here as a flat record; the sibling layer refines it.
    """

    source: WaAppStateMutationSource = "patch"
    schema: str = ""
    operation: str = "set"
    collection: str = ""
    version: int = 0
    timestamp: int = 0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WaAppStateMessageKey:
    """Message key shape used in app-state events (mirrors TS)."""

    chat_jid: str = ""
    id: str = ""
    from_me: bool = False
    participant_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupHistoryBundleEvent:
    """A processed group-history bundle shared after joining a group."""

    group_jid: str = ""
    sender_jid: str | None = None
    bundle_message_id: str | None = None
    messages_count: int = 0
    out_of_window_pins_count: int = 0
    dropped_count: int = 0
    oldest_timestamp_ms: int | None = None
    history_receivers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaOfflineResumeEvent:
    """Offline-message queue progress after a reconnect."""

    status: Literal["resuming", "complete"] = "complete"
    total_stanzas: int = 0
    remaining_stanzas: int = 0
    forced: bool = False


@dataclass(frozen=True, slots=True)
class WaOfflineThreadMetadataEvent:
    """Preview manifest of the offline queue, sent before the flush."""

    threads: tuple[Any, ...] = ()
    read_watermarks: tuple[Any, ...] | None = None
    pending_status_messages: dict[str, Any] | None = None
    pending_notifications: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaPrivacyTokenUpdateEvent:
    """Trusted-contact-token cache update (``debug_privacy_token``)."""

    jid: str = ""
    timestamp_s: int = 0
    type: str = ""
    source: Literal["notification", "history_sync"] = "notification"


@dataclass(frozen=True, slots=True)
class WaConnectionEvent:
    """Connection-state transition (mirrors ``WaConnectionEvent``)."""

    status: Literal["open", "close"] = "close"
    reason: str = "client_disconnected"
    code: str | int | None = None
    is_logout: bool = False
    is_new_login: bool = False


WaClientEventName = Literal[
    "auth_qr",
    "auth_pairing_code",
    "auth_pairing_required",
    "auth_paired",
    "auth_passkey_required",
    "connection",
    "message",
    "message_send",
    "message_addon",
    "message_bot_chunk",
    "message_protocol",
    "message_unavailable",
    "receipt",
    "newsletter",
    "newsletter_message_update",
    "presence",
    "chatstate",
    "call",
    "mex_notification",
    "group",
    "business",
    "picture",
    "privacy",
    "blocklist",
    "own_username",
    "mutation",
    "mutation_send",
    "history_sync_chunk",
    "group_history_bundle",
    "offline_resume",
    "offline_thread_metadata",
    "stream_failure",
    "stanza_error",
    "mobile_registration_code",
    "mobile_account_takeover_notice",
    "companion_host_linked",
    "companion_host_revoked",
    "companion_host_error",
    "debug_connection_success",
    "debug_notification",
    "debug_privacy_token",
    "debug_client_error",
    "debug_unhandled_stanza",
    "debug_decrypted_payload",
    "debug_transport_frame_in",
    "debug_transport_frame_out",
    "debug_transport_node_in",
    "debug_transport_node_out",
    "debug_transport_decode_error",
]

WA_CLIENT_EVENT_NAMES: tuple[WaClientEventName, ...] = (
    "auth_qr",
    "auth_pairing_code",
    "auth_pairing_required",
    "auth_paired",
    "auth_passkey_required",
    "connection",
    "message",
    "message_send",
    "message_addon",
    "message_bot_chunk",
    "message_protocol",
    "message_unavailable",
    "receipt",
    "newsletter",
    "newsletter_message_update",
    "presence",
    "chatstate",
    "call",
    "mex_notification",
    "group",
    "business",
    "picture",
    "privacy",
    "blocklist",
    "own_username",
    "mutation",
    "mutation_send",
    "history_sync_chunk",
    "group_history_bundle",
    "offline_resume",
    "offline_thread_metadata",
    "stream_failure",
    "stanza_error",
    "mobile_registration_code",
    "mobile_account_takeover_notice",
    "companion_host_linked",
    "companion_host_revoked",
    "companion_host_error",
    "debug_connection_success",
    "debug_notification",
    "debug_privacy_token",
    "debug_client_error",
    "debug_unhandled_stanza",
    "debug_decrypted_payload",
    "debug_transport_frame_in",
    "debug_transport_frame_out",
    "debug_transport_node_in",
    "debug_transport_node_out",
    "debug_transport_decode_error",
)


@dataclass(frozen=True, slots=True)
class WaSendMessageOptions:
    """Per-send overrides (mirrors ``WaSendMessageOptions``).

    Context-info shapes (quote, mentions, disappearing mode, ...) belong to
    the sibling message layer and are :data:`Any` here.
    """

    id: str | None = None
    expected_identity: bytes | None = None
    context_info: Any | None = None
    quote: Any | None = None
    forward: bool | dict[str, Any] | None = None
    mentions: tuple[str, ...] | None = None
    expiration_seconds: int | None = None
    ephemeral_setting_timestamp: int | None = None
    disappearing_mode_trigger: Any | None = None
    disable_group_ephemeral_auto_inject: bool = False
    disable_direct_ephemeral_auto_inject: bool = False
    custom_nodes: tuple[BinaryNode, ...] | None = None
    view_once: bool = False
    edit_key: Any | None = None
    message_secret: bytes | None = None
    additional_attributes: dict[str, str] | None = None


WaPrivacyAccountSyncResult = dict[str, Any]
"""Privacy account-sync refresh result (sibling privacy coordinator owns it)."""

WaBlocklistResult = dict[str, Any]
"""Account blocklist (sibling privacy coordinator owns it)."""


@dataclass(frozen=True, slots=True)
class WaClearChatOptions:
    """Options for clearing a chat."""

    delete_starred: bool | None = None
    delete_media: bool | None = None


@dataclass(frozen=True, slots=True)
class WaDeleteChatOptions:
    """Options for deleting a chat."""

    delete_media: bool | None = None


@dataclass(frozen=True, slots=True)
class WaDeleteMessageForMeOptions:
    """Options for delete-for-me."""

    delete_media: bool | None = None
    message_timestamp_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaDownloadMediaOptions:
    """Options for media download."""

    max_bytes: int | None = None
    timeout_ms: float | None = None


# Re-exported for callers that only import this module.
__all__ += ["WaAuthCredentials", "WaStore", "BinaryNode"]
