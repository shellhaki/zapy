"""App-state mutation coordinator (mirrors ``WaAppStateMutationCoordinator``).

TEMPORARY (sibling layers not yet ported): the ``WA_APPSTATE_*`` schema
table, the legacy index-arg map, the collection states, the enum helpers and
the mutation-event parser below are verbatim ports of ``src/appstate-spec.ts``
(generated from ``spec/appstate``), ``src/protocol/appstate.ts`` and
``src/client/events/appstate-mutation.ts``, plus the used parts of
``src/protocol/jid.ts``. They move to ``zapy._appstate`` / ``zapy._protocol``
once those land; the call sites already match the canonical shapes.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._infra.log import Logger
from zapy._message.messaging import ServerClock
from zapy._proto import WAProto_pb2
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.contracts.message import WaMessageStore
from zapy._util.coercion import resolve_positive
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/appstate.ts``.
_WA_APP_STATE_COLLECTION_STATES: dict[str, str] = {
    "SUCCESS": "success",
    "SUCCESS_HAS_MORE": "success_has_more",
    "CONFLICT": "conflict",
    "CONFLICT_HAS_MORE": "conflict_has_more",
    "ERROR_RETRY": "error_retry",
    "ERROR_FATAL": "error_fatal",
    "BLOCKED": "blocked",
}

_WA_APP_STATE_ARCHIVE_RANGE_DEFAULT_LIMIT: int = 256

_WA_EMPTY_MUTATION_MAC: bytes = b""

# Verbatim ``src/appstate-spec.ts``.
_WA_APPSTATE_LEGACY_INDEX_ARGS: dict[str, dict[str, str]] = {
    "LabelEdit": {"id": "labelId"},
    "BusinessBroadcastCampaign": {"campaign": "campaignId"},
}


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    return "@" not in jid[:at_index]


def _is_lid_jid(jid: str) -> bool:
    """Whether the JID lives on the `@lid` server."""
    return _is_jid_type(jid, "lid")


def _is_user_jid(jid: str) -> bool:
    """Whether the JID lives on the `@s.whatsapp.net` server."""
    return _is_jid_type(jid, "s.whatsapp.net")


def _is_group_jid(jid: str) -> bool:
    """Whether the JID lives on the `@g.us` server."""
    return _is_jid_type(jid, "g.us")


def _is_broadcast_jid(jid: str) -> bool:
    """Whether the JID lives on the `@broadcast` server."""
    return _is_jid_type(jid, "broadcast")


def _is_group_or_broadcast_jid(jid: str) -> bool:
    """Whether the JID is a group or broadcast JID."""
    return _is_group_jid(jid) or _is_broadcast_jid(jid)


def _normalize_recipient_jid(to: str) -> str:
    """Normalize a user-supplied recipient into a canonical JID."""
    text = to.strip()
    if not text:
        raise ValueError("recipient cannot be empty")
    has_dash = False
    for char in text:
        if char == "@":
            return text
        if char == "-":
            has_dash = True
    digits = "".join(char for char in text if char.isdigit())
    if has_dash:
        return f"{text}@g.us"
    if not digits:
        raise ValueError(f"invalid recipient: {to}")
    return f"{digits}@s.whatsapp.net"


def _to_user_jid(jid: str) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    user = jid[:colon_index]
    server = jid[at_index + 1 :]
    device = jid[colon_index + 1 : at_index]
    if not device or not device.isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{user}@{server}"


def _normalize_device_jid(jid: str) -> str:
    """Return the JID in its full device form (`user@server` when device is 0)."""
    at_index = jid.find("@")
    if at_index < 1:
        raise ValueError(f"invalid jid: {jid}")
    user_part = jid[:at_index]
    server = jid[at_index + 1 :]
    if ":" in user_part:
        user, device_text = user_part.split(":", 1)
        device = int(device_text) if device_text.isdigit() else 0
    else:
        user, device = user_part, 0
    if device == 0:
        return f"{user}@{server}"
    return f"{user}:{device}@{server}"


# Index parts are 4-tuples: (kind, literal_value, name, proto_enum).
_IndexPart = tuple[str, str | None, str | None, str | None]


@dataclass(frozen=True, slots=True)
class _WaAppstateSchema:
    """One app-state schema row (verbatim ``spec/appstate`` shape)."""

    name: str
    collection: str
    version: int
    scope: str
    value_field: str | None
    value_proto_type: str | None
    value_enum_fields: dict[str, str] | None
    index_parts: tuple[_IndexPart, ...]


def _schema(
    name: str,
    collection: str,
    version: int,
    scope: str,
    value_field: str | None,
    value_proto_type: str | None,
    value_enum_fields: dict[str, str] | None,
    index_parts: tuple[_IndexPart, ...],
) -> _WaAppstateSchema:
    """Build one schema row (keeps the generated table below compact)."""
    return _WaAppstateSchema(
        name=name,
        collection=collection,
        version=version,
        scope=scope,
        value_field=value_field,
        value_proto_type=value_proto_type,
        value_enum_fields=value_enum_fields,
        index_parts=index_parts,
    )


_WA_APPSTATE_SCHEMAS: dict[str, _WaAppstateSchema] = {
    "AdsCtwaPerCustomerDataSharing": _schema(
        "ctwaPerCustomerDataSharing",
        "regular_high",
        1,
        "account",
        "ctwaPerCustomerDataSharingAction",
        "SyncActionValue.CtwaPerCustomerDataSharingAction",
        None,
        (
            ("literal", "ctwaPerCustomerDataSharing", None, None),
            ("string", None, "accountLid", None),
        ),
    ),
    "Agent": _schema(
        "deviceAgent",
        "regular",
        7,
        "account",
        "agentAction",
        "SyncActionValue.AgentAction",
        None,
        (
            ("literal", "deviceAgent", None, None),
            ("string", None, "agentId", None),
        ),
    ),
    "AiThreadDelete": _schema(
        "ai_thread_delete",
        "regular_high",
        7,
        "chat",
        None,
        None,
        None,
        (
            ("literal", "ai_thread_delete", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "id", None),
        ),
    ),
    "AiThreadPin": _schema(
        "thread_pin",
        "regular_low",
        7,
        "chat",
        "threadPinAction",
        "SyncActionValue.ThreadPinAction",
        None,
        (
            ("literal", "thread_pin", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "id", None),
        ),
    ),
    "AiThreadRename": _schema(
        "ai_thread_rename",
        "regular_low",
        7,
        "chat",
        "aiThreadRenameAction",
        "SyncActionValue.AiThreadRenameAction",
        None,
        (
            ("literal", "ai_thread_rename", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "id", None),
        ),
    ),
    "AndroidUnsupportedActions": _schema(
        "android_unsupported_actions",
        "regular_low",
        4,
        "account",
        "androidUnsupportedActions",
        "SyncActionValue.AndroidUnsupportedActions",
        None,
        (("literal", "android_unsupported_actions", None, None),),
    ),
    "Archive": _schema(
        "archive",
        "regular_low",
        3,
        "chatMessageRange",
        "archiveChatAction",
        "SyncActionValue.ArchiveChatAction",
        None,
        (
            ("literal", "archive", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "AvatarUpdated": _schema(
        "avatar_updated_action",
        "regular",
        7,
        "account",
        None,
        None,
        None,
        (("literal", "avatar_updated_action", None, None),),
    ),
    "BBProPendingCustomerBaseAction": _schema(
        "bb_pro_pending_customer_base_action",
        "regular_low",
        7,
        "account",
        "bbProPendingCustomerBaseAction",
        "SyncActionValue.BBProPendingCustomerBaseAction",
        None,
        (
            ("literal", "bb_pro_pending_customer_base_action", None, None),
            ("string", None, "action", None),
        ),
    ),
    "BizAiSettingsNudge": _schema(
        "biz_ai_settings_nudge",
        "regular_high",
        1,
        "account",
        "bizAiSettingsNudgeAction",
        "SyncActionValue.BizAISettingsNudgeAction",
        {"category": "BizAISettingsNudgeAction.BizAISettingsCategory"},
        (("literal", "biz_ai_settings_nudge", None, None),),
    ),
    "BotWelcomeRequest": _schema(
        "bot_welcome_request",
        "regular_low",
        2,
        "chat",
        "botWelcomeRequestAction",
        "SyncActionValue.BotWelcomeRequestAction",
        None,
        (
            ("literal", "bot_welcome_request", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "BusinessBroadcastCampaign": _schema(
        "business_broadcast_campaign",
        "regular",
        1,
        "account",
        "businessBroadcastCampaignAction",
        "SyncActionValue.BusinessBroadcastCampaignAction",
        {
            "bbProStatus": "BusinessBroadcastCampaignBBProStatus",
            "status": "BusinessBroadcastCampaignStatus",
        },
        (
            ("literal", "business_broadcast_campaign", None, None),
            ("string", None, "campaignId", None),
        ),
    ),
    "BusinessBroadcastInsights": _schema(
        "business_broadcast_insights_sync",
        "regular",
        1,
        "account",
        "businessBroadcastInsightsAction",
        "SyncActionValue.BusinessBroadcastInsightsAction",
        None,
        (
            ("literal", "business_broadcast_insights_sync", None, None),
            ("string", None, "campaignId", None),
        ),
    ),
    "BusinessBroadcastList": _schema(
        "business_broadcast_list",
        "regular",
        1,
        "account",
        "businessBroadcastListAction",
        "SyncActionValue.BusinessBroadcastListAction",
        None,
        (
            ("literal", "business_broadcast_list", None, None),
            ("string", None, "id", None),
        ),
    ),
    "CallLog": _schema(
        "call_log",
        "regular",
        1,
        "account",
        "callLogAction",
        "SyncActionValue.CallLogAction",
        {
            "callLogRecord.callResult": "CallLogRecord.CallResult",
            "callLogRecord.callType": "CallLogRecord.CallType",
            "callLogRecord.participants.callResult": "CallLogRecord.CallResult",
            "callLogRecord.silenceReason": "CallLogRecord.SilenceReason",
        },
        (
            ("literal", "call_log", None, None),
            ("string", None, "key1", None),
            ("string", None, "callId", None),
            ("string", None, "fromMe", None),
        ),
    ),
    "ChatAssignment": _schema(
        "agentChatAssignment",
        "regular",
        7,
        "chat",
        "chatAssignment",
        "SyncActionValue.ChatAssignmentAction",
        None,
        (
            ("literal", "agentChatAssignment", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "ChatAssignmentOpenedStatus": _schema(
        "agentChatAssignmentOpenedStatus",
        "regular",
        7,
        "chat",
        "chatAssignmentOpenedStatus",
        "SyncActionValue.ChatAssignmentOpenedStatusAction",
        None,
        (
            ("literal", "agentChatAssignmentOpenedStatus", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "agentId", None),
        ),
    ),
    "ChatLockSettings": _schema(
        "setting_chatLock",
        "regular_low",
        7,
        "account",
        "chatLockSettings",
        "ChatLockSettings",
        None,
        (("literal", "setting_chatLock", None, None),),
    ),
    "ClearChat": _schema(
        "clearChat",
        "regular_high",
        6,
        "chatMessageRange",
        "clearChatAction",
        "SyncActionValue.ClearChatAction",
        None,
        (
            ("literal", "clearChat", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "deleteStarred", None),
            ("string", None, "deleteMedia", None),
        ),
    ),
    "Contact": _schema(
        "contact",
        "critical_unblock_low",
        2,
        "account",
        "contactAction",
        "SyncActionValue.ContactAction",
        None,
        (
            ("literal", "contact", None, None),
            ("string", None, "id", None),
        ),
    ),
    "ContactManagerMetadata": _schema(
        "contact_manager_metadata",
        "regular_low",
        1,
        "account",
        "contactManagerMetadataAction",
        "SyncActionValue.ContactManagerMetadataAction",
        None,
        (
            ("literal", "contact_manager_metadata", None, None),
            ("string", None, "key1", None),
        ),
    ),
    "CustomPaymentMethods": _schema(
        "custom_payment_methods",
        "regular_low",
        7,
        "account",
        "customPaymentMethodsAction",
        "SyncActionValue.CustomPaymentMethodsAction",
        None,
        (("literal", "custom_payment_methods", None, None),),
    ),
    "CustomerData": _schema(
        "customer_data",
        "regular_low",
        1,
        "account",
        "customerDataAction",
        "SyncActionValue.CustomerDataAction",
        None,
        (
            ("literal", "customer_data", None, None),
            ("string", None, "chatJid", None),
        ),
    ),
    "DeleteChat": _schema(
        "deleteChat",
        "regular_high",
        6,
        "chatMessageRange",
        "deleteChatAction",
        "SyncActionValue.DeleteChatAction",
        None,
        (
            ("literal", "deleteChat", None, None),
            ("jid", None, "chatJid", None),
            ("string", None, "deleteMedia", None),
        ),
    ),
    "DeleteMessageForMe": _schema(
        "deleteMessageForMe",
        "regular_high",
        3,
        "message",
        "deleteMessageForMeAction",
        "SyncActionValue.DeleteMessageForMeAction",
        None,
        (
            ("literal", "deleteMessageForMe", None, None),
            ("jid", None, "remote", None),
            ("string", None, "id", None),
            ("boolString", None, "fromMe", None),
            ("jidOrZero", None, "participant", None),
        ),
    ),
    "DetectedOutcomeStatus": _schema(
        "detected_outcomes_status_action",
        "regular",
        1,
        "account",
        "detectedOutcomesStatusAction",
        "SyncActionValue.DetectedOutcomesStatusAction",
        None,
        (("literal", "detected_outcomes_status_action", None, None),),
    ),
    "DeviceCapabilities": _schema(
        "device_capabilities",
        "regular_low",
        7,
        "account",
        "deviceCapabilities",
        "DeviceCapabilities",
        None,
        (
            ("literal", "device_capabilities", None, None),
            ("string", None, "jid", None),
        ),
    ),
    "DeviceCapabilitiesV2": _schema(
        "device_capabilities_v2",
        "regular_low",
        7,
        "account",
        "deviceCapabilitiesV2",
        "DeviceCapabilities",
        None,
        (
            ("literal", "device_capabilities_v2", None, None),
            ("string", None, "jid", None),
        ),
    ),
    "DisableLinkPreviews": _schema(
        "setting_disableLinkPreviews",
        "regular",
        8,
        "account",
        "privacySettingDisableLinkPreviewsAction",
        "SyncActionValue.PrivacySettingDisableLinkPreviewsAction",
        None,
        (("literal", "setting_disableLinkPreviews", None, None),),
    ),
    "ExternalWebBeta": _schema(
        "external_web_beta",
        "regular",
        3,
        "account",
        "externalWebBetaAction",
        "SyncActionValue.ExternalWebBetaAction",
        None,
        (("literal", "external_web_beta", None, None),),
    ),
    "FavoriteSticker": _schema(
        "favoriteSticker",
        "regular_low",
        7,
        "account",
        "stickerAction",
        "SyncActionValue.StickerAction",
        None,
        (
            ("literal", "favoriteSticker", None, None),
            ("string", None, "filehash", None),
        ),
    ),
    "Favorites": _schema(
        "favorites",
        "regular_high",
        1,
        "account",
        "favoritesAction",
        "SyncActionValue.FavoritesAction",
        None,
        (("literal", "favorites", None, None),),
    ),
    "GroupHistoryToggle": _schema(
        "group_history_toggle",
        "regular_low",
        1,
        "chat",
        "groupHistoryToggleAction",
        "SyncActionValue.GroupHistoryToggleAction",
        {"groupHistoryToggleMode": "GroupHistoryToggleAction.GroupHistoryToggleMode"},
        (
            ("literal", "group_history_toggle", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "InteractiveMessageAction": _schema(
        "interactive_message_action",
        "regular_low",
        1,
        "message",
        "interactiveMessageAction",
        "SyncActionValue.InteractiveMessageAction",
        {"type": "InteractiveMessageAction.InteractiveMessageActionMode"},
        (
            ("literal", "interactive_message_action", None, None),
            ("jid", None, "remote", None),
            ("string", None, "id", None),
            ("boolString", None, "fromMe", None),
            ("jidOrZero", None, "participant", None),
            ("string", None, "arg5", None),
        ),
    ),
    "LabelEdit": _schema(
        "label_edit",
        "regular",
        3,
        "account",
        "labelEditAction",
        "SyncActionValue.LabelEditAction",
        {"type": "LabelEditAction.ListType"},
        (
            ("literal", "label_edit", None, None),
            ("string", None, "labelId", None),
        ),
    ),
    "LabelJid": _schema(
        "label_jid",
        "regular",
        3,
        "chatOrContact",
        "labelAssociationAction",
        "SyncActionValue.LabelAssociationAction",
        None,
        (
            ("literal", "label_jid", None, None),
            ("string", None, "labelId", None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "LabelReordering": _schema(
        "label_reordering",
        "regular",
        3,
        "account",
        "labelReorderingAction",
        "SyncActionValue.LabelReorderingAction",
        None,
        (("literal", "label_reordering", None, None),),
    ),
    "LabelSublist": _schema(
        "label_sublist",
        "regular",
        1,
        "chatOrContact",
        "labelSublistAction",
        "SyncActionValue.LabelSublistAction",
        None,
        (
            ("literal", "label_sublist", None, None),
            ("string", None, "predefinedId", None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "LidContact": _schema(
        "lid_contact",
        "critical_unblock_low",
        1,
        "account",
        "lidContactAction",
        "SyncActionValue.LidContactAction",
        None,
        (
            ("literal", "lid_contact", None, None),
            ("string", None, "id", None),
        ),
    ),
    "LocaleSetting": _schema(
        "setting_locale",
        "critical_block",
        3,
        "account",
        "localeSetting",
        "SyncActionValue.LocaleSetting",
        None,
        (("literal", "setting_locale", None, None),),
    ),
    "LockChat": _schema(
        "lock",
        "regular_low",
        7,
        "chat",
        "lockChatAction",
        "SyncActionValue.LockChatAction",
        None,
        (
            ("literal", "lock", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "MarkChatAsRead": _schema(
        "markChatAsRead",
        "regular_low",
        3,
        "chatMessageRange",
        "markChatAsReadAction",
        "SyncActionValue.MarkChatAsReadAction",
        None,
        (
            ("literal", "markChatAsRead", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "MarketingMessage": _schema(
        "marketingMessage",
        "regular",
        7,
        "account",
        "marketingMessageAction",
        "SyncActionValue.MarketingMessageAction",
        {"type": "MarketingMessageAction.MarketingMessagePrototypeType"},
        (
            ("literal", "marketingMessage", None, None),
            ("string", None, "id", None),
        ),
    ),
    "MarketingMessageBroadcast": _schema(
        "marketingMessageBroadcast",
        "regular",
        7,
        "account",
        None,
        None,
        None,
        (
            ("literal", "marketingMessageBroadcast", None, None),
            ("string", None, "premiumMessageId", None),
            ("string", None, "messageId", None),
        ),
    ),
    "MerchantPaymentPartner": _schema(
        "merchant_payment_partner",
        "regular_low",
        7,
        "account",
        None,
        None,
        None,
        (("literal", "merchant_payment_partner", None, None),),
    ),
    "Mute": _schema(
        "mute",
        "regular_high",
        2,
        "chat",
        "muteAction",
        "SyncActionValue.MuteAction",
        None,
        (
            ("literal", "mute", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "NctSaltSync": _schema(
        "nct_salt_sync",
        "regular_high",
        1,
        "account",
        "nctSaltSyncAction",
        "SyncActionValue.NctSaltSyncAction",
        None,
        (("literal", "nct_salt_sync", None, None),),
    ),
    "NoteEdit": _schema(
        "note_edit",
        "regular_low",
        7,
        "account",
        "noteEditAction",
        "SyncActionValue.NoteEditAction",
        {"type": "NoteEditAction.NoteType"},
        (
            ("literal", "note_edit", None, None),
            ("string", None, "id", None),
        ),
    ),
    "Nux": _schema(
        "nux",
        "regular_low",
        7,
        "account",
        "nuxAction",
        "SyncActionValue.NuxAction",
        None,
        (
            ("literal", "nux", None, None),
            ("string", None, "nuxKey", None),
        ),
    ),
    "OutContact": _schema(
        "out_contact",
        "regular_low",
        1,
        "account",
        "outContactAction",
        "SyncActionValue.OutContactAction",
        None,
        (
            ("literal", "out_contact", None, None),
            ("string", None, "id", None),
        ),
    ),
    "PaymentInfo": _schema(
        "payment_info",
        "regular_low",
        7,
        "account",
        "paymentInfoAction",
        "SyncActionValue.PaymentInfoAction",
        None,
        (("literal", "payment_info", None, None),),
    ),
    "PaymentTos": _schema(
        "payment_tos",
        "regular_low",
        7,
        "account",
        "paymentTosAction",
        "SyncActionValue.PaymentTosAction",
        {"paymentNotice": "PaymentTosAction.PaymentNotice"},
        (("literal", "payment_tos", None, None),),
    ),
    "Pin": _schema(
        "pin_v1",
        "regular_low",
        5,
        "chat",
        "pinAction",
        "SyncActionValue.PinAction",
        None,
        (
            ("literal", "pin_v1", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
    "PnForLidChat": _schema(
        "pnForLidChat",
        "regular",
        8,
        "account",
        "pnForLidChatAction",
        "SyncActionValue.PnForLidChatAction",
        None,
        (
            ("literal", "pnForLidChat", None, None),
            ("string", None, "lid", None),
        ),
    ),
    "PrimaryFeature": _schema(
        "primary_feature",
        "regular",
        7,
        "account",
        "primaryFeature",
        "SyncActionValue.PrimaryFeature",
        None,
        (("literal", "primary_feature", None, None),),
    ),
    "PrimaryVersion": _schema(
        "primary_version",
        "regular_low",
        7,
        "account",
        "primaryVersionAction",
        "SyncActionValue.PrimaryVersionAction",
        None,
        (
            ("literal", "primary_version", None, None),
            ("string", None, "key1", None),
        ),
    ),
    "QuickReply": _schema(
        "quick_reply",
        "regular",
        2,
        "account",
        "quickReplyAction",
        "SyncActionValue.QuickReplyAction",
        None,
        (
            ("literal", "quick_reply", None, None),
            ("string", None, "id", None),
        ),
    ),
    "RemoveRecentSticker": _schema(
        "removeRecentSticker",
        "regular_low",
        7,
        "account",
        "removeRecentStickerAction",
        "SyncActionValue.RemoveRecentStickerAction",
        None,
        (
            ("literal", "removeRecentSticker", None, None),
            ("string", None, "filehash", None),
        ),
    ),
    "Sentinel": _schema(
        "sentinel",
        "regular_low",
        3,
        "account",
        "keyExpiration",
        "SyncActionValue.KeyExpiration",
        None,
        (
            ("literal", "sentinel", None, None),
            ("string", None, "collection", None),
        ),
    ),
    "SettingPushName": _schema(
        "setting_pushName",
        "critical_block",
        1,
        "account",
        "pushNameSetting",
        "SyncActionValue.PushNameSetting",
        None,
        (("literal", "setting_pushName", None, None),),
    ),
    "SettingsSync": _schema(
        "settings_sync",
        "regular_low",
        1,
        "account",
        "settingsSyncAction",
        "SyncActionValue.SettingsSyncAction",
        {
            "bannerNotificationDisplayMode": "SettingsSyncAction.DisplayMode",
            "mediaAutoDownloadQuality": (
                "SettingsSyncAction.MediaAutoDownloadQualitySetting"
            ),
            "mediaUploadQuality": "SettingsSyncAction.MediaQualitySetting",
            "unreadCounterBadgeDisplayMode": "SettingsSyncAction.DisplayMode",
        },
        (
            ("literal", "settings_sync", None, None),
            ("enum", None, "settingPlatform", "SettingsSyncAction.SettingPlatform"),
            ("enum", None, "settingKey", "SettingsSyncAction.SettingKey"),
            ("jid", None, "chatJid", None),
        ),
    ),
    "ShareOwnPn": _schema(
        "shareOwnPn",
        "regular",
        8,
        "account",
        None,
        None,
        None,
        (
            ("literal", "shareOwnPn", None, None),
            ("string", None, "lid", None),
        ),
    ),
    "Star": _schema(
        "star",
        "regular_high",
        2,
        "message",
        "starAction",
        "SyncActionValue.StarAction",
        None,
        (
            ("literal", "star", None, None),
            ("jid", None, "remote", None),
            ("string", None, "id", None),
            ("boolString", None, "fromMe", None),
            ("jidOrZero", None, "participant", None),
        ),
    ),
    "StatusPrivacy": _schema(
        "status_privacy",
        "regular_high",
        7,
        "account",
        "statusPrivacy",
        "SyncActionValue.StatusPrivacyAction",
        {
            "mode": "StatusPrivacyAction.StatusDistributionMode",
            "modes": "StatusPrivacyAction.StatusDistributionMode",
        },
        (("literal", "status_privacy", None, None),),
    ),
    "SubscriptionsSyncV2": _schema(
        "subscriptions_sync_v2",
        "regular",
        1,
        "account",
        "subscriptionsSyncV2Action",
        "SyncActionValue.SubscriptionsSyncV2Action",
        None,
        (("literal", "subscriptions_sync_v2", None, None),),
    ),
    "TimeFormat": _schema(
        "time_format",
        "regular_low",
        7,
        "account",
        "timeFormatAction",
        "SyncActionValue.TimeFormatAction",
        None,
        (("literal", "time_format", None, None),),
    ),
    "UnarchiveChatsSetting": _schema(
        "setting_unarchiveChats",
        "regular_low",
        4,
        "account",
        "unarchiveChatsSetting",
        "SyncActionValue.UnarchiveChatsSetting",
        None,
        (("literal", "setting_unarchiveChats", None, None),),
    ),
    "UserStatusMute": _schema(
        "userStatusMute",
        "regular_high",
        7,
        "account",
        "userStatusMuteAction",
        "SyncActionValue.UserStatusMuteAction",
        None,
        (
            ("literal", "userStatusMute", None, None),
            ("string", None, "id", None),
        ),
    ),
    "VoipRelayAllCalls": _schema(
        "setting_relayAllCalls",
        "regular",
        1,
        "account",
        "privacySettingRelayAllCalls",
        "SyncActionValue.PrivacySettingRelayAllCalls",
        None,
        (("literal", "setting_relayAllCalls", None, None),),
    ),
    "WaffleAccountLinkState": _schema(
        "waffle_account_link_state",
        "regular_high",
        1,
        "account",
        "waffleAccountLinkStateAction",
        "SyncActionValue.WaffleAccountLinkStateAction",
        {"linkState": "WaffleAccountLinkStateAction.AccountLinkState"},
        (("literal", "waffle_account_link_state", None, None),),
    ),
    "WasaRootSecret": _schema(
        "wasa_root_secret",
        "regular_high",
        1,
        "chat",
        "wasaRootSecretAction",
        "SyncActionValue.WASARootSecretAction",
        {"secrets.status": "WASARootSecretAction.RootSecretEntry.Status"},
        (
            ("literal", "wasa_root_secret", None, None),
            ("jid", None, "chatJid", None),
        ),
    ),
}

_WA_APPSTATE_SCHEMA_BY_ACTION_NAME: dict[str, str] = {
    schema.name: key for key, schema in _WA_APPSTATE_SCHEMAS.items()
}


def get_appstate_schema_by_action_name(
    action_name: str,
) -> tuple[str, _WaAppstateSchema] | None:
    """Resolve an action wire name to its schema key and schema."""
    key = _WA_APPSTATE_SCHEMA_BY_ACTION_NAME.get(action_name)
    if key is None:
        return None
    return key, _WA_APPSTATE_SCHEMAS[key]


def _resolve_enum_object(proto_enum_path: str) -> Any | None:
    """Resolve a dotted enum path below ``SyncActionValue`` (or top level)."""
    cursor: Any = WAProto_pb2.SyncActionValue
    for segment in proto_enum_path.split("."):
        cursor = getattr(cursor, segment, None)
        if cursor is None:
            break
    if cursor is not None:
        return cursor
    return getattr(WAProto_pb2, proto_enum_path, None)


def encode_enum_value(proto_enum_path: str, name: str) -> int | None:
    """Encode an enum name to its number, or ``None`` when unresolvable."""
    enum_obj = _resolve_enum_object(proto_enum_path)
    if enum_obj is None:
        return None
    try:
        return int(enum_obj.Value(name))
    except Exception:
        return None


def decode_enum_value(proto_enum_path: str, value: int) -> str | None:
    """Decode an enum number to its name, or ``None`` when unresolvable."""
    enum_obj = _resolve_enum_object(proto_enum_path)
    if enum_obj is None:
        return None
    try:
        return str(enum_obj.Name(value))
    except Exception:
        return None


def decode_index_args_from_schema(
    schema: _WaAppstateSchema, parts: Sequence[str]
) -> dict[str, Any] | None:
    """Decode index parts into a fresh args dict, or ``None`` on mismatch."""
    if len(parts) != len(schema.index_parts):
        return None
    args: dict[str, Any] = {}
    for part, raw in zip(schema.index_parts, parts):
        kind, _literal, name, proto_enum = part
        if kind == "literal":
            continue
        if name is None:
            return None
        if kind == "boolString":
            if raw != "0" and raw != "1":
                return None
            args[name] = raw == "1"
            continue
        if kind == "jidOrZero":
            args[name] = None if raw == "0" else raw
            continue
        if kind == "enum":
            if proto_enum is None:
                return None
            numeric = int(raw) if raw.lstrip("-").isdigit() else None
            decoded = (
                decode_enum_value(proto_enum, numeric) if numeric is not None else None
            )
            args[name] = decoded if decoded is not None else raw
            continue
        args[name] = raw
    return args


def build_mutation_index_from_schema(
    schema: _WaAppstateSchema, index_args: Mapping[str, Any]
) -> str:
    """Build the wire-level JSON index string for ``schema``."""
    parts: list[str] = []
    for part in schema.index_parts:
        kind, literal, name, proto_enum = part
        if kind == "literal":
            parts.append(literal or "")
            continue
        if name is None:
            raise ValueError(
                f'app-state index part for schema "{schema.name}" is missing a name'
            )
        arg = index_args.get(name)
        if kind == "boolString":
            parts.append("1" if arg else "0")
            continue
        if kind == "jidOrZero":
            if arg is None:
                from_me_slot = next(
                    (
                        item
                        for item in schema.index_parts
                        if item[0] == "boolString" and item[2] == "fromMe"
                    ),
                    None,
                )
                if from_me_slot is not None and index_args.get("fromMe") is not True:
                    raise ValueError(
                        f'app-state index arg "{name}" for schema "{schema.name}"'
                        " requires a JID when fromMe is not true"
                    )
                parts.append("0")
                continue
            parts.append(str(arg))
            continue
        if kind == "enum":
            if isinstance(arg, bool):
                raise ValueError(
                    f'app-state enum index arg "{name}" for schema "{schema.name}"'
                    " must be a string"
                )
            if isinstance(arg, int):
                parts.append(str(arg))
                continue
            if not isinstance(arg, str):
                raise ValueError(
                    f'app-state enum index arg "{name}" for schema "{schema.name}"'
                    " must be a string"
                )
            numeric = encode_enum_value(proto_enum or "", arg)
            if numeric is None:
                raise ValueError(
                    f'app-state enum index arg "{name}"="{arg}" is not in enum'
                    f" {proto_enum}"
                )
            parts.append(str(numeric))
            continue
        if not isinstance(arg, str):
            raise ValueError(
                f'app-state index arg "{name}" for schema "{schema.name}"'
                " must be a string"
            )
        parts.append(arg)
    return json.dumps(parts)


@dataclass(frozen=True, slots=True)
class WaAppStateMutationInput:
    """One pending app-state mutation (verbatim ``WaAppStateMutationInput``)."""

    collection: str
    operation: str
    index: str
    value: dict[str, Any] | None = None
    version: int = 0
    timestamp: int = 0


def build_set_mutation_from_schema(
    *,
    schema: _WaAppstateSchema,
    index_args: Mapping[str, Any],
    value: Mapping[str, Any],
    timestamp: int,
) -> WaAppStateMutationInput:
    """Build a `set` mutation input against ``schema``."""
    return WaAppStateMutationInput(
        collection=schema.collection,
        operation="set",
        index=build_mutation_index_from_schema(schema, index_args),
        value={**dict(value), "timestamp": timestamp},
        version=schema.version,
        timestamp=timestamp,
    )


def build_remove_mutation_from_schema(
    *,
    schema: _WaAppstateSchema,
    index_args: Mapping[str, Any],
    timestamp: int,
) -> WaAppStateMutationInput:
    """Build a `remove` mutation input against ``schema``."""
    return WaAppStateMutationInput(
        collection=schema.collection,
        operation="remove",
        index=build_mutation_index_from_schema(schema, index_args),
        version=schema.version,
        timestamp=timestamp,
    )


@dataclass(frozen=True, slots=True)
class WaAppStateMutation:
    """One applied app-state mutation (verbatim ``WaAppStateMutation``)."""

    collection: str
    operation: str
    source: str
    index: str
    value: dict[str, Any] | None
    version: int
    index_mac: bytes
    value_mac: bytes
    key_id: bytes
    timestamp: int


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionSyncResult:
    """Sync outcome of one collection, with its mutations when present."""

    collection: str
    state: str
    version: int | None = None
    mutations: Sequence[WaAppStateMutation] | None = None


@dataclass(frozen=True, slots=True)
class WaAppStateSyncResult:
    """Per-collection result of an app-state sync round."""

    collections: Sequence[WaAppStateCollectionSyncResult] = ()


@dataclass(frozen=True, slots=True)
class WaAppStateSyncOptions:
    """Sync-round options: scope, pending mutations, blob downloads."""

    collections: Sequence[str] | None = None
    pending_mutations: Sequence[WaAppStateMutationInput] | None = None
    download_external_blob: (
        Callable[[str, str, Mapping[str, Any]], Awaitable[bytes]] | None
    ) = None
    timeout_ms: float | None = None


@dataclass(frozen=True, slots=True)
class WaAppStateMessageKey:
    """Message key subset used in app-state mutation calls."""

    chat_jid: str
    id: str
    from_me: bool
    participant_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaClearChatOptions:
    """Clear-chat flags (starred messages / media preserved by default)."""

    delete_starred: bool = False
    delete_media: bool = False


@dataclass(frozen=True, slots=True)
class WaDeleteChatOptions:
    """Delete-chat flags (media preserved by default)."""

    delete_media: bool = False


@dataclass(frozen=True, slots=True)
class WaDeleteMessageForMeOptions:
    """Delete-for-me flags plus the optional message timestamp."""

    delete_media: bool = False
    message_timestamp_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaSetStatusPrivacyInput:
    """Status-broadcast distribution policy plus allow/deny lists."""

    mode: int | str
    user_jids: Sequence[str] | None = None
    share_to_fb: bool | None = None
    share_to_ig: bool | None = None


@dataclass(frozen=True, slots=True)
class WaBroadcastListParticipant:
    """One broadcast-list member in both addressing forms."""

    lid_jid: str
    pn_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaSetBroadcastListInput:
    """Create-or-update payload for the broadcast list ``id``."""

    id: str
    list_name: str
    participants: Sequence[WaBroadcastListParticipant] = ()
    label_ids: Sequence[str] | None = None


class WaAppStateSyncClient(Protocol):
    """Sync-round surface ``WaAppStateMutationCoordinator`` consumes."""

    async def sync(
        self, options: WaAppStateSyncOptions | None = None
    ) -> WaAppStateSyncResult: ...


class WaMediaTransferClient(Protocol):
    """Blob download surface ``WaAppStateMutationCoordinator`` consumes."""

    async def download_and_decrypt(self, options: Mapping[str, Any]) -> bytes: ...


async def download_external_blob_reference(
    media_transfer: WaMediaTransferClient,
    reference: Mapping[str, Any],
) -> bytes:
    """Download and decrypt an external app-state blob via the media client."""
    direct_path = reference.get("directPath")
    if not direct_path:
        raise ValueError("external blob reference is missing directPath")
    return await media_transfer.download_and_decrypt(
        {
            "directPath": direct_path,
            "mediaType": "md-app-state",
            "mediaKey": reference.get("mediaKey"),
            "fileSha256": reference.get("fileSha256"),
            "fileEncSha256": reference.get("fileEncSha256"),
        }
    )


def _decode_value_at_path(value: Any, segments: Sequence[str], enum_path: str) -> Any:
    if isinstance(value, list):
        return [_decode_value_at_path(item, segments, enum_path) for item in value]
    if isinstance(value, dict) and segments:
        head, rest = segments[0], segments[1:]
        if head not in value:
            return value
        out = dict(value)
        if not rest:
            current = out[head]
            if isinstance(current, list):
                out[head] = [
                    decoded
                    if isinstance(item, int)
                    and not isinstance(item, bool)
                    and (decoded := decode_enum_value(enum_path, item)) is not None
                    else item
                    for item in current
                ]
            elif (
                isinstance(current, int)
                and not isinstance(current, bool)
                and decode_enum_value(enum_path, current) is not None
            ):
                out[head] = decode_enum_value(enum_path, current)
        else:
            out[head] = _decode_value_at_path(out[head], rest, enum_path)
        return out
    return value


def _apply_enum_decode_to_data(
    enum_fields: dict[str, str] | None, data: dict[str, Any]
) -> dict[str, Any]:
    if not enum_fields:
        return data
    out = data
    for field_path, enum_path in enum_fields.items():
        if _resolve_enum_object(enum_path) is None:
            continue
        decoded = _decode_value_at_path(out, field_path.split("."), enum_path)
        out = decoded if isinstance(decoded, dict) else out
    return out


def _unwrap_data(
    schema: _WaAppstateSchema, value: dict[str, Any] | None
) -> dict[str, Any] | None:
    if not value:
        return None
    if schema.value_field is None:
        return {key: item for key, item in value.items() if key != "timestamp"}
    sub = value.get(schema.value_field)
    if not isinstance(sub, dict):
        return None
    return _apply_enum_decode_to_data(schema.value_enum_fields, dict(sub))


def _parse_index_parts(index: str) -> list[str] | None:
    try:
        parsed = json.loads(index)
    except ValueError:
        return None
    if not isinstance(parsed, list):
        return None
    parts: list[str] = []
    for item in parsed:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, bool):
            parts.append("true" if item else "false")
        elif isinstance(item, (int, float)):
            parts.append(str(int(item)) if float(item).is_integer() else str(item))
        else:
            return None
    return parts


def parse_app_state_mutation_event(
    mutation: WaAppStateMutation,
) -> dict[str, Any] | None:
    """Parse one applied mutation into its ``app_state_mutation`` event dict."""
    parts = _parse_index_parts(mutation.index)
    if not parts:
        return None
    resolved = get_appstate_schema_by_action_name(parts[0])
    if resolved is None:
        return None
    key, schema = resolved
    index_args = decode_index_args_from_schema(schema, parts)
    if index_args is None:
        return None
    legacy = _WA_APPSTATE_LEGACY_INDEX_ARGS.get(key)
    if legacy:
        for legacy_name, current_name in legacy.items():
            index_args[legacy_name] = index_args.get(current_name)
    base: dict[str, Any] = {
        "source": mutation.source,
        "collection": mutation.collection,
        "version": mutation.version,
        "timestamp": mutation.timestamp,
        "_raw": {
            "index": mutation.index,
            "indexParts": parts,
            "value": mutation.value,
        },
    }
    if mutation.operation == "remove":
        return {"schema": key, "operation": "remove", **index_args, **base}
    data = _unwrap_data(schema, mutation.value)
    return {"schema": key, "operation": "set", **index_args, **(data or {}), **base}


def _split_flat_input(
    schema: _WaAppstateSchema, flat_input: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    index_names = {
        part[2] for part in schema.index_parts if part[0] != "literal" and part[2]
    }
    legacy: dict[str, str] | None = None
    for legacy_key, mapping in _WA_APPSTATE_LEGACY_INDEX_ARGS.items():
        if _WA_APPSTATE_SCHEMAS.get(legacy_key) is schema:
            legacy = mapping
            break
    index_args: dict[str, Any] = {}
    data: dict[str, Any] = {}
    for key, item in flat_input.items():
        if key == "schema":
            continue
        if key in index_names:
            index_args[key] = item
            continue
        if legacy is not None and key in legacy:
            continue
        data[key] = item
    if legacy:
        for legacy_name, current_name in legacy.items():
            if index_args.get(current_name) is None and legacy_name in flat_input:
                index_args[current_name] = flat_input[legacy_name]
    return index_args, data


def _encode_enum_leaf(value: Any, enum_path: str) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return value
    numeric = encode_enum_value(enum_path, value)
    if numeric is None:
        raise ValueError(f'enum value "{value}" not in {enum_path}')
    return numeric


def _encode_at_path(
    obj: dict[str, Any], segments: Sequence[str], enum_path: str
) -> None:
    if not segments:
        return
    head, rest = segments[0], segments[1:]
    if head not in obj:
        return
    value = obj[head]
    if not rest:
        if isinstance(value, list):
            obj[head] = [_encode_enum_leaf(item, enum_path) for item in value]
        elif value is not None:
            obj[head] = _encode_enum_leaf(value, enum_path)
        return
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                _encode_at_path(item, rest, enum_path)
    elif isinstance(value, dict):
        _encode_at_path(value, rest, enum_path)


def _apply_enum_encode_to_data(
    enum_fields: dict[str, str] | None, data: Mapping[str, Any]
) -> dict[str, Any]:
    if not enum_fields:
        return dict(data)
    out: dict[str, Any] = dict(data)
    for field_path, enum_path in enum_fields.items():
        _encode_at_path(out, field_path.split("."), enum_path)
    return out


def _wrap_data(schema: _WaAppstateSchema, data: Mapping[str, Any]) -> dict[str, Any]:
    encoded = _apply_enum_encode_to_data(schema.value_enum_fields, data)
    if schema.value_field is None:
        return dict(encoded)
    return {schema.value_field: encoded}


def _is_valid_epoch_ms(value: Any) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and math.isfinite(float(value))
        and -(2**53) < value < 2**53
        and value >= 0
    )


class WaAppStateMutationCoordinator:
    """Coordinates app-state mutations and emits parsed mutation events."""

    def __init__(
        self,
        *,
        logger: Logger,
        message_store: WaMessageStore,
        app_state_sync: WaAppStateSyncClient,
        media_transfer: WaMediaTransferClient,
        is_connected: Callable[[], bool],
        server_clock: ServerClock,
        archive_range_limit: int | None = None,
        emit_mutation: Callable[[dict[str, Any]], None] | None = None,
        emit_mutation_send: Callable[[dict[str, Any]], None] | None = None,
        emit_snapshot_mutations: bool = False,
        nct_salt_sink: Callable[[bytes | None], Awaitable[None]] | None = None,
        contact_sink: Callable[[WaStoredContactRecord], None] | None = None,
        push_name_sink: Callable[[str], None] | None = None,
    ) -> None:
        self._logger = logger
        self._message_store = message_store
        self._app_state_sync = app_state_sync
        self._media_transfer = media_transfer
        self._is_connected = is_connected
        self._server_clock = server_clock
        self._archive_range_limit = resolve_positive(
            archive_range_limit,
            _WA_APP_STATE_ARCHIVE_RANGE_DEFAULT_LIMIT,
            "WaAppStateMutationCoordinatorOptions.archiveRangeLimit",
        )
        self._emit_mutation = emit_mutation
        self._emit_mutation_send = emit_mutation_send
        self._emit_snapshot_mutations = emit_snapshot_mutations is True
        self._nct_salt_sink = nct_salt_sink
        self._contact_sink = contact_sink
        self._push_name_sink = push_name_sink
        self._pending_mutations: dict[str, WaAppStateMutationInput] = {}
        self._flush_future: asyncio.Task[None] | None = None

    async def sync(
        self, options: WaAppStateSyncOptions | None = None
    ) -> WaAppStateSyncResult:
        """Run an app-state sync round, optionally applying pending mutations."""
        if not self._is_connected():
            raise ValueError("client is not connected")
        opts = options if options is not None else WaAppStateSyncOptions()

        async def _download(
            collection: str, kind: str, reference: Mapping[str, Any]
        ) -> bytes:
            return await download_external_blob_reference(
                self._media_transfer, reference
            )

        sync_options = WaAppStateSyncOptions(
            collections=opts.collections,
            pending_mutations=opts.pending_mutations,
            download_external_blob=opts.download_external_blob or _download,
            timeout_ms=opts.timeout_ms,
        )
        sync_result = await self._app_state_sync.sync(sync_options)
        blocked = self.get_blocked_collections(sync_result)
        if blocked:
            self._logger.warn(
                "app-state sync has blocked collections",
                {"blockedCollections": ",".join(blocked)},
            )
        self.emit_events_from_sync_result(sync_result)
        return sync_result

    def get_blocked_collections(self, sync_result: WaAppStateSyncResult) -> list[str]:
        """Return the names of collections reported as `BLOCKED`."""
        return [
            entry.collection
            for entry in sync_result.collections
            if entry.state == _WA_APP_STATE_COLLECTION_STATES["BLOCKED"]
        ]

    def emit_events_from_sync_result(self, sync_result: WaAppStateSyncResult) -> None:
        """Emit one event per winning (collection, index) mutation."""
        for collection_result in sync_result.collections:
            mutations = list(collection_result.mutations or [])
            if self._contact_sink is not None or self._push_name_sink is not None:
                sink_last_index: dict[str, int] = {}
                for i, mutation in enumerate(mutations):
                    sink_last_index[f"{mutation.collection}\x01{mutation.index}"] = i
                for i, mutation in enumerate(mutations):
                    if (
                        sink_last_index[f"{mutation.collection}\x01{mutation.index}"]
                        != i
                    ):
                        continue
                    try:
                        self._handle_contact_mutation(mutation)
                    except Exception as error:
                        normalized = to_error(error)
                        message = str(normalized.args[0]) if normalized.args else ""
                        self._logger.debug(
                            "contact sink failed",
                            {
                                "collection": mutation.collection,
                                "index": mutation.index,
                                "message": message,
                            },
                        )
                    try:
                        self._handle_push_name_mutation(mutation)
                    except Exception as error:
                        normalized = to_error(error)
                        message = str(normalized.args[0]) if normalized.args else ""
                        self._logger.debug(
                            "pushName sink failed",
                            {
                                "collection": mutation.collection,
                                "index": mutation.index,
                                "message": message,
                            },
                        )
            last_index_by_key: dict[str, int] = {}
            for i, mutation in enumerate(mutations):
                if not self._emit_snapshot_mutations and mutation.source == "snapshot":
                    continue
                last_index_by_key[f"{mutation.collection}\x01{mutation.index}"] = i
            for i, mutation in enumerate(mutations):
                if not self._emit_snapshot_mutations and mutation.source == "snapshot":
                    continue
                coalesce_key = f"{mutation.collection}\x01{mutation.index}"
                if last_index_by_key.get(coalesce_key) != i:
                    continue
                try:
                    self._handle_nct_salt_mutation(mutation)
                    event = parse_app_state_mutation_event(mutation)
                    if event is None:
                        continue
                    if self._emit_mutation is not None:
                        self._emit_mutation(event)
                except Exception as error:
                    normalized = to_error(error)
                    message = str(normalized.args[0]) if normalized.args else ""
                    self._logger.debug(
                        "failed to parse app-state mutation event",
                        {
                            "collection": mutation.collection,
                            "source": mutation.source,
                            "index": mutation.index,
                            "message": message,
                        },
                    )

    def _handle_nct_salt_mutation(self, mutation: WaAppStateMutation) -> None:
        if self._nct_salt_sink is None:
            return
        value = mutation.value or {}
        nct_action = value.get("nctSaltSyncAction")
        if not isinstance(nct_action, dict):
            return
        sink = self._nct_salt_sink
        if mutation.operation == "set" and nct_action.get("salt"):
            salt = bytes(nct_action["salt"])

            async def _set() -> None:
                try:
                    await sink(salt)
                except Exception as error:
                    normalized = to_error(error)
                    message = str(normalized.args[0]) if normalized.args else ""
                    self._logger.warn("nct salt sync set failed", {"message": message})

            asyncio.get_running_loop().create_task(_set())
        elif mutation.operation == "remove":

            async def _remove() -> None:
                try:
                    await sink(None)
                except Exception as error:
                    normalized = to_error(error)
                    message = str(normalized.args[0]) if normalized.args else ""
                    self._logger.warn(
                        "nct salt sync remove failed", {"message": message}
                    )

            asyncio.get_running_loop().create_task(_remove())

    def _handle_contact_mutation(self, mutation: WaAppStateMutation) -> None:
        if self._contact_sink is None:
            return
        if '"contact"' not in mutation.index:
            return
        try:
            parts = json.loads(mutation.index)
        except ValueError:
            return
        if (
            not isinstance(parts, list)
            or len(parts) < 2
            or parts[0] != "contact"
            or not isinstance(parts[1], str)
        ):
            return
        index_jid = parts[1]
        last_updated_ms = (
            mutation.timestamp if mutation.timestamp > 0 else int(time.time() * 1000)
        )
        if mutation.operation == "remove":
            return
        action = (mutation.value or {}).get("contactAction")
        if not isinstance(action, dict):
            return
        lid_jid = action.get("lidJid")
        lid = lid_jid if isinstance(lid_jid, str) and _is_lid_jid(lid_jid) else None
        jid = lid or index_jid
        full_name = action.get("fullName")
        first_name = action.get("firstName")
        display_name: str | None = None
        if isinstance(full_name, str) and full_name:
            display_name = full_name
        elif isinstance(first_name, str) and first_name:
            display_name = first_name
        self._contact_sink(
            WaStoredContactRecord(
                jid=jid,
                last_updated_ms=last_updated_ms,
                display_name=display_name,
                lid=lid or (index_jid if _is_lid_jid(index_jid) else None),
                phone_number=index_jid if _is_user_jid(index_jid) else None,
            )
        )

    def _handle_push_name_mutation(self, mutation: WaAppStateMutation) -> None:
        if self._push_name_sink is None:
            return
        if mutation.operation != "set":
            return
        if "setting_pushName" not in mutation.index:
            return
        name = (mutation.value or {}).get("pushNameSetting")
        if not isinstance(name, dict):
            return
        push_name = name.get("name")
        if not isinstance(push_name, str):
            return
        self._push_name_sink(push_name)

    async def set_chat_mute(
        self,
        chat_jid: str,
        muted: bool,
        mute_end_timestamp_ms: int | None = None,
    ) -> None:
        """Mute or unmute a chat (``mute_end_timestamp_ms`` required to mute)."""
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        if mute_end_timestamp_ms is not None and not _is_valid_epoch_ms(
            mute_end_timestamp_ms
        ):
            raise ValueError(f"invalid muteEndTimestampMs: {mute_end_timestamp_ms}")
        if muted and mute_end_timestamp_ms is None:
            raise ValueError(
                "setChatMute requires muteEndTimestampMs when muted is true"
            )
        value: dict[str, Any] = {
            "muteAction": {
                "muted": muted,
                **(
                    {}
                    if mute_end_timestamp_ms is None
                    else {"muteEndTimestamp": mute_end_timestamp_ms}
                ),
            }
        }
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["Mute"],
                    index_args={"chatJid": chat_index_jid},
                    value=value,
                    timestamp=timestamp,
                )
            ]
        )

    async def set_message_star(
        self, message: WaAppStateMessageKey, starred: bool
    ) -> None:
        """Star or un-star a specific message."""
        message_index = self._build_message_mutation_index(message)
        timestamp = self._server_clock.now_ms()
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["Star"],
                    index_args=message_index,
                    value={"starAction": {"starred": starred}},
                    timestamp=timestamp,
                )
            ]
        )

    async def set_chat_read(self, chat_jid: str, read: bool) -> None:
        """Mark the chat as read or unread."""
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        message_range = await self._build_chat_message_range(chat_index_jid)
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["MarkChatAsRead"],
                    index_args={"chatJid": chat_index_jid},
                    value={
                        "markChatAsReadAction": {
                            "read": read,
                            "messageRange": message_range,
                        }
                    },
                    timestamp=timestamp,
                )
            ]
        )

    async def set_chat_pin(self, chat_jid: str, pinned: bool) -> None:
        """Pin or unpin the chat (pinning clears any active archive flag)."""
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        pending = [
            build_set_mutation_from_schema(
                schema=_WA_APPSTATE_SCHEMAS["Pin"],
                index_args={"chatJid": chat_index_jid},
                value={"pinAction": {"pinned": pinned}},
                timestamp=timestamp,
            )
        ]
        if pinned:
            pending.append(
                await self._create_archive_mutation(chat_index_jid, False, timestamp)
            )
        await self._enqueue_and_flush(pending)

    async def set_chat_archive(self, chat_jid: str, archived: bool) -> None:
        """Archive or unarchive the chat (archiving clears any pin)."""
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        pending = [
            await self._create_archive_mutation(chat_index_jid, archived, timestamp)
        ]
        if archived:
            pending.append(
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["Pin"],
                    index_args={"chatJid": chat_index_jid},
                    value={"pinAction": {"pinned": False}},
                    timestamp=timestamp,
                )
            )
        await self._enqueue_and_flush(pending)

    async def clear_chat(
        self, chat_jid: str, options: WaClearChatOptions | None = None
    ) -> None:
        """Clear the chat history (preserving starred messages/media by default)."""
        opts = options if options is not None else WaClearChatOptions()
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        message_range = await self._build_chat_message_range(chat_index_jid)
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["ClearChat"],
                    index_args={
                        "chatJid": chat_index_jid,
                        "deleteStarred": "1" if opts.delete_starred else "0",
                        "deleteMedia": "1" if opts.delete_media else "0",
                    },
                    value={"clearChatAction": {"messageRange": message_range}},
                    timestamp=timestamp,
                )
            ]
        )

    async def delete_chat(
        self, chat_jid: str, options: WaDeleteChatOptions | None = None
    ) -> None:
        """Delete the chat entirely (local-only)."""
        opts = options if options is not None else WaDeleteChatOptions()
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        message_range = await self._build_chat_message_range(chat_index_jid)
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["DeleteChat"],
                    index_args={
                        "chatJid": chat_index_jid,
                        "deleteMedia": "1" if opts.delete_media else "0",
                    },
                    value={"deleteChatAction": {"messageRange": message_range}},
                    timestamp=timestamp,
                )
            ]
        )

    async def delete_message_for_me(
        self,
        message: WaAppStateMessageKey,
        options: WaDeleteMessageForMeOptions | None = None,
    ) -> None:
        """Delete a single message locally (recipient copies are untouched)."""
        opts = options if options is not None else WaDeleteMessageForMeOptions()
        message_index = self._build_message_mutation_index(message)
        timestamp = self._server_clock.now_ms()
        message_timestamp_ms = opts.message_timestamp_ms
        message_timestamp: int | None = None
        if message_timestamp_ms is not None:
            if not _is_valid_epoch_ms(message_timestamp_ms):
                raise ValueError(f"invalid messageTimestampMs: {message_timestamp_ms}")
            message_timestamp = math.floor(message_timestamp_ms / 1_000)
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["DeleteMessageForMe"],
                    index_args=message_index,
                    value={
                        "deleteMessageForMeAction": {
                            "deleteMedia": opts.delete_media,
                            **(
                                {}
                                if message_timestamp is None
                                else {"messageTimestamp": message_timestamp}
                            ),
                        }
                    },
                    timestamp=timestamp,
                )
            ]
        )

    async def set_chat_lock(self, chat_jid: str, locked: bool) -> None:
        """Lock or unlock the chat (locking clears archive and pin)."""
        chat_index_jid = self._normalize_chat_mutation_jid(chat_jid)
        timestamp = self._server_clock.now_ms()
        pending: list[WaAppStateMutationInput] = []
        if locked:
            pending.append(
                await self._create_archive_mutation(chat_index_jid, False, timestamp)
            )
            pending.append(
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["Pin"],
                    index_args={"chatJid": chat_index_jid},
                    value={"pinAction": {"pinned": False}},
                    timestamp=timestamp,
                )
            )
        pending.append(
            build_set_mutation_from_schema(
                schema=_WA_APPSTATE_SCHEMAS["LockChat"],
                index_args={"chatJid": chat_index_jid},
                value={"lockChatAction": {"locked": locked}},
                timestamp=timestamp,
            )
        )
        await self._enqueue_and_flush(pending)

    async def flush_mutations(self) -> None:
        """Drain queued mutations through a sync round (shared in-flight flush)."""
        if self._flush_future is not None:
            await self._flush_future
            return
        task = asyncio.get_running_loop().create_task(
            self._flush_pending_mutations_loop()
        )
        self._flush_future = task
        try:
            await task
        finally:
            if self._flush_future is task:
                self._flush_future = None

    async def _enqueue_and_flush(
        self, mutations: Sequence[WaAppStateMutationInput]
    ) -> None:
        for mutation in mutations:
            self._enqueue_mutation(mutation)
            self._emit_local_mutation(mutation)
        await self.flush_mutations()

    def _emit_local_mutation(self, mutation_input: WaAppStateMutationInput) -> None:
        if self._emit_mutation_send is None:
            return
        value = mutation_input.value if mutation_input.operation == "set" else None
        try:
            event = parse_app_state_mutation_event(
                WaAppStateMutation(
                    collection=mutation_input.collection,
                    operation=mutation_input.operation,
                    source="local",
                    index=mutation_input.index,
                    value=value,
                    version=mutation_input.version,
                    index_mac=_WA_EMPTY_MUTATION_MAC,
                    value_mac=_WA_EMPTY_MUTATION_MAC,
                    key_id=_WA_EMPTY_MUTATION_MAC,
                    timestamp=mutation_input.timestamp,
                )
            )
            if event is not None:
                self._emit_mutation_send(event)
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.debug(
                "failed to emit local app-state mutation event",
                {
                    "collection": mutation_input.collection,
                    "index": mutation_input.index,
                    "message": message,
                },
            )

    def _enqueue_mutation(self, mutation: WaAppStateMutationInput) -> None:
        key = f"{mutation.collection}\x01{mutation.index}"
        if key in self._pending_mutations:
            del self._pending_mutations[key]
        self._pending_mutations[key] = mutation

    def _take_pending_mutations_batch(self) -> list[WaAppStateMutationInput]:
        if not self._pending_mutations:
            return []
        batch = list(self._pending_mutations.values())
        self._pending_mutations.clear()
        return batch

    async def _flush_pending_mutations_loop(self) -> None:
        while True:
            batch = self._take_pending_mutations_batch()
            if not batch:
                return
            self._logger.debug(
                "app-state mutation flush start",
                {
                    "pending": len(batch),
                    "actions": self._describe_mutation_actions(batch),
                },
            )
            collections: list[str] = []
            seen: set[str] = set()
            for mutation in batch:
                if mutation.collection not in seen:
                    seen.add(mutation.collection)
                    collections.append(mutation.collection)
            try:
                sync_result = await self.sync(
                    WaAppStateSyncOptions(
                        collections=collections, pending_mutations=batch
                    )
                )
            except Exception as error:
                self._requeue_mutations(batch)
                normalized = to_error(error)
                message = str(normalized.args[0]) if normalized.args else ""
                self._logger.warn(
                    "app-state mutation flush failed",
                    {
                        "pending": len(batch),
                        "actions": self._describe_mutation_actions(batch),
                        "message": message,
                    },
                )
                raise
            state_by_collection = {
                entry.collection: entry.state for entry in sync_result.collections
            }
            success_states = {
                _WA_APP_STATE_COLLECTION_STATES["SUCCESS"],
                _WA_APP_STATE_COLLECTION_STATES["SUCCESS_HAS_MORE"],
            }
            failed = [
                collection
                for collection in collections
                if state_by_collection.get(collection) not in success_states
            ]
            if not failed:
                self._logger.debug(
                    "app-state mutation flush completed", {"pending": len(batch)}
                )
                continue
            self._requeue_mutations(
                [mutation for mutation in batch if mutation.collection in failed]
            )
            flush_error = ValueError(
                f"app-state mutation flush incomplete ({','.join(failed)})"
            )
            self._logger.warn(
                "app-state mutation flush incomplete",
                {
                    "pending": len(batch),
                    "actions": self._describe_mutation_actions(batch),
                    "failedCollections": ",".join(failed),
                    "message": str(flush_error.args[0]),
                },
            )
            raise flush_error

    def _requeue_mutations(self, mutations: Sequence[WaAppStateMutationInput]) -> None:
        if not mutations:
            return
        existing = list(self._pending_mutations.values())
        self._pending_mutations.clear()
        for mutation in mutations:
            self._enqueue_mutation(mutation)
        for mutation in existing:
            self._enqueue_mutation(mutation)

    async def set_status_privacy(self, status_input: WaSetStatusPrivacyInput) -> None:
        """Set the account-wide status-broadcast distribution policy."""
        if isinstance(status_input.mode, bool):
            raise ValueError(f"setStatusPrivacy: invalid mode {status_input.mode!r}")
        if isinstance(status_input.mode, int):
            mode_value: int | None = status_input.mode
        else:
            mode_value = encode_enum_value(
                "StatusPrivacyAction.StatusDistributionMode", status_input.mode
            )
        if (
            mode_value is None
            or isinstance(mode_value, bool)
            or not float(mode_value).is_integer()
        ):
            raise ValueError(f"setStatusPrivacy: invalid mode {status_input.mode!r}")
        value: dict[str, Any] = {
            "statusPrivacy": {
                "mode": mode_value,
                "userJid": list(status_input.user_jids or []),
                **(
                    {}
                    if status_input.share_to_fb is None
                    else {"shareToFb": status_input.share_to_fb}
                ),
                **(
                    {}
                    if status_input.share_to_ig is None
                    else {"shareToIg": status_input.share_to_ig}
                ),
            }
        }
        timestamp = self._server_clock.now_ms()
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["StatusPrivacy"],
                    index_args={},
                    value=value,
                    timestamp=timestamp,
                )
            ]
        )

    async def set_user_status_mute(self, jid: str, muted: bool) -> None:
        """Mute/unmute a single user's status broadcasts."""
        index_jid = self._normalize_chat_mutation_jid(jid)
        if _is_group_or_broadcast_jid(index_jid):
            raise ValueError(f"setUserStatusMute requires a user jid, got {jid}")
        timestamp = self._server_clock.now_ms()
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["UserStatusMute"],
                    index_args={"id": index_jid},
                    value={"userStatusMuteAction": {"muted": muted}},
                    timestamp=timestamp,
                )
            ]
        )

    async def set_broadcast_list(self, list_input: WaSetBroadcastListInput) -> None:
        """Create or update the broadcast list identified by ``list_input.id``."""
        participants = [
            {
                "lidJid": entry.lid_jid,
                **({} if entry.pn_jid is None else {"pnJid": entry.pn_jid}),
            }
            for entry in list_input.participants
        ]
        timestamp = self._server_clock.now_ms()
        await self._enqueue_and_flush(
            [
                build_set_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["BusinessBroadcastList"],
                    index_args={"id": list_input.id},
                    value={
                        "businessBroadcastListAction": {
                            "participants": participants,
                            "listName": list_input.list_name,
                            "labelIds": list(list_input.label_ids or []),
                        }
                    },
                    timestamp=timestamp,
                )
            ]
        )

    async def remove_broadcast_list(self, list_id: str) -> None:
        """Delete the broadcast list identified by ``list_id``."""
        timestamp = self._server_clock.now_ms()
        await self._enqueue_and_flush(
            [
                build_remove_mutation_from_schema(
                    schema=_WA_APPSTATE_SCHEMAS["BusinessBroadcastList"],
                    index_args={"id": list_id},
                    timestamp=timestamp,
                )
            ]
        )

    async def set(self, flat_input: Mapping[str, Any]) -> None:
        """Apply a `set` mutation against any registered app-state schema."""
        schema_name = flat_input.get("schema")
        if not isinstance(schema_name, str):
            raise ValueError("set requires a schema name")
        schema = _WA_APPSTATE_SCHEMAS.get(schema_name)
        if schema is None:
            raise ValueError(f"unknown app-state schema: {schema_name}")
        index_args, data = _split_flat_input(schema, flat_input)
        value = _wrap_data(schema, data)
        timestamp = self._server_clock.now_ms()
        mutation = build_set_mutation_from_schema(
            schema=schema,
            index_args=index_args,
            value=value,
            timestamp=timestamp,
        )
        await self._enqueue_and_flush([mutation])

    async def remove(self, flat_input: Mapping[str, Any]) -> None:
        """Apply a `remove` mutation against any registered app-state schema."""
        schema_name = flat_input.get("schema")
        if not isinstance(schema_name, str):
            raise ValueError("remove requires a schema name")
        schema = _WA_APPSTATE_SCHEMAS.get(schema_name)
        if schema is None:
            raise ValueError(f"unknown app-state schema: {schema_name}")
        index_args, _data = _split_flat_input(schema, flat_input)
        timestamp = self._server_clock.now_ms()
        mutation = build_remove_mutation_from_schema(
            schema=schema, index_args=index_args, timestamp=timestamp
        )
        await self._enqueue_and_flush([mutation])

    async def _create_archive_mutation(
        self, chat_index_jid: str, archived: bool, timestamp: int
    ) -> WaAppStateMutationInput:
        message_range = await self._build_chat_message_range(chat_index_jid)
        return build_set_mutation_from_schema(
            schema=_WA_APPSTATE_SCHEMAS["Archive"],
            index_args={"chatJid": chat_index_jid},
            value={
                "archiveChatAction": {
                    "archived": archived,
                    "messageRange": message_range,
                }
            },
            timestamp=timestamp,
        )

    async def _build_chat_message_range(self, chat_index_jid: str) -> dict[str, Any]:
        records = await self._message_store.list_by_thread(
            chat_index_jid, self._archive_range_limit
        )
        messages: list[dict[str, Any]] = []
        last_message_timestamp: int | None = None
        skipped_missing_group_participant = 0
        for record in records:
            timestamp_seconds = self._to_optional_timestamp_seconds(record.timestamp_ms)
            message = self._to_chat_message_range_message(
                record, chat_index_jid, timestamp_seconds
            )
            if message is None:
                skipped_missing_group_participant += 1
                continue
            if timestamp_seconds is not None and (
                last_message_timestamp is None
                or timestamp_seconds > last_message_timestamp
            ):
                last_message_timestamp = timestamp_seconds
            messages.append(message)
        if skipped_missing_group_participant > 0:
            self._logger.debug(
                "app-state message range skipped invalid group messages",
                {
                    "chatJid": chat_index_jid,
                    "skippedMissingGroupParticipant": skipped_missing_group_participant,
                },
            )
        range_result: dict[str, Any] = {"messages": messages}
        if last_message_timestamp is not None:
            range_result["lastMessageTimestamp"] = last_message_timestamp
        return range_result

    def _to_chat_message_range_message(
        self,
        record: Any,
        chat_index_jid: str,
        timestamp_seconds: int | None,
    ) -> dict[str, Any] | None:
        key: dict[str, Any] = {
            "remoteJid": chat_index_jid,
            "fromMe": record.from_me,
            "id": record.id,
        }
        if _is_group_jid(chat_index_jid) and not record.from_me:
            participant = record.participant_jid or record.sender_jid
            if not participant:
                return None
            key["participant"] = self._normalize_message_range_participant(participant)
        message: dict[str, Any] = {"key": key}
        if timestamp_seconds is not None:
            message["timestamp"] = timestamp_seconds
        return message

    def _normalize_message_range_participant(self, participant_jid: str) -> str:
        normalized = _normalize_recipient_jid(participant_jid)
        if _is_group_or_broadcast_jid(normalized):
            raise ValueError(
                "invalid group/broadcast participant in message range:"
                f" {participant_jid}"
            )
        return _normalize_device_jid(normalized)

    def _to_optional_timestamp_seconds(self, timestamp_ms: int | None) -> int | None:
        if timestamp_ms is None:
            return None
        if not _is_valid_epoch_ms(timestamp_ms):
            return None
        return math.floor(timestamp_ms / 1_000)

    def _normalize_chat_mutation_jid(self, chat_jid: str) -> str:
        normalized = _normalize_recipient_jid(chat_jid)
        if _is_group_or_broadcast_jid(normalized):
            return normalized
        return _to_user_jid(normalized)

    def _build_message_mutation_index(
        self, message: WaAppStateMessageKey
    ) -> dict[str, Any]:
        chat_index_jid = self._normalize_chat_mutation_jid(message.chat_jid)
        message_id = message.id.strip()
        if not message_id:
            raise ValueError("message id cannot be empty")
        from_me = message.from_me is True
        participant = self._resolve_message_mutation_participant(
            chat_index_jid, from_me, message.participant_jid
        )
        return {
            "remote": chat_index_jid,
            "id": message_id,
            "fromMe": from_me,
            "participant": participant,
        }

    def _resolve_message_mutation_participant(
        self,
        chat_index_jid: str,
        from_me: bool,
        participant_jid: str | None,
    ) -> str:
        if from_me or not _is_group_or_broadcast_jid(chat_index_jid):
            return "0"
        if not participant_jid:
            raise ValueError(
                "participantJid is required for incoming message mutations"
                " in group/broadcast chats"
            )
        normalized = _normalize_recipient_jid(participant_jid)
        if _is_group_or_broadcast_jid(normalized):
            raise ValueError(
                f"invalid participantJid for message mutation: {participant_jid}"
            )
        return _normalize_device_jid(normalized)

    def _describe_mutation_actions(
        self, mutations: Sequence[WaAppStateMutationInput]
    ) -> str:
        described: list[str] = []
        for mutation in mutations:
            try:
                parsed = json.loads(mutation.index)
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], str):
                    described.append(f"{mutation.collection}:{parsed[0]}")
                    continue
            except ValueError:
                pass
            described.append(f"{mutation.collection}:unknown")
        return ",".join(described)


__all__ = [
    "WaAppStateCollectionSyncResult",
    "WaAppStateMessageKey",
    "WaAppStateMutation",
    "WaAppStateMutationCoordinator",
    "WaAppStateMutationInput",
    "WaAppStateSyncClient",
    "WaAppStateSyncOptions",
    "WaAppStateSyncResult",
    "WaBroadcastListParticipant",
    "WaClearChatOptions",
    "WaDeleteChatOptions",
    "WaDeleteMessageForMeOptions",
    "WaMediaTransferClient",
    "WaSetBroadcastListInput",
    "WaSetStatusPrivacyInput",
    "build_mutation_index_from_schema",
    "build_remove_mutation_from_schema",
    "build_set_mutation_from_schema",
    "decode_enum_value",
    "decode_index_args_from_schema",
    "download_external_blob_reference",
    "encode_enum_value",
    "get_appstate_schema_by_action_name",
    "parse_app_state_mutation_event",
]
