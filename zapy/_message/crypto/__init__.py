"""Message crypto helpers (mirrors ``src/message/crypto``)."""

from __future__ import annotations

from zapy._message.crypto.addon_crypto import (
    WaAddonSenderPair,
    WaDecodedAddon,
    WaIdentifiedEncAddon,
    build_addon_additional_data,
    build_addon_sender_pairs,
    collect_unique_user_jids,
    decode_addon_plaintext,
    decrypt_addon_payload,
    decrypt_addon_payload_with_sender_fallback,
    encrypt_addon_payload,
    identify_encrypted_addon,
    resolve_addon_parent_sender_from_key,
    resolve_parent_message_secret,
    resolve_poll_option_names,
    should_use_addon_additional_data,
)
from zapy._message.crypto.icdc import (
    IcdcMeta,
    LocalIdentity,
    compute_device_key_hash,
    inject_device_list_metadata,
    resolve_icdc_meta,
)
from zapy._message.crypto.phash import compute_phash_v2
from zapy._message.crypto.reporting_token import (
    BuildReportingTokenArtifactsResult,
    build_reporting_token_artifacts,
)
from zapy._message.crypto.use_case_secret import (
    WA_MESSAGE_SECRET_BYTES,
    WA_USE_CASE_SECRET_MODIFICATION_TYPES,
    assert_message_secret,
    create_use_case_secret,
    ensure_message_secret,
)

__all__ = [
    "BuildReportingTokenArtifactsResult",
    "IcdcMeta",
    "LocalIdentity",
    "WA_MESSAGE_SECRET_BYTES",
    "WA_USE_CASE_SECRET_MODIFICATION_TYPES",
    "WaAddonSenderPair",
    "WaDecodedAddon",
    "WaIdentifiedEncAddon",
    "assert_message_secret",
    "build_addon_additional_data",
    "build_addon_sender_pairs",
    "build_reporting_token_artifacts",
    "collect_unique_user_jids",
    "compute_device_key_hash",
    "compute_phash_v2",
    "create_use_case_secret",
    "decode_addon_plaintext",
    "decrypt_addon_payload",
    "decrypt_addon_payload_with_sender_fallback",
    "encrypt_addon_payload",
    "ensure_message_secret",
    "identify_encrypted_addon",
    "inject_device_list_metadata",
    "resolve_addon_parent_sender_from_key",
    "resolve_icdc_meta",
    "resolve_parent_message_secret",
    "resolve_poll_option_names",
    "should_use_addon_additional_data",
]
