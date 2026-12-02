"""Port of ``src/store/contracts/__tests__/contracts.test.ts``.

The oracle test only notes that contracts are type-only; the parity
lives in backend implementations. These tests lock the contract surface
(method names and record shapes) so backend work has a stable target.
"""

from __future__ import annotations

from zapy._store import contracts
from zapy._store.contracts import (
    WaAppStateCollectionStateUpdate,
    WaAppStateCollectionStoreState,
    WaAppStateStore,
    WaAuthStore,
    WaChatMetadataSnapshot,
    WaChatMetadataStore,
    WaContactStore,
    WaDeviceListSnapshot,
    WaDeviceListStore,
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
    WaGroupSenderKeyList,
    WaIdentityStore,
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
    WaMessageStore,
    WaPreKeyStore,
    WaPrivacyTokenStore,
    WaRetryRequesterStatus,
    WaRetryStore,
    WaSenderKeyStore,
    WaSessionStore,
    WaSignalStore,
    WaStoredContactRecord,
    WaStoredMessageRecord,
    WaStoredPrivacyTokenRecord,
    WaStoredThreadRecord,
    WaThreadStore,
)

_EXPECTED_METHODS: dict[type, tuple[str, ...]] = {
    WaAuthStore: ("load", "save", "clear"),
    WaSignalStore: (
        "get_registration_info",
        "set_registration_info",
        "get_signed_pre_key",
        "set_signed_pre_key",
        "get_signed_pre_key_by_id",
        "set_signed_pre_key_rotation_ts",
        "get_signed_pre_key_rotation_ts",
        "clear",
    ),
    WaPreKeyStore: (
        "put_pre_key",
        "get_or_gen_pre_keys",
        "get_pre_key_by_id",
        "get_pre_keys_by_id",
        "consume_pre_key_by_id",
        "get_or_gen_single_pre_key",
        "mark_key_as_uploaded",
        "set_server_has_pre_keys",
        "get_server_has_pre_keys",
        "clear",
    ),
    WaSessionStore: (
        "has_session",
        "has_sessions",
        "get_session",
        "get_sessions_batch",
        "set_session",
        "set_sessions_batch",
        "delete_session",
        "clear",
    ),
    WaSenderKeyStore: (
        "upsert_sender_key",
        "upsert_sender_key_distribution",
        "upsert_sender_key_distributions",
        "get_group_sender_key_list",
        "get_device_sender_key",
        "get_device_sender_key_distributions",
        "delete_device_sender_key",
        "mark_forget_sender_key",
        "clear",
    ),
    WaIdentityStore: (
        "get_remote_identity",
        "get_remote_identities",
        "set_remote_identity",
        "set_remote_identities",
        "clear",
    ),
    WaMessageStore: (
        "upsert",
        "upsert_batch",
        "get_by_id",
        "list_by_thread",
        "delete_by_id",
        "clear",
    ),
    WaThreadStore: (
        "upsert",
        "upsert_batch",
        "get_by_jid",
        "list",
        "delete_by_jid",
        "clear",
    ),
    WaRetryStore: (
        "get_outbound_requester_status",
        "get_ttl_ms",
        "supports_raw_replay_payload",
        "destroy",
        "upsert_outbound_message",
        "delete_outbound_message",
        "get_outbound_message",
        "update_outbound_message_state",
        "mark_outbound_requester_delivered",
        "increment_inbound_counter",
        "cleanup_expired",
        "clear",
    ),
    WaAppStateStore: (
        "export_data",
        "upsert_sync_keys",
        "get_sync_keys_batch",
        "get_sync_key_data",
        "get_sync_key_data_batch",
        "get_active_sync_key",
        "get_collection_state",
        "get_collection_states",
        "set_collection_states",
        "clear",
    ),
    WaContactStore: (
        "upsert",
        "upsert_batch",
        "get_by_jid",
        "get_by_phone_number",
        "delete_by_jid",
        "clear",
    ),
    WaDeviceListStore: (
        "destroy",
        "upsert_user_devices_batch",
        "get_user_devices_batch",
        "find_by_any_user_jid",
        "delete_user_devices",
        "cleanup_expired",
        "clear",
    ),
    WaGroupMetadataStore: (
        "destroy",
        "upsert_group_metadata",
        "get_group_metadata",
        "delete_group_metadata",
        "cleanup_expired",
        "clear",
    ),
    WaChatMetadataStore: (
        "destroy",
        "upsert_chat_metadata",
        "get_chat_metadata",
        "delete_chat_metadata",
        "cleanup_expired",
        "clear",
    ),
    WaPrivacyTokenStore: (
        "upsert",
        "upsert_batch",
        "get_by_jid",
        "delete_by_jid",
        "clear",
        "destroy",
    ),
    WaMessageSecretStore: (
        "get",
        "get_batch",
        "set",
        "set_batch",
        "cleanup_expired",
        "clear",
        "destroy",
    ),
}


def test_contract_surfaces_match_oracle() -> None:
    for proto, methods in _EXPECTED_METHODS.items():
        for name in methods:
            assert hasattr(proto, name), f"{proto.__name__} missing {name}"


def test_package_reexports_existing_names() -> None:
    assert contracts.WaAuthStore is WaAuthStore
    assert contracts.WaSignalStore is WaSignalStore
    assert contracts.WaPreKeyStore is WaPreKeyStore


def test_record_defaults() -> None:
    assert (
        WaStoredMessageRecord(
            id="a", thread_jid="t@s.whatsapp.net", from_me=True
        ).message_bytes
        is None
    )
    thread = WaStoredThreadRecord(jid="t@s.whatsapp.net")
    assert thread.unread_count is None and thread.ephemeral_expiration is None
    contact = WaStoredContactRecord(jid="u@s.whatsapp.net", last_updated_ms=1)
    assert contact.display_name is None and contact.phone_number is None
    group = WaGroupMetadataSnapshot(
        group_jid="g@g.us", participants=[], updated_at_ms=1
    )
    assert group.ephemeral is None and group.ephemeral_trigger is None
    chat = WaChatMetadataSnapshot(chat_jid="c@s.whatsapp.net", updated_at_ms=1)
    assert chat.ephemeral_expiration is None
    device = WaDeviceListSnapshot(
        user_jid="u@s.whatsapp.net", device_jids=[], updated_at_ms=1
    )
    assert device.alt_user_jid is None
    token = WaStoredPrivacyTokenRecord(jid="u@s.whatsapp.net", updated_at_ms=1)
    assert token.tc_token is None and token.nct_salt is None
    entry = WaMessageSecretEntry(secret=b"s", sender_jid="u@s.whatsapp.net")
    assert WaMessageSecretEntryWithId(message_id="m", entry=entry).entry is entry
    assert WaRetryRequesterStatus(eligible=True, delivered=False).eligible is True
    state = WaAppStateCollectionStoreState(
        initialized=False, version=0, hash=b"", index_value_map={}
    )
    assert state.index_value_map == {}
    update = WaAppStateCollectionStateUpdate(
        collection="contacts", version=1, hash=b"h", index_value_map={}
    )
    assert update.collection == "contacts"
    assert WaGroupSenderKeyList().sk_list == ()
