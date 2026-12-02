"""In-memory contact store (mirrors ``src/store/memory/contact.store.ts``).

Contacts are held in LID-canonical form with a secondary phone-number
index so a PN-form lookup resolves to the same row.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_CONTACTS = 20_000


@dataclass(frozen=True, slots=True)
class WaContactMemoryStoreOptions:
    """Bounds for :class:`WaContactMemoryStore`."""

    max_contacts: int | None = None


def _is_user_jid(jid: str) -> bool:
    """Mirror ``isUserJid``: true for ``<user>@s.whatsapp.net`` (no multi-@)."""
    server = _defaults.HOST_DOMAIN
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    for index in range(at_index):
        if jid[index] == "@":
            return False
    return True


def _merge_contact_records(
    previous: WaStoredContactRecord | None, incoming: WaStoredContactRecord
) -> WaStoredContactRecord:
    if previous is None:
        return incoming
    return WaStoredContactRecord(
        jid=incoming.jid,
        display_name=incoming.display_name
        if incoming.display_name is not None
        else previous.display_name,
        push_name=incoming.push_name
        if incoming.push_name is not None
        else previous.push_name,
        lid=incoming.lid if incoming.lid is not None else previous.lid,
        phone_number=incoming.phone_number
        if incoming.phone_number is not None
        else previous.phone_number,
        username=incoming.username
        if incoming.username is not None
        else previous.username,
        last_updated_ms=max(previous.last_updated_ms, incoming.last_updated_ms),
    )


class WaContactMemoryStore:
    """In-memory contact cache with a phone-number cross-reference index."""

    def __init__(self, options: WaContactMemoryStoreOptions | None = None) -> None:
        resolved = options if options is not None else WaContactMemoryStoreOptions()
        self._contacts: dict[str, WaStoredContactRecord] = {}
        self._phone_index: dict[str, str] = {}
        self._max_contacts = resolve_positive(
            resolved.max_contacts,
            _DEFAULT_MAX_CONTACTS,
            "WaContactMemoryStoreOptions.maxContacts",
        )

    def _write_record(self, record: WaStoredContactRecord) -> None:
        previous = self._contacts.get(record.jid)
        merged = _merge_contact_records(previous, record)
        set_bounded_map_entry(self._contacts, merged.jid, merged, self._max_contacts)
        if (
            previous is not None
            and previous.phone_number
            and previous.phone_number != merged.phone_number
            and self._phone_index.get(previous.phone_number) == merged.jid
        ):
            del self._phone_index[previous.phone_number]
        if merged.phone_number:
            self._phone_index[merged.phone_number] = merged.jid

    async def upsert(self, record: WaStoredContactRecord) -> None:
        self._write_record(record)

    async def upsert_batch(self, records: Sequence[WaStoredContactRecord]) -> None:
        for record in records:
            self._write_record(record)

    async def get_by_jid(self, jid: str) -> WaStoredContactRecord | None:
        direct = self._contacts.get(jid)
        if direct is not None:
            return direct
        if _is_user_jid(jid):
            return await self.get_by_phone_number(jid)
        return None

    async def get_by_phone_number(self, pn: str) -> WaStoredContactRecord | None:
        jid = self._phone_index.get(pn)
        if jid is None:
            return None
        return self._contacts.get(jid)

    async def delete_by_jid(self, jid: str) -> int:
        existing = self._contacts.get(jid)
        if existing is None:
            return 0
        del self._contacts[jid]
        if (
            existing.phone_number
            and self._phone_index.get(existing.phone_number) == jid
        ):
            del self._phone_index[existing.phone_number]
        return 1

    async def clear(self) -> None:
        self._contacts.clear()
        self._phone_index.clear()
