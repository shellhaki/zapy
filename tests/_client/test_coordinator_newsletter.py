"""Newsletter combiner tests (mirrors the merge in ``WaNewsletterCoordinator``).

The MEX/admin/discovery/messaging operation sets live in the unported
``zapy._client.newsletter`` layer, so these tests cover the merge the
coordinator owns: discovery-first resolution across the three sets.
"""

from __future__ import annotations

from zapy._client.coordinators.newsletter import (
    WaNewsletterCoordinator,
    create_newsletter_coordinator,
)


class _Discovery:
    async def fetch_metadata(self, jid: str) -> dict[str, str]:
        return {"jid": jid, "from": "discovery"}

    async def shared(self) -> str:
        return "discovery"


class _Admin:
    async def create(self, name: str) -> dict[str, str]:
        return {"name": name}

    async def shared(self) -> str:
        return "admin"


class _Messaging:
    async def send(self, jid: str) -> dict[str, str]:
        return {"jid": jid}


def _coordinator() -> WaNewsletterCoordinator:
    return create_newsletter_coordinator(_Discovery(), _Admin(), _Messaging())


async def test_newsletter_merges_all_three_operation_sets() -> None:
    coordinator = _coordinator()
    assert await coordinator.fetch_metadata("1@newsletter") == {
        "jid": "1@newsletter",
        "from": "discovery",
    }
    assert await coordinator.create("chan") == {"name": "chan"}
    assert await coordinator.send("1@newsletter") == {"jid": "1@newsletter"}


async def test_newsletter_discovery_wins_on_name_conflicts() -> None:
    coordinator = _coordinator()
    assert await coordinator.shared() == "discovery"


async def test_newsletter_unknown_operation_raises_attribute_error() -> None:
    coordinator = _coordinator()
    try:
        coordinator.does_not_exist
    except AttributeError as error:
        assert "does_not_exist" in str(error)
    else:
        raise AssertionError("expected AttributeError")
