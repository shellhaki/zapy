"""Port of ``abprops-coordinator.test.ts``.

The generated ``WA_ABPROPS`` table is not ported yet, so the tests inject a
minimal table holding exactly the codes this file exercises (values copied
verbatim from ``spec/abprops`` in the oracle checkout).
"""

from __future__ import annotations

import asyncio
from typing import Any

from zapy._client.coordinators.ab_props import WaAbPropsCoordinator
from zapy._infra.log import create_noop_logger
from zapy._transport.types import BinaryNode

# (name, (type, default)) — defaults verbatim from the oracle's spec table.
_FAKE_TABLE: dict[str, tuple[str, Any]] = {
    "group_size_limit": ("int", 257),
    "wa_web_contact_and_chat_fuzzy_search_distance_threshold": (
        "float",
        0.30000001192092896,
    ),
    "newsletter_tos_notice_id": ("string", "20601216"),
    "adv_accept_hosted_devices": ("bool", False),
    "web_frequently_contacted_enabled": ("int", -1),
}
_FAKE_BY_CODE: dict[int, str] = {
    1304: "group_size_limit",
    26731: "wa_web_contact_and_chat_fuzzy_search_distance_threshold",
    3810: "newsletter_tos_notice_id",
    6939: "adv_accept_hosted_devices",
    29063: "web_frequently_contacted_enabled",
}


def _ab_props_result(served: list[tuple[int, str | None]]) -> BinaryNode:
    return BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag="props",
                attrs={
                    "protocol": "1",
                    "hash": "test-hash",
                    "refresh": "86400",
                    "refresh_id": "1",
                    "delta_update": "false",
                },
                content=[
                    BinaryNode(
                        tag="prop",
                        attrs={"config_code": str(code)}
                        | ({"config_value": value} if value is not None else {}),
                    )
                    for code, value in served
                ],
            )
        ],
    )


async def _sync_with(served: list[tuple[int, str | None]]) -> WaAbPropsCoordinator:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _ab_props_result(served)

    coordinator = WaAbPropsCoordinator(
        logger=create_noop_logger(),
        query_with_context=_query,
        props_table=_FAKE_TABLE,
        resolve_name_by_code=_FAKE_BY_CODE.get,
    )
    coordinator.sync()
    for _ in range(20):
        await asyncio.sleep(0)
    return coordinator


async def test_ab_props_decode_each_wire_type() -> None:
    coordinator = await _sync_with(
        [
            (1304, "1024"),
            (26731, "0.3"),
            (3810, "20601229"),
            (6939, "1"),
        ]
    )
    assert coordinator.get_config_value("group_size_limit") == 1024
    assert (
        coordinator.get_config_value(
            "wa_web_contact_and_chat_fuzzy_search_distance_threshold"
        )
        == 0.3
    )
    assert coordinator.get_config_value("newsletter_tos_notice_id") == "20601229"
    assert coordinator.get_config_value("adv_accept_hosted_devices") is True


async def test_ab_props_keep_served_negative_ints() -> None:
    coordinator = await _sync_with([(29063, "-5")])
    assert coordinator.get_config_value("web_frequently_contacted_enabled") == -5


async def test_ab_props_fall_back_for_unparsable_and_unknown_codes() -> None:
    coordinator = await _sync_with([(1304, "not-a-number"), (26731, ""), (999999, "7")])
    assert coordinator.get_config_value("group_size_limit") == 257
    assert (
        coordinator.get_config_value(
            "wa_web_contact_and_chat_fuzzy_search_distance_threshold"
        )
        == 0.30000001192092896
    )


async def test_ab_props_reset_drops_cached_overrides() -> None:
    coordinator = await _sync_with([(1304, "1024")])
    assert coordinator.get_config_value("group_size_limit") == 1024
    coordinator.reset()
    assert coordinator.get_config_value("group_size_limit") == 257
