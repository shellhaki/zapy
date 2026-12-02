"""Port of ``src/transport/node/__tests__/helpers.test.ts`` (id generators)."""

from __future__ import annotations

import re

from zapy._transport.node.helpers import (
    create_mobile_node_id_generator,
    create_node_id_generator,
)


def test_create_node_id_generator_produces_random_prefix_and_counter() -> None:
    gen = create_node_id_generator()
    assert re.match(r"^\d+\.\d+-$", gen.prefix)
    assert gen.next() == f"{gen.prefix}1"
    assert gen.next() == f"{gen.prefix}2"


def test_create_mobile_node_id_generator_matches_android_format() -> None:
    gen = create_mobile_node_id_generator()
    assert gen.prefix == "0"
    ids = [gen.next() for _ in range(260)]
    assert ids[0] == "00"
    assert ids[1] == "01"
    assert ids[15] == "0f"
    assert ids[16] == "010"
    assert ids[255] == "0ff"
    assert ids[256] == "0100"


def test_create_mobile_node_id_generator_wraps_at_65536() -> None:
    gen = create_mobile_node_id_generator()
    for _ in range(65535):
        gen.next()
    assert gen.next() == "0ffff"
    assert gen.next() == "00"


def test_create_mobile_node_id_generator_system_ids_are_plain_hex() -> None:
    gen = create_mobile_node_id_generator()
    assert gen.next_system is not None
    ids = [gen.next_system() for _ in range(260)]
    assert ids[0] == "1"
    assert ids[14] == "f"
    assert ids[15] == "10"
    assert ids[254] == "ff"
    assert ids[255] == "100"


def test_create_mobile_node_id_generator_tracks_independent_counters() -> None:
    gen = create_mobile_node_id_generator()
    assert gen.next() == "00"
    assert gen.next_system is not None
    assert gen.next_system() == "1"
    assert gen.next() == "01"
    assert gen.next_system() == "2"
