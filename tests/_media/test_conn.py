"""Port of ``src/media/transfer/__tests__/conn.test.ts``."""

from __future__ import annotations

import pytest

from zapy._media import parse_media_conn_response
from zapy._transport.types import BinaryNode


def _media_conn_node(auth: str = "token", ttl: str = "120") -> BinaryNode:
    return BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag="media_conn",
                attrs={"auth": auth, "ttl": ttl},
                content=[
                    BinaryNode(tag="host", attrs={"hostname": "mmg.whatsapp.net"})
                ],
            )
        ],
    )


def test_conn_parser_validates_hosts_auth_and_ttl() -> None:
    now = 1_000
    response = BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag="media_conn",
                attrs={"auth": "token", "ttl": "60"},
                content=[
                    BinaryNode(tag="host", attrs={"hostname": "mmg.whatsapp.net"}),
                    BinaryNode(
                        tag="host",
                        attrs={"hostname": "fallback.host", "type": "fallback"},
                    ),
                ],
            )
        ],
    )

    parsed = parse_media_conn_response(response, now)
    assert parsed.auth == "token"
    assert len(parsed.hosts) == 2
    assert parsed.expires_at_ms == now + 60_000
    assert parsed.hosts[0].is_fallback is False
    assert parsed.hosts[1].is_fallback is True

    with pytest.raises(ValueError, match="missing media_conn node"):
        parse_media_conn_response(BinaryNode(tag="iq", attrs={"type": "result"}), now)


def test_conn_parser_rejects_missing_auth_and_bad_ttl() -> None:
    with pytest.raises(ValueError, match="missing auth"):
        parse_media_conn_response(
            BinaryNode(
                tag="iq",
                attrs={"type": "result"},
                content=[
                    BinaryNode(
                        tag="media_conn",
                        attrs={"ttl": "60"},
                        content=[
                            BinaryNode(
                                tag="host", attrs={"hostname": "mmg.whatsapp.net"}
                            )
                        ],
                    )
                ],
            ),
            1_000,
        )
    with pytest.raises(ValueError, match="invalid ttl"):
        parse_media_conn_response(_media_conn_node(ttl="0"), 1_000)
    with pytest.raises(ValueError, match="no hosts"):
        parse_media_conn_response(
            BinaryNode(
                tag="iq",
                attrs={"type": "result"},
                content=[
                    BinaryNode(
                        tag="media_conn",
                        attrs={"auth": "token", "ttl": "60"},
                        content=[],
                    )
                ],
            ),
            1_000,
        )


def test_conn_parser_supports_absolute_ttl_expiry() -> None:
    parsed = parse_media_conn_response(_media_conn_node(ttl="2000000000"), 1_000)
    assert parsed.expires_at_ms == 2_000_000_000_000
