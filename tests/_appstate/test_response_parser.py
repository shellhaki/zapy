"""Port of ``src/appstate/parsers/__tests__/response-parser.test.ts``."""

from __future__ import annotations

import pytest

from zapy._appstate.constants import (
    WA_APP_STATE_COLLECTION_STATES,
    WA_APP_STATE_COLLECTIONS,
    WA_APP_STATE_ERROR_CODES,
)
from zapy._appstate.parsers.response_parser import (
    parse_collection_state,
    parse_sync_response,
)
from zapy._proto import WAProto_pb2
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._transport.types import BinaryNode


def test_appstate_sync_response_parser_decodes_state_patches_and_references() -> None:
    patch_bytes = WAProto_pb2.SyncdPatch().SerializeToString()
    snapshot_bytes = WAProto_pb2.ExternalBlobReference(
        directPath="/snapshot",
        mediaKey=b"\x01",
        fileSha256=b"\x02",
        fileEncSha256=b"\x03",
    ).SerializeToString()

    iq_node = BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["SYNC"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["COLLECTION"],
                        attrs={
                            "name": WA_APP_STATE_COLLECTIONS["REGULAR"],
                            "version": "10",
                        },
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["PATCHES"],
                                attrs={},
                                content=[
                                    BinaryNode(
                                        tag=WA_NODE_TAGS["PATCH"],
                                        attrs={},
                                        content=patch_bytes,
                                    )
                                ],
                            ),
                            BinaryNode(
                                tag=WA_NODE_TAGS["SNAPSHOT"],
                                attrs={},
                                content=snapshot_bytes,
                            ),
                        ],
                    )
                ],
            )
        ],
    )

    payloads = parse_sync_response(iq_node)
    assert len(payloads) == 1
    assert payloads[0].collection == WA_APP_STATE_COLLECTIONS["REGULAR"]
    assert payloads[0].state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
    assert payloads[0].version == 10
    assert len(payloads[0].patches) == 1
    assert payloads[0].snapshot_reference is not None

    conflict_node = BinaryNode(
        tag=WA_NODE_TAGS["COLLECTION"],
        attrs={"type": WA_IQ_TYPES["ERROR"]},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["ERROR"],
                attrs={"code": WA_APP_STATE_ERROR_CODES["CONFLICT"]},
            )
        ],
    )
    assert (
        parse_collection_state(conflict_node)
        == WA_APP_STATE_COLLECTION_STATES["CONFLICT"]
    )

    with pytest.raises(ValueError, match=r"sync iq failed \(400: bad-request\)"):
        parse_sync_response(
            BinaryNode(
                tag=WA_NODE_TAGS["IQ"],
                attrs={"type": WA_IQ_TYPES["ERROR"]},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ERROR"],
                        attrs={"code": "400", "text": "bad-request"},
                    )
                ],
            )
        )
