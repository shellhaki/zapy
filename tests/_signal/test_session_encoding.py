"""Port of ``src/signal/session/__tests__/record-encoding.test.ts``."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from zapy._proto import WAProto_pb2
from zapy._signal.session import SignalSessionRecord
from zapy._signal.session.encoding import (
    decode_signal_session_record,
    encode_signal_session_record,
    encode_signal_session_snapshot,
)
from zapy._util.bytes import bytes_to_hex


def _bytes(length: int, fill: int) -> bytes:
    return bytes([fill & 0xFF]) * length


def _message_key(index: int, seed: int) -> Any:
    return WAProto_pb2.SessionStructure.Chain.MessageKey(
        index=index,
        cipherKey=_bytes(32, seed),
        macKey=_bytes(32, seed + 1),
        iv=_bytes(16, seed + 2),
    )


def _chain(seed: int) -> Any:
    return WAProto_pb2.SessionStructure.Chain(
        senderRatchetKey=_bytes(33, seed),
        senderRatchetKeyPrivate=_bytes(32, seed + 1),
        chainKey=WAProto_pb2.SessionStructure.Chain.ChainKey(
            index=10 + seed, key=_bytes(32, seed + 2)
        ),
        messageKeys=[
            _message_key(1, seed + 3),
            _message_key(2, seed + 6),
        ],
    )


def _session_structure(seed: int) -> Any:
    return WAProto_pb2.SessionStructure(
        sessionVersion=3,
        localIdentityPublic=_bytes(33, seed),
        remoteIdentityPublic=_bytes(33, seed + 1),
        localRegistrationId=1000 + seed,
        remoteRegistrationId=2000 + seed,
        rootKey=_bytes(32, seed + 2),
        previousCounter=7,
        senderChain=_chain(seed + 3),
        receiverChains=[_chain(seed + 10)],
        aliceBaseKey=_bytes(33, seed + 20),
    )


def _reference_encode(record: SignalSessionRecord) -> bytes:
    encoded: Any = WAProto_pb2.RecordStructure()
    encoded.currentSession.CopyFrom(encode_signal_session_snapshot(record))
    encoded.previousSessions.extend(record.prev_sessions)
    blob: bytes = encoded.SerializeToString()
    return blob


def _build_record(prev_count: int) -> SignalSessionRecord:
    encoded: Any = WAProto_pb2.RecordStructure()
    encoded.currentSession.CopyFrom(_session_structure(1))
    encoded.previousSessions.extend(
        _session_structure(index + 30) for index in range(prev_count)
    )
    blob: bytes = encoded.SerializeToString()
    return decode_signal_session_record(blob)


def test_encode_matches_monolithic_encode_byte_for_byte() -> None:
    for prev_count in (0, 1, 5, 40):
        record = _build_record(prev_count)
        expected = bytes_to_hex(_reference_encode(record))
        assert bytes_to_hex(encode_signal_session_record(record)) == expected, (
            f"cold encode, prevSessions={prev_count}"
        )
        assert bytes_to_hex(encode_signal_session_record(record)) == expected, (
            f"cached encode, prevSessions={prev_count}"
        )


def test_encode_follows_mutations_and_prev_sessions_replacement() -> None:
    record = _build_record(3)
    encode_signal_session_record(record)

    advanced = replace(
        record,
        send_chain=replace(
            record.send_chain,
            next_msg_index=record.send_chain.next_msg_index + 5,
        ),
    )
    assert bytes_to_hex(encode_signal_session_record(advanced)) == bytes_to_hex(
        _reference_encode(advanced)
    ), "current-session mutation with shared prevSessions array"

    archived = replace(record, prev_sessions=record.prev_sessions[1:])
    assert bytes_to_hex(encode_signal_session_record(archived)) == bytes_to_hex(
        _reference_encode(archived)
    ), "replaced prevSessions array"

    decoded = decode_signal_session_record(encode_signal_session_record(record))
    assert len(decoded.prev_sessions) == 3
    assert bytes_to_hex(encode_signal_session_record(decoded)) == bytes_to_hex(
        encode_signal_session_record(record)
    ), "decode/re-encode stability"
