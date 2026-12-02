"""Port of ``src/message/crypto/__tests__/phash.test.ts``."""

from __future__ import annotations

import base64
import hashlib

from zapy._message.crypto.phash import compute_phash_v2
from zapy._protocol import defaults as _defaults

DIGEST_PREFIX = 6
_HOST_DOMAIN = _defaults.HOST_DOMAIN


def _build_participants(count: int) -> tuple[list[str], list[str]]:
    """Mix already-canonical, ``c.us``, and short lid jids like the TS test."""
    inputs: list[str] = []
    canonical: list[str] = []
    for i in range(count):
        device = i % 4
        if i % 7 == 0:
            user = f"{551100000000 + i}"
            inputs.append(f"{user}:{device}@c.us")
            canonical.append(f"{user}.0:{device}@{_HOST_DOMAIN}")
        elif i % 3 == 0:
            user = f"{9000000000000 + i}"
            inputs.append(f"{user}:{device}@lid")
            canonical.append(f"{user}.0:{device}@lid")
        else:
            user = f"{551100000000 + i}"
            inputs.append(f"{user}.0:{device}@{_HOST_DOMAIN}")
            canonical.append(inputs[-1])
    return inputs, canonical


def _reference_phash(canonical: list[str]) -> str:
    """``wa-web`` phashV2: sort the canonical wids, join, sha256, take 6 bytes."""
    digest = hashlib.sha256("".join(sorted(canonical)).encode("utf-8")).digest()
    return "2:" + base64.b64encode(digest[:DIGEST_PREFIX]).decode("ascii")


def _shuffle(values: list[str]) -> list[str]:
    out = list(values)
    for i in range(len(out) - 1, 0, -1):
        j = (i * 7919) % (i + 1)
        out[i], out[j] = out[j], out[i]
    return out


def test_phash_hashes_lists_far_past_the_former_2048_ceiling() -> None:
    inputs, canonical = _build_participants(3_000)
    hashed = compute_phash_v2(inputs)
    assert hashed == _reference_phash(canonical)
    assert compute_phash_v2(_shuffle(inputs)) == hashed


def test_phash_keeps_growing_buffers_consistent_across_interleaved_sizes() -> None:
    small_inputs, small_canonical = _build_participants(2)
    medium_inputs, medium_canonical = _build_participants(2_500)
    large_inputs, large_canonical = _build_participants(9_000)

    small_hash = compute_phash_v2(small_inputs)
    large_hash = compute_phash_v2(large_inputs)
    medium_hash = compute_phash_v2(medium_inputs)

    assert small_hash == _reference_phash(small_canonical)
    assert large_hash == _reference_phash(large_canonical)
    assert medium_hash == _reference_phash(medium_canonical)

    assert compute_phash_v2(small_inputs) == small_hash
    assert compute_phash_v2(large_inputs) == large_hash


def test_phash_falls_back_to_throwaway_buffers_above_the_retained_cap() -> None:
    oversized_inputs, oversized_canonical = _build_participants(24_000)
    modest_inputs, modest_canonical = _build_participants(64)

    oversized_hash = compute_phash_v2(oversized_inputs)

    assert oversized_hash == _reference_phash(oversized_canonical)
    assert compute_phash_v2(modest_inputs) == _reference_phash(modest_canonical)
    assert compute_phash_v2(oversized_inputs) == oversized_hash


def test_phash_returns_the_empty_marker_for_an_empty_list() -> None:
    assert compute_phash_v2([]) == "2:"
