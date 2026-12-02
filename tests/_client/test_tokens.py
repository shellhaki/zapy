"""Port of ``src/client/tokens/__tests__/tc-token-validity.test.ts``."""

from __future__ import annotations

from zapy._client.tokens.cs_token import CsTokenGenerator
from zapy._client.tokens.tc_token import (
    clamp_duration,
    compute_bucket,
    is_token_expired,
    should_send_new_token,
    token_expiration_cutoff_s,
)


def test_tc_token_helpers_compute_bucket_boundaries_and_expiration_windows() -> None:
    assert compute_bucket(0, 60) == 0
    assert compute_bucket(119, 60) == 1
    assert compute_bucket(120, 60) == 2

    assert token_expiration_cutoff_s(600, 60, 2) == 480
    assert is_token_expired(479, 600, 60, 2) is True
    assert is_token_expired(480, 600, 60, 2) is False

    assert should_send_new_token(119, 120, 60) is True
    assert should_send_new_token(121, 179, 60) is False

    assert clamp_duration(30, 20) == 20
    assert clamp_duration(10, 20) == 10


def test_cs_token_generator_caches_by_account_and_salt() -> None:
    generator = CsTokenGenerator()
    salt_a = bytes([1, 2, 3, 4, 5])
    salt_b = bytes([1, 2, 3, 4, 6])

    first = generator.generate(salt_a, "12345@lid")
    cached = generator.generate(salt_a, "12345@lid")
    assert cached is first

    other_account = generator.generate(salt_a, "99999@lid")
    assert other_account is not first

    changed_salt = generator.generate(salt_b, "12345@lid")
    assert changed_salt is not first

    generator.invalidate()
    after_invalidate = generator.generate(salt_a, "12345@lid")
    assert after_invalidate is not first
    assert after_invalidate == first
