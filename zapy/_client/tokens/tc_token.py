"""Trusted-contact token validity helpers (mirrors ``tokens/tc-token.ts``)."""

from __future__ import annotations


def compute_bucket(unix_time_s: int, duration_s: int) -> int:
    """Return the bucket index holding ``unix_time_s``."""
    return unix_time_s // duration_s


def token_expiration_cutoff_s(now_s: int, duration_s: int, num_buckets: int) -> int:
    """Return the oldest still-valid token timestamp."""
    return (compute_bucket(now_s, duration_s) - num_buckets) * duration_s


def is_token_expired(
    token_timestamp_s: int, now_s: int, duration_s: int, num_buckets: int
) -> bool:
    """Return whether a token timestamped ``token_timestamp_s`` has expired."""
    return token_timestamp_s < token_expiration_cutoff_s(now_s, duration_s, num_buckets)


def should_send_new_token(
    sender_timestamp_s: int, now_s: int, sender_duration_s: int
) -> bool:
    """Return whether the sender's bucket rolled over since its last token."""
    return compute_bucket(sender_timestamp_s, sender_duration_s) != compute_bucket(
        now_s, sender_duration_s
    )


def clamp_duration(duration_s: int, max_duration_s: int) -> int:
    """Clamp ``duration_s`` at ``max_duration_s``."""
    return min(duration_s, max_duration_s)


__all__: list[str] = [
    "clamp_duration",
    "compute_bucket",
    "is_token_expired",
    "should_send_new_token",
    "token_expiration_cutoff_s",
]
