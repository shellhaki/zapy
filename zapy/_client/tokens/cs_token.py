"""Content-slice token generator (mirrors ``src/client/tokens/cs-token.ts``)."""

from __future__ import annotations

from zapy._crypto.core.primitives import hmac_sha256_sign
from zapy._util.collections import set_bounded_map_entry

CS_TOKEN_CACHE_MAX: int = 5


class CsTokenGenerator:
    """HMAC-based per-account token cache keyed by the NCT salt."""

    def __init__(self) -> None:
        self._cached_salt: bytes | None = None
        self._cache: dict[str, bytes] = {}

    def generate(self, nct_salt: bytes, account_lid: str) -> bytes:
        """Generate (or return the cached) token for ``account_lid``."""
        if self._is_same_salt(nct_salt):
            cached = self._cache.get(account_lid)
            if cached is not None:
                return cached

        result = hmac_sha256_sign(bytes(nct_salt), account_lid.encode("utf-8"))

        if not self._is_same_salt(nct_salt):
            self._cached_salt = bytes(nct_salt)
            self._cache.clear()
        set_bounded_map_entry(self._cache, account_lid, result, CS_TOKEN_CACHE_MAX)
        return result

    def invalidate(self) -> None:
        """Drop the cached salt and every cached token."""
        self._cached_salt = None
        self._cache.clear()

    def _is_same_salt(self, salt: bytes) -> bool:
        if self._cached_salt is None or len(self._cached_salt) != len(salt):
            return False
        for index in range(len(salt)):
            if self._cached_salt[index] != salt[index]:
                return False
        return True


__all__: list[str] = ["CS_TOKEN_CACHE_MAX", "CsTokenGenerator"]
