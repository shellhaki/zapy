"""Protocol auth constants (mirrors the needed parts of ``src/protocol/auth.ts``)."""

from __future__ import annotations

WA_PAIRING_KDF_INFO: dict[str, bytes] = {
    "LINK_CODE_BUNDLE": b"link_code_pairing_key_bundle_encryption_key",
    "ADV_SECRET": b"adv_secret",
}
