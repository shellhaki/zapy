"""Protocol auth constants (mirrors the needed parts of ``src/protocol/auth.ts``)."""

from __future__ import annotations

WA_PAIRING_KDF_INFO: dict[str, bytes] = {
    "LINK_CODE_BUNDLE": b"link_code_pairing_key_bundle_encryption_key",
    "ADV_SECRET": b"adv_secret",
}

WA_SIGNALING: dict[str, str] = {
    "LINK_CODE_STAGE_COMPANION_HELLO": "companion_hello",
    "LINK_CODE_STAGE_GET_COUNTRY_CODE": "get_country_code",
    "LINK_CODE_STAGE_COMPANION_FINISH": "companion_finish",
    "LINK_CODE_STAGE_REFRESH_CODE": "refresh_code",
    "LINK_CODE_STAGE_PRIMARY_HELLO": "primary_hello",
    "COMPANION_REG_REFRESH_NOTIFICATION": "companion_reg_refresh",
}
