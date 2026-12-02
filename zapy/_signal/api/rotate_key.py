"""Signed pre-key rotation (mirrors ``src/signal/api/SignalRotateKeyApi.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._signal.api.prekeys import build_signed_pre_key_rotate_iq
from zapy._signal.registration import generate_signed_pre_key
from zapy._store.contracts.signal import WaSignalStore
from zapy._transport.node.query import parse_iq_error
from zapy._transport.types import BinaryNode

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]


@dataclass(frozen=True, slots=True)
class SignalRotateKeyResult:
    """Rotation outcome; ``should_digest_key`` requests a digest re-check."""

    should_digest_key: bool
    error_code: int | None = None


class SignalRotateKeyApi:
    """Generates a fresh signed pre-key and uploads it to the server.

    Handles the ``406``/``409``/``5xx`` error codes by signaling whether a
    digest re-validation is required.

    Example:
        >>> api = SignalRotateKeyApi(logger=logger, query=send_iq,
        ...     signal_store=signal_store)
        >>> result = await api.rotate_signed_pre_key()
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        signal_store: WaSignalStore,
        default_timeout_ms: float | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._signal_store = signal_store
        self._default_timeout_ms = (
            _defaults.IQ_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )

    async def rotate_signed_pre_key(
        self, timeout_ms: float | None = None
    ) -> SignalRotateKeyResult:
        """Rotate the signed pre-key (next key id) and upload it."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        registration_info = await self._signal_store.get_registration_info()
        current_signed_pre_key = await self._signal_store.get_signed_pre_key()
        if registration_info is None:
            raise ValueError("signal rotate key requires registration info")

        next_signed_pre_key = generate_signed_pre_key(
            current_signed_pre_key.key_id + 1 if current_signed_pre_key else 1,
            registration_info.identity_key_pair.priv_key,
        )
        await self._signal_store.set_signed_pre_key(next_signed_pre_key)

        self._logger.info(
            "signal signed prekey uploading",
            {"keyId": next_signed_pre_key.key_id, "timeoutMs": effective_timeout},
        )
        response = await self._query(
            build_signed_pre_key_rotate_iq(next_signed_pre_key), effective_timeout
        )
        if response.tag != WA_NODE_TAGS["IQ"]:
            raise ValueError(f"invalid signal rotate response tag: {response.tag}")
        if response.attrs.get("type") == WA_IQ_TYPES["RESULT"]:
            self._logger.info(
                "signal signed prekey upload completed",
                {"keyId": next_signed_pre_key.key_id},
            )
            return SignalRotateKeyResult(should_digest_key=False)
        if response.attrs.get("type") != WA_IQ_TYPES["ERROR"]:
            response_type = response.attrs.get("type", "unknown")
            raise ValueError(f"invalid signal rotate response type: {response_type}")

        failure = parse_iq_error(response)
        raw_code = failure.get("numericCode")
        error_code = raw_code if isinstance(raw_code, int) else None
        if error_code == 406:
            self._logger.warn("signal rotate key generated bad key")
            return SignalRotateKeyResult(should_digest_key=False, error_code=error_code)
        if error_code == 409:
            self._logger.warn("signal rotate key validation mismatch")
            return SignalRotateKeyResult(should_digest_key=True, error_code=error_code)
        if error_code is not None and error_code >= 500:
            self._logger.warn(
                "signal rotate key server error", {"errorCode": error_code}
            )
            return SignalRotateKeyResult(should_digest_key=False, error_code=error_code)
        self._logger.warn(
            "signal rotate key unrecognized error",
            {"errorCode": error_code, "errorText": failure.get("text")},
        )
        return SignalRotateKeyResult(should_digest_key=True, error_code=error_code)
