"""Bot message helpers (mirrors ``src/message/kinds/bot.ts``).

TEMPORARY (sibling layers not yet ported): :func:`is_bot_jid` and the
``WA_BOT_*`` constants are verbatim ports of ``src/protocol/jid.ts`` /
``src/protocol/bot.ts``. They move to ``zapy._protocol.*`` once those land;
the call sites already match the canonical shapes.
"""

from __future__ import annotations

from collections.abc import Sequence

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_decrypt
from zapy._message.crypto.addon_crypto import build_addon_additional_data
from zapy._message.crypto.use_case_secret import assert_message_secret
from zapy._message.encode.content import MessageDict
from zapy._proto import WAProto_pb2
from zapy._util.bytes import encode_utf8_text

# Verbatim ``src/protocol/bot.ts``.
WA_BOT_HKDF_INFO = encode_utf8_text("Bot Message")
WA_BOT_MSG_SECRET_BYTES = 32

# Verbatim ``src/protocol/defaults.ts``.
_BOT_SERVER = "bot"


def is_bot_jid(jid: str) -> bool:
    """Whether the JID lives on the bot server."""
    return jid.endswith(f"@{_BOT_SERVER}")


def gen_bot_msg_secret(message_secret: bytes | bytearray) -> bytes:
    """Derive the 32-byte bot message secret (HKDF over ``b"Bot Message"``)."""
    ikm = assert_message_secret(message_secret, "bot parent message secret")
    return hkdf(ikm, None, WA_BOT_HKDF_INFO, WA_BOT_MSG_SECRET_BYTES)


def derive_bot_chunk_key(
    *,
    bot_msg_secret: bytes | bytearray,
    salt_id: str,
    target_sender_jid: str,
    author_jid: str,
) -> bytes:
    """Derive a chunk key from the bot secret plus salt/target/author."""
    if not salt_id:
        raise ValueError("bot chunk salt id must be a non-empty string")
    if not target_sender_jid:
        raise ValueError("bot chunk target sender jid must be a non-empty string")
    if not author_jid:
        raise ValueError("bot chunk author jid must be a non-empty string")
    info = encode_utf8_text(salt_id + target_sender_jid + author_jid)
    return hkdf(bytes(bot_msg_secret), None, info, WA_BOT_MSG_SECRET_BYTES)


def decrypt_bot_chunk(
    *,
    parent_message_secret: bytes | bytearray,
    salt_id: str,
    target_sender_jid: str,
    author_jid: str,
    enc_iv: bytes | bytearray,
    enc_payload: bytes | bytearray,
) -> bytes:
    """Open one bot streaming chunk (AES-GCM under the derived chunk key)."""
    bot_msg_secret = gen_bot_msg_secret(parent_message_secret)
    key = derive_bot_chunk_key(
        bot_msg_secret=bot_msg_secret,
        salt_id=salt_id,
        target_sender_jid=target_sender_jid,
        author_jid=author_jid,
    )
    return aes_gcm_decrypt(
        key,
        bytes(enc_iv),
        bytes(enc_payload),
        build_addon_additional_data(salt_id, author_jid),
    )


def attach_bot_metadata(
    message: MessageDict,
    *,
    persona_id: str | None = None,
    invoker_jid: str | None = None,
    capabilities: Sequence[int] | None = None,
) -> MessageDict:
    """Attach ``messageContextInfo.botMetadata``.

    Returns ``message`` untouched when empty.
    """
    if persona_id is None and invoker_jid is None and not capabilities:
        return message
    out = dict(message)
    ctx = dict(out.get("messageContextInfo") or {})
    bot_metadata = dict(ctx.get("botMetadata") or {})
    if persona_id is not None:
        bot_metadata["personaId"] = persona_id
    if invoker_jid is not None:
        bot_metadata["invokerJid"] = invoker_jid
    if capabilities:
        bot_metadata["capabilityMetadata"] = {"capabilities": list(capabilities)}
    ctx["botMetadata"] = bot_metadata
    out["messageContextInfo"] = ctx
    return out


def attach_bot_thread(
    message: MessageDict,
    *,
    ai_thread_id: str,
    remote_jid: str,
    thread_type: int | None = None,
) -> MessageDict:
    """Attach the AI-thread ``threadId`` entry plus ``botMetadata.botThreadInfo``."""
    out = dict(message)
    ctx = dict(out.get("messageContextInfo") or {})
    bot_metadata = dict(ctx.get("botMetadata") or {})
    resolved = (
        thread_type
        if thread_type is not None
        else WAProto_pb2.AIThreadInfo.AIThreadClientInfo.AIThreadType.Value("DEFAULT")
    )
    ctx["threadId"] = [
        {
            "threadType": WAProto_pb2.ThreadID.ThreadType.Value("AI_THREAD"),
            "threadKey": {"remoteJid": remote_jid, "fromMe": True, "id": ai_thread_id},
        }
    ]
    bot_metadata["botThreadInfo"] = {"clientInfo": {"type": resolved}}
    ctx["botMetadata"] = bot_metadata
    out["messageContextInfo"] = ctx
    return out


def extract_invoked_bot_jid(message: MessageDict) -> str | None:
    """Find the bot mention on the body of a ``botInvokeMessage`` (or ``None``)."""
    invoke = message.get("botInvokeMessage")
    inner = invoke.get("message") if isinstance(invoke, dict) else None
    if not isinstance(inner, dict):
        return None
    mentioned: list[str] | None = None
    for body in (
        "extendedTextMessage",
        "imageMessage",
        "videoMessage",
        "documentMessage",
    ):
        sub = inner.get(body)
        if not isinstance(sub, dict):
            continue
        ctx = sub.get("contextInfo")
        if isinstance(ctx, dict) and isinstance(ctx.get("mentionedJid"), list):
            mentioned = list(ctx["mentionedJid"])
            break
    if not mentioned:
        return None
    for jid in mentioned:
        if is_bot_jid(jid):
            return jid
    return None


def build_bot_invoke_proto_copy(
    message: MessageDict, bot_message_secret: bytes | None = None
) -> MessageDict:
    """Copy a message for a bot invoke: drop ``messageSecret``, keep the bot secret."""
    ctx = message.get("messageContextInfo")
    if not isinstance(ctx, dict) and bot_message_secret is None:
        return message
    out = dict(message)
    next_ctx = dict(ctx) if isinstance(ctx, dict) else {}
    next_ctx["messageSecret"] = None
    if bot_message_secret is not None:
        next_ctx["botMessageSecret"] = bytes(bot_message_secret)
    out["messageContextInfo"] = next_ctx
    return out
