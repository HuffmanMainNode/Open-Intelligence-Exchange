"""Safe normalization boundary for external community-channel messages.

This module accepts already-authenticated webhook/event fields from a platform
adapter. It does not authenticate platform webhooks, fetch attachments, execute
commands, grant capabilities, or authorize repository/deployment actions.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_json

PLATFORMS = {"discord", "telegram", "x"}
MAX_TEXT_BYTES = 16_384
MAX_ATTACHMENTS = 8
MAX_ATTACHMENT_BYTES = 52_428_800
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


class CommunityIntakeError(ValueError):
    """A community message failed normalization or bounds validation."""


@dataclass(frozen=True, slots=True)
class AttachmentMetadata:
    filename: str
    sha256: str
    size_bytes: int
    media_type: str


@dataclass(frozen=True, slots=True)
class CommunityIntakeRecord:
    record_version: str
    platform: str
    message_id: str
    actor_id: str
    channel_id: str
    text: str
    received_at: str
    attachments: tuple[AttachmentMetadata, ...]
    trust_state: str = "UNTRUSTED"
    review_state: str = "PENDING_REVIEW"
    execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["attachments"] = [asdict(item) for item in self.attachments]
        return value

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.to_dict())


def _bounded_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise CommunityIntakeError(f"{field} must be a non-empty string of at most 256 characters")
    if any(ord(char) < 32 for char in value):
        raise CommunityIntakeError(f"{field} contains control characters")
    return value


def _timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise CommunityIntakeError("received_at must be an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CommunityIntakeError("received_at must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise CommunityIntakeError("received_at must include a timezone")
    return value


def _attachment(value: Any) -> AttachmentMetadata:
    fields = {"filename", "sha256", "size_bytes", "media_type"}
    if not isinstance(value, dict) or set(value) != fields:
        raise CommunityIntakeError("attachment metadata fields are invalid")
    filename = value["filename"]
    if (
        not isinstance(filename, str) or not filename or len(filename) > 255
        or "/" in filename or "\\" in filename
        or any(ord(char) < 32 for char in filename)
    ):
        raise CommunityIntakeError("attachment filename must be a bounded basename")
    digest = value["sha256"]
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise CommunityIntakeError("attachment sha256 must be lowercase hexadecimal")
    size = value["size_bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_ATTACHMENT_BYTES:
        raise CommunityIntakeError("attachment size is outside the permitted metadata bound")
    media_type = value["media_type"]
    if (
        not isinstance(media_type, str) or not 3 <= len(media_type) <= 128
        or "/" not in media_type or any(char.isspace() for char in media_type)
    ):
        raise CommunityIntakeError("attachment media_type is invalid")
    return AttachmentMetadata(filename, digest, size, media_type)


def normalize_community_message(
    *,
    platform: str,
    message_id: str,
    actor_id: str,
    channel_id: str,
    text: str,
    received_at: str,
    attachments: list[dict[str, Any]] | None = None,
) -> CommunityIntakeRecord:
    """Create an untrusted, review-required intake record from platform fields.

    The caller is responsible for authenticating the platform webhook and
    verifying that the event belongs to the configured bot/application.
    """
    if platform not in PLATFORMS:
        raise CommunityIntakeError("unsupported community platform")
    message_id = _bounded_id(message_id, "message_id")
    actor_id = _bounded_id(actor_id, "actor_id")
    channel_id = _bounded_id(channel_id, "channel_id")
    if not isinstance(text, str):
        raise CommunityIntakeError("text must be a string")
    try:
        text_bytes = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CommunityIntakeError("text must be valid UTF-8") from exc
    if len(text_bytes) > MAX_TEXT_BYTES:
        raise CommunityIntakeError(f"text exceeds {MAX_TEXT_BYTES} UTF-8 bytes")
    if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
        raise CommunityIntakeError("text contains prohibited control characters")
    _timestamp(received_at)
    items = attachments or []
    if not isinstance(items, list) or len(items) > MAX_ATTACHMENTS:
        raise CommunityIntakeError(f"attachments must be a list of at most {MAX_ATTACHMENTS} items")
    parsed_attachments = tuple(_attachment(item) for item in items)
    record = CommunityIntakeRecord(
        record_version="1.0",
        platform=platform,
        message_id=message_id,
        actor_id=actor_id,
        channel_id=channel_id,
        text=text,
        received_at=received_at,
        attachments=parsed_attachments,
    )
    if len(record.canonical_bytes()) > 65_536:
        raise CommunityIntakeError("normalized community record exceeds 65536 bytes")
    return record


MAX_WEBHOOK_BODY_BYTES = 1_048_576
_DISCORD_HEX_64 = re.compile(r"^[a-fA-F0-9]{128}$")
_DISCORD_HEX_32 = re.compile(r"^[a-fA-F0-9]{64}$")
_TELEGRAM_SECRET = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_X_CRC_TOKEN = re.compile(r"^[A-Za-z0-9_-]{48}$")


def verify_discord_interaction(
    *,
    public_key_hex: str,
    signature_hex: str,
    timestamp: str,
    raw_body: bytes,
    now: int | None = None,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify a Discord HTTP interaction signature and reject stale requests."""
    if (
        not isinstance(public_key_hex, str)
        or not _DISCORD_HEX_32.fullmatch(public_key_hex)
        or not isinstance(signature_hex, str)
        or not _DISCORD_HEX_64.fullmatch(signature_hex)
        or not isinstance(timestamp, str)
        or not timestamp.isascii()
        or not timestamp.isdigit()
        or not isinstance(raw_body, bytes)
        or len(raw_body) > MAX_WEBHOOK_BODY_BYTES
        or isinstance(max_skew_seconds, bool)
        or not isinstance(max_skew_seconds, int)
        or not 1 <= max_skew_seconds <= 3600
    ):
        return False
    try:
        timestamp_value = int(timestamp)
        current = int(time.time()) if now is None else now
        if isinstance(current, bool) or not isinstance(current, int):
            return False
        if abs(current - timestamp_value) > max_skew_seconds:
            return False
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), timestamp.encode("ascii") + raw_body)
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_telegram_webhook_secret(expected: str, provided: str) -> bool:
    """Constant-time compare Telegram's configured webhook secret header."""
    if (
        not isinstance(expected, str)
        or not _TELEGRAM_SECRET.fullmatch(expected)
        or not isinstance(provided, str)
        or not _TELEGRAM_SECRET.fullmatch(provided)
    ):
        return False
    return hmac.compare_digest(expected.encode("ascii"), provided.encode("ascii"))


def _x_signature(
    message: bytes,
    signature_header: str | None,
    oauth2_client_secret: str | None,
    oauth1_consumer_secret: str | None,
) -> bool:
    if not isinstance(message, bytes) or len(message) > MAX_WEBHOOK_BODY_BYTES:
        return False
    if signature_header is None or not isinstance(signature_header, str):
        return False
    if oauth2_client_secret is not None and oauth2_client_secret:
        secret = oauth2_client_secret
    elif oauth1_consumer_secret is not None and oauth1_consumer_secret:
        secret = oauth1_consumer_secret
    else:
        return False
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).digest()
    expected = "sha256=" + base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(expected, signature_header)


def verify_x_webhook_signature(
    *,
    raw_body: bytes,
    oauth2_signature: str | None,
    oauth2_client_secret: str | None,
    legacy_signature: str | None = None,
    oauth1_consumer_secret: str | None = None,
) -> bool:
    """Verify an X webhook POST over the exact raw body bytes."""
    if oauth2_signature is not None:
        return _x_signature(
            raw_body, oauth2_signature, oauth2_client_secret, None
        )
    return _x_signature(
        raw_body, legacy_signature, None, oauth1_consumer_secret
    )


def build_x_crc_response(
    *,
    crc_token: str,
    nonce: str,
    signature: str,
    oauth2_client_secret: str | None,
    oauth1_consumer_secret: str | None = None,
) -> dict[str, str] | None:
    """Validate X's signed CRC request before returning its HMAC response."""
    if not isinstance(crc_token, str) or not _X_CRC_TOKEN.fullmatch(crc_token):
        return None
    if not isinstance(nonce, str) or not nonce or len(nonce) > 256:
        return None
    signed_challenge = f"crc_token={crc_token}&nonce={nonce}".encode("utf-8")
    if not _x_signature(
        signed_challenge, signature, oauth2_client_secret, oauth1_consumer_secret
    ):
        return None
    secret = oauth2_client_secret or oauth1_consumer_secret
    if not isinstance(secret, str) or not secret:
        return None
    digest = hmac.new(secret.encode("utf-8"), crc_token.encode("ascii"), hashlib.sha256).digest()
    return {"response_token": "sha256=" + base64.b64encode(digest).decode("ascii")}
