"""Safe normalization boundary for external community-channel messages.

This module accepts already-authenticated webhook/event fields from a platform
adapter. It does not authenticate platform webhooks, fetch attachments, execute
commands, grant capabilities, or authorize repository/deployment actions.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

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
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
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
