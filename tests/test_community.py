import pytest

from oix.community import CommunityIntakeError, normalize_community_message


def message(**overrides):
    values = {
        "platform": "discord",
        "message_id": "msg-100",
        "actor_id": "user-200",
        "channel_id": "channel-300",
        "text": "Please help me run the project tests.",
        "received_at": "2026-12-31T20:00:00Z",
    }
    values.update(overrides)
    return normalize_community_message(**values)


def test_community_message_is_untrusted_and_requires_review():
    record = message()
    assert record.trust_state == "UNTRUSTED"
    assert record.review_state == "PENDING_REVIEW"
    assert record.execution_authorized is False
    assert record.platform == "discord"


@pytest.mark.parametrize("platform", ["discord", "telegram", "x"])
def test_supported_platforms_normalize_without_platform_sdk(platform):
    assert message(platform=platform).platform == platform


def test_unsupported_platform_is_rejected():
    with pytest.raises(CommunityIntakeError, match="unsupported"):
        message(platform="unknown")


def test_message_text_is_bounded():
    with pytest.raises(CommunityIntakeError, match="exceeds"):
        message(text="x" * 16_385)


def test_control_characters_in_identity_are_rejected():
    with pytest.raises(CommunityIntakeError, match="control"):
        message(actor_id="bad\x00actor")


def test_attachment_metadata_is_bounded_and_not_downloaded():
    record = message(attachments=[{
        "filename": "build-log.txt",
        "sha256": "a" * 64,
        "size_bytes": 4096,
        "media_type": "text/plain",
    }])
    assert record.attachments[0].filename == "build-log.txt"
    assert record.attachments[0].size_bytes == 4096
    assert b"UNTRUSTED" in record.canonical_bytes()


@pytest.mark.parametrize("filename", ["../secret.txt", "folder\\secret.txt", ""])
def test_attachment_path_like_filename_is_rejected(filename):
    with pytest.raises(CommunityIntakeError, match="filename"):
        message(attachments=[{
            "filename": filename,
            "sha256": "a" * 64,
            "size_bytes": 10,
            "media_type": "text/plain",
        }])


def test_attachment_boolean_size_is_rejected():
    with pytest.raises(CommunityIntakeError, match="size"):
        message(attachments=[{
            "filename": "artifact.bin",
            "sha256": "a" * 64,
            "size_bytes": True,
            "media_type": "application/octet-stream",
        }])


def test_timestamp_requires_timezone():
    with pytest.raises(CommunityIntakeError, match="timezone"):
        message(received_at="2026-12-31T20:00:00")


import base64
import hashlib
import hmac

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oix.community import (
    build_x_crc_response,
    verify_discord_interaction,
    verify_telegram_webhook_secret,
    verify_x_webhook_signature,
)


def test_discord_interaction_signature_and_freshness():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    timestamp = "1798761600"
    body = b'{"type":1}'
    signature = private_key.sign(timestamp.encode("ascii") + body).hex()
    assert verify_discord_interaction(
        public_key_hex=public_key.hex(),
        signature_hex=signature,
        timestamp=timestamp,
        raw_body=body,
        now=1798761600,
    )
    assert not verify_discord_interaction(
        public_key_hex=public_key.hex(),
        signature_hex=signature,
        timestamp=timestamp,
        raw_body=body + b" ",
        now=1798761600,
    )
    assert not verify_discord_interaction(
        public_key_hex=public_key.hex(),
        signature_hex=signature,
        timestamp=timestamp,
        raw_body=body,
        now=1798762000,
    )


def test_telegram_webhook_secret_uses_strict_constant_time_input_rules():
    assert verify_telegram_webhook_secret("token_123-abc", "token_123-abc")
    assert not verify_telegram_webhook_secret("token_123-abc", "token_123-xyz")
    assert not verify_telegram_webhook_secret("bad secret", "bad secret")
    assert not verify_telegram_webhook_secret("token", "")


def test_x_webhook_signature_verifies_exact_raw_body_and_oauth2_precedence():
    secret = "oauth2-client-secret"
    body = b'{"event":"created"}'
    signature = "sha256=" + base64.b64encode(
        hmac.new(secret.encode(), body, hashlib.sha256).digest()
    ).decode("ascii")
    assert verify_x_webhook_signature(
        raw_body=body,
        oauth2_signature=signature,
        oauth2_client_secret=secret,
    )
    assert not verify_x_webhook_signature(
        raw_body=body + b" ",
        oauth2_signature=signature,
        oauth2_client_secret=secret,
    )
    assert not verify_x_webhook_signature(
        raw_body=body,
        oauth2_signature=signature,
        oauth2_client_secret=None,
        legacy_signature=signature,
        oauth1_consumer_secret="legacy-secret",
    )


def test_x_legacy_webhook_signature_is_explicit_fallback():
    secret = "legacy-consumer-secret"
    body = b'{"event":"created"}'
    signature = "sha256=" + base64.b64encode(
        hmac.new(secret.encode(), body, hashlib.sha256).digest()
    ).decode("ascii")
    assert verify_x_webhook_signature(
        raw_body=body,
        oauth2_signature=None,
        oauth2_client_secret=None,
        legacy_signature=signature,
        oauth1_consumer_secret=secret,
    )


def test_x_crc_validates_signed_challenge_before_signing_response():
    secret = "oauth2-client-secret"
    token = "A" * 48
    nonce = "nonce-123"
    challenge = f"crc_token={token}&nonce={nonce}".encode("utf-8")
    signature = "sha256=" + base64.b64encode(
        hmac.new(secret.encode(), challenge, hashlib.sha256).digest()
    ).decode("ascii")
    response = build_x_crc_response(
        crc_token=token,
        nonce=nonce,
        oauth2_signature=signature,
        oauth2_client_secret=secret,
    )
    expected = "sha256=" + base64.b64encode(
        hmac.new(secret.encode(), token.encode("ascii"), hashlib.sha256).digest()
    ).decode("ascii")
    assert response == {"response_token": expected}
    assert build_x_crc_response(
        crc_token="not-a-valid-crc-token",
        nonce=nonce,
        oauth2_signature=signature,
        oauth2_client_secret=secret,
    ) is None
    assert build_x_crc_response(
        crc_token=token,
        nonce=nonce,
        oauth2_signature="sha256=invalid",
        oauth2_client_secret=secret,
    ) is None
