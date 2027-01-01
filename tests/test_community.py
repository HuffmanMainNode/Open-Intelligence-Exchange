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
