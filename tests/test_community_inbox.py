from dataclasses import replace

import pytest

from oix.community import normalize_community_message
from oix.community_inbox import (
    CommunityInboxConflictError,
    CommunityInboxError,
    SQLiteCommunityInbox,
)


def make_record(text="hello", message_id="message-1"):
    return normalize_community_message(
        platform="telegram",
        message_id=message_id,
        actor_id="actor-1",
        channel_id="chat-1",
        text=text,
        received_at="2026-12-31T20:00:00Z",
    )


def test_inbox_persists_untrusted_messages_as_pending_review(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    record = make_record()
    assert inbox.enqueue(record) is True
    pending = inbox.pending()
    assert len(pending) == 1
    assert pending[0]["status"] == "PENDING_REVIEW"
    assert pending[0]["record"]["trust_state"] == "UNTRUSTED"
    assert pending[0]["record"]["execution_authorized"] is False


def test_identical_message_is_idempotent_and_changed_content_conflicts(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    assert inbox.enqueue(make_record()) is True
    assert inbox.enqueue(make_record()) is False
    with pytest.raises(CommunityInboxConflictError, match="reused"):
        inbox.enqueue(make_record(text="different content"))


def test_operator_approval_changes_review_state_not_execution_authority(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    inbox.enqueue(make_record())
    approved = inbox.decide(
        "telegram", "message-1", "APPROVED", "operator-1", "request is in scope"
    )
    assert approved["status"] == "APPROVED"
    assert approved["decision_actor"] == "operator-1"
    assert approved["record"]["execution_authorized"] is False
    assert inbox.pending() == []
    with pytest.raises(CommunityInboxError, match="no longer pending"):
        inbox.decide("telegram", "message-1", "REJECTED", "operator-2", "changed mind")


def test_rejection_is_durable_and_auditable(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    inbox.enqueue(make_record())
    rejected = inbox.decide(
        "telegram", "message-1", "REJECTED", "moderator-1", "spam"
    )
    assert rejected["status"] == "REJECTED"
    assert rejected["decision_reason"] == "spam"
    assert inbox.get("telegram", "message-1")["status"] == "REJECTED"


def test_missing_message_and_invalid_decisions_are_rejected(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    with pytest.raises(CommunityInboxError, match="APPROVED or REJECTED"):
        inbox.decide("telegram", "missing", "RUN", "operator", "not allowed")
    with pytest.raises(CommunityInboxError, match="missing"):
        inbox.decide("telegram", "missing", "APPROVED", "operator", "approve")
    with pytest.raises(ValueError, match="limit"):
        inbox.pending(0)


def test_inbox_database_rejects_symlink_path(tmp_path):
    target = tmp_path / "target.sqlite3"
    target.touch()
    link = tmp_path / "link.sqlite3"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="symlink"):
        SQLiteCommunityInbox(link)


def test_inbox_refuses_record_that_claims_execution_authority(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    forged = replace(make_record(), execution_authorized=True)
    with pytest.raises(CommunityInboxError, match="execution-disabled"):
        inbox.enqueue(forged)


def test_inbox_busy_timeout_rejects_boolean_type(tmp_path):
    with pytest.raises(TypeError, match="integer"):
        SQLiteCommunityInbox(tmp_path / "community.sqlite3", busy_timeout_ms=True)


def test_inbox_decision_metadata_rejects_control_characters(tmp_path):
    inbox = SQLiteCommunityInbox(tmp_path / "community.sqlite3")
    inbox.enqueue(make_record())
    with pytest.raises(CommunityInboxError, match="control characters"):
        inbox.decide("telegram", "message-1", "APPROVED", "operator\x00forged", "reason")
    with pytest.raises(CommunityInboxError, match="prohibited control"):
        inbox.decide("telegram", "message-1", "APPROVED", "operator-1", "bad\x00reason")
