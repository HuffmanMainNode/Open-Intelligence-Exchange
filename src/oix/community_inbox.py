"""Durable, untrusted community message review queue.

Approval changes only the review state. It never grants execution authority.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from .community import CommunityIntakeRecord


class CommunityInboxError(ValueError):
    """Invalid community inbox operation."""


class CommunityInboxConflictError(CommunityInboxError):
    """A platform reused a message ID for different normalized content."""


class SQLiteCommunityInbox:
    def __init__(self, database: str | Path, *, busy_timeout_ms: int = 5000) -> None:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int):
            raise TypeError("busy_timeout_ms must be an integer")
        if not 1 <= busy_timeout_ms <= 60_000:
            raise ValueError("busy_timeout_ms must be between 1 and 60000")
        self.database = str(database)
        self.busy_timeout_ms = busy_timeout_ms
        path = Path(self.database)
        if path.parent.is_symlink() or path.is_symlink():
            raise ValueError("community inbox database path must not traverse a symlink")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            try:
                descriptor = os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            except FileExistsError:
                os.chmod(path, 0o600)
            else:
                os.close(descriptor)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS community_messages (
                    platform TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('PENDING_REVIEW','APPROVED','REJECTED')),
                    received_at TEXT NOT NULL,
                    decided_at INTEGER,
                    decision_actor TEXT,
                    decision_reason TEXT,
                    PRIMARY KEY(platform, message_id)
                );
                CREATE INDEX IF NOT EXISTS community_review_idx
                    ON community_messages(status, received_at);
                """
            )

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=self.busy_timeout_ms / 1000)
        db.row_factory = sqlite3.Row
        db.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        return db

    def enqueue(self, record: CommunityIntakeRecord) -> bool:
        """Persist an untrusted record; return False for an identical duplicate."""
        if not isinstance(record, CommunityIntakeRecord):
            raise TypeError("record must be a CommunityIntakeRecord")
        if (
            record.trust_state != "UNTRUSTED"
            or record.review_state != "PENDING_REVIEW"
            or record.execution_authorized is not False
        ):
            raise CommunityInboxError("community records must remain untrusted and execution-disabled")
        payload = record.canonical_bytes().decode()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT record_json FROM community_messages WHERE platform=? AND message_id=?",
                (record.platform, record.message_id),
            ).fetchone()
            if existing:
                db.rollback()
                if existing["record_json"] != payload:
                    raise CommunityInboxConflictError(
                        "platform message ID was reused for different content"
                    )
                return False
            db.execute(
                "INSERT INTO community_messages "
                "(platform,message_id,actor_id,channel_id,record_json,status,received_at) "
                "VALUES (?,?,?,?,?,'PENDING_REVIEW',?)",
                (
                    record.platform,
                    record.message_id,
                    record.actor_id,
                    record.channel_id,
                    payload,
                    record.received_at,
                ),
            )
            db.commit()
            return True

    def pending(self, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM community_messages WHERE status='PENDING_REVIEW' "
                "ORDER BY received_at, platform, message_id LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get(self, platform: str, message_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM community_messages WHERE platform=? AND message_id=?",
                (platform, message_id),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def decide(
        self,
        platform: str,
        message_id: str,
        decision: str,
        actor: str,
        reason: str,
    ) -> dict[str, Any]:
        if not isinstance(decision, str) or decision not in {"APPROVED", "REJECTED"}:
            raise CommunityInboxError("decision must be APPROVED or REJECTED")
        for value, field in ((platform, "platform"), (message_id, "message_id"), (actor, "actor")):
            if (
                not isinstance(value, str) or not value or len(value) > 256
                or any(ord(char) < 32 for char in value)
            ):
                raise CommunityInboxError(f"{field} must be a bounded non-empty string without control characters")
        if platform not in {"discord", "telegram", "x"}:
            raise CommunityInboxError("unsupported community platform")
        if (
            not isinstance(reason, str) or not reason.strip() or len(reason) > 2048
            or any(ord(char) < 32 and char not in "\\n\\r\\t" for char in reason)
        ):
            raise CommunityInboxError("decision reason must be bounded text without prohibited control characters")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "UPDATE community_messages SET status=?, decided_at=?, decision_actor=?, decision_reason=? "
                "WHERE platform=? AND message_id=? AND status='PENDING_REVIEW'",
                (decision, int(time.time()), actor, reason.strip(), platform, message_id),
            )
            if cursor.rowcount != 1:
                db.rollback()
                raise CommunityInboxError("message is missing or no longer pending review")
            db.commit()
        result = self.get(platform, message_id)
        if result is None:
            raise CommunityInboxError("message disappeared after decision")
        return result

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["record"] = json.loads(result.pop("record_json"))
        return result
