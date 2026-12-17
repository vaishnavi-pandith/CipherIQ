"""Durable local SQLite outbox/inbox store for endpoint mail proxy & bridge."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any
from uuid import uuid4


class MailQueueStore:
    """Stores local outbound queue state and locally decrypted/quarantined inbox messages."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_messages (
                    id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    sender_email TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    delivery_role TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT,
                    envelope_sha256 TEXT,
                    wire_preview TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS inbox_messages (
                    uid TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    sender_email TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    attachments_json TEXT NOT NULL,
                    tamper_reason TEXT,
                    raw_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )

    def record_outbound(
        self,
        *,
        message_id: str,
        sender_email: str,
        recipient_email: str,
        delivery_role: str,
        profile: str,
        status: str,
        reason: str | None = None,
        envelope_sha256: str | None = None,
        wire_preview: str | None = None,
    ) -> str:
        rec_id = str(uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO outbound_messages (
                    id, message_id, sender_email, recipient_email, delivery_role,
                    profile, status, reason, envelope_sha256, wire_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    message_id,
                    sender_email,
                    recipient_email,
                    delivery_role,
                    profile,
                    status,
                    reason,
                    envelope_sha256,
                    wire_preview,
                    now_iso,
                ),
            )
        return rec_id

    def list_outbound(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM outbound_messages ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def has_inbox_uid(self, uid: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM inbox_messages WHERE uid = ?", (uid,)).fetchone()
            return row is not None

    def record_inbox(
        self,
        *,
        uid: str,
        message_id: str,
        sender_email: str,
        recipient_email: str,
        verification_status: str,
        profile: str,
        subject: str,
        body: str,
        attachments: list[dict[str, Any]],
        tamper_reason: str | None,
        raw_sha256: str,
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO inbox_messages (
                    uid, message_id, sender_email, recipient_email, verification_status,
                    profile, subject, body, attachments_json, tamper_reason, raw_sha256, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    message_id,
                    sender_email,
                    recipient_email,
                    verification_status,
                    profile,
                    subject,
                    body,
                    json.dumps(attachments),
                    tamper_reason,
                    raw_sha256,
                    now_iso,
                ),
            )

    def list_inbox(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM inbox_messages ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["attachments"] = json.loads(item.pop("attachments_json", "[]"))
            items.append(item)
        return items
