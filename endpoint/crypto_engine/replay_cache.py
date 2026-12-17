"""Durable SQLite replay cache preventing duplicate envelope replay (PQC-04, S10)."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from crypto_engine.errors import ReplayError


class ReplayCache:
    """Tracks authenticated envelope IDs atomically per recipient."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS replay_records (
                    message_id TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    sender_email TEXT NOT NULL,
                    envelope_sha256 TEXT NOT NULL,
                    seen_at TEXT NOT NULL,
                    PRIMARY KEY (message_id, recipient_email)
                )
                """
            )

    def has_seen(self, *, message_id: str, recipient_email: str) -> bool:
        norm_rx = recipient_email.strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM replay_records WHERE message_id = ? AND recipient_email = ?",
                (message_id, norm_rx),
            ).fetchone()
            return row is not None

    def check_and_record(
        self,
        *,
        message_id: str,
        sender_email: str,
        recipient_email: str,
        envelope_sha256: str,
    ) -> None:
        """Fail closed if (message_id, recipient_email) was already processed."""
        norm_rx = recipient_email.strip().lower()
        norm_tx = sender_email.strip().lower()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO replay_records (
                        message_id, recipient_email, sender_email, envelope_sha256, seen_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (message_id, norm_rx, norm_tx, envelope_sha256, now_iso),
                )
            except sqlite3.IntegrityError as exc:
                raise ReplayError(
                    f"Replay detected for message_id={message_id} recipient={norm_rx}"
                ) from exc
