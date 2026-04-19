"""Append-only HIPAA-grade audit log with hash-chain integrity."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Optional, Tuple

__version__ = "0.1.0"
__all__ = ["AuditLog"]


class AuditLog:
    """Append-only audit log with SHA-256 hash-chain integrity.

    Schema:
      id          UUID, primary key
      ts          ISO-8601 UTC
      actor       who did it (user id, service name, etc.)
      action      what they did (read, export, send, etc.)
      entity_type what was acted on (patient, campaign, ...)
      entity_id   its id
      metadata    arbitrary JSON
      prev_hash   hash of previous row (genesis = '0'*64)
      row_hash    SHA-256 of (ts|actor|action|entity_type|entity_id|metadata|prev_hash)
    """

    def __init__(self, conn: sqlite3.Connection, *, table: str = "hipaa_audit_log") -> None:
        self.conn = conn
        self.table = table

    @staticmethod
    def migrate(conn: sqlite3.Connection, *, table: str = "hipaa_audit_log") -> None:
        conn.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS {table} (
                id           TEXT PRIMARY KEY,
                ts           TEXT NOT NULL,
                actor        TEXT NOT NULL,
                action       TEXT NOT NULL,
                entity_type  TEXT NOT NULL,
                entity_id    TEXT,
                metadata     TEXT,
                prev_hash    TEXT NOT NULL,
                row_hash     TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {table}(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_{table}_actor ON {table}(actor, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_{table}_entity ON {table}(entity_type, entity_id);
            """
        )
        conn.commit()

    @staticmethod
    def _hash_row(ts: str, actor: str, action: str, entity_type: str, entity_id: Optional[str], metadata: Optional[str], prev_hash: str) -> str:
        canonical = "|".join([ts, actor, action, entity_type, entity_id or "", metadata or "", prev_hash])
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _last_hash(self) -> str:
        row = self.conn.execute(f"SELECT row_hash FROM {self.table} ORDER BY ts DESC LIMIT 1").fetchone()
        return (row[0] if row else ("0" * 64))

    def record(
        self, *, actor: str, action: str, entity_type: str,
        entity_id: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        """Append one row. Returns the row id."""
        ts = datetime.now(timezone.utc).isoformat()
        md = json.dumps(metadata, sort_keys=True) if metadata else None
        prev = self._last_hash()
        rid = str(uuid.uuid4())
        row_hash = self._hash_row(ts, actor, action, entity_type, entity_id, md, prev)
        self.conn.execute(
            f"INSERT INTO {self.table} (id, ts, actor, action, entity_type, entity_id, metadata, prev_hash, row_hash) "
            f"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, ts, actor, action, entity_type, entity_id, md, prev, row_hash),
        )
        self.conn.commit()
        return rid

    def verify_chain(self) -> Tuple[bool, int]:
        """Re-compute every row's hash. Returns (chain_ok, last_valid_index)."""
        prev = "0" * 64
        for i, row in enumerate(self.conn.execute(
            f"SELECT ts, actor, action, entity_type, entity_id, metadata, prev_hash, row_hash FROM {self.table} ORDER BY ts ASC"
        )):
            ts, actor, action, et, eid, md, pr, expected = row
            if pr != prev:
                return False, i
            if self._hash_row(ts, actor, action, et, eid, md, pr) != expected:
                return False, i
            prev = expected
        return True, i if "i" in dir() else -1
