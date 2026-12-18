"""Append-only SHA-256 hash-chained MCP audit ledger.

The ledger is an evidence primitive, not a legal or regulatory conformance claim.
"""
import hashlib
import sqlite3
import uuid
from datetime import datetime, timezone


class HashChainedAuditLedger:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                ts_utc TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                verdict TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            )"""
        )
        self.conn.commit()

    def record(self, tool_name: str, payload: bytes, verdict: str) -> dict:
        ev_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        p_hash = hashlib.sha256(payload).hexdigest()
        cur = self.conn.cursor()
        cur.execute("SELECT record_hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        row = cur.fetchone()
        prev = row[0] if row else ("0" * 64)
        rec_hash = hashlib.sha256(
            f"{prev}|{ev_id}|{ts}|{tool_name}|{p_hash}|{verdict}".encode("utf-8")
        ).hexdigest()
        cur.execute(
            "INSERT INTO audit_events (event_id, ts_utc, tool_name, payload_sha256, verdict, prev_hash, record_hash) VALUES (?,?,?,?,?,?,?)",
            (ev_id, ts, tool_name, p_hash, verdict, prev, rec_hash),
        )
        self.conn.commit()
        return {"event_id": ev_id, "prev_hash": prev, "record_hash": rec_hash}
