from __future__ import annotations

import asyncio
import sqlite3
import threading
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Protocol, runtime_checkable


@runtime_checkable
class TokenStore(Protocol):
    """
    Shared storage for sessions, one-time tokens and OAuth state.

    Replace InMemoryTokenStore with a Redis or DB-backed implementation
    for multi-process / persistent deployments.
    """

    async def save(self, token_hash: str, user_id: str, expires_at: datetime) -> None: ...
    async def get(self, token_hash: str) -> Optional[Dict[str, Any]]: ...
    async def delete(self, token_hash: str) -> None: ...
    async def consume(self, token_hash: str) -> Optional[Dict[str, Any]]:
        """Atomically return and delete an unexpired entry (across all workers)."""
        ...
    async def revoke_all_for_user(self, user_id: str) -> None: ...


class InMemoryTokenStore:
    """
    Thread-safe, single-process store for all auth state.

    NOTE: tokens are lost on process restart.
    """

    def __init__(self) -> None:
        self._store: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    async def save(self, token_hash: str, user_id: str, expires_at: datetime) -> None:
        with self._lock:
            self._store[token_hash] = {
                "user_id": str(user_id),
                "expires_at": expires_at,
                "revoked": False,
            }

    async def get(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._store.get(token_hash)
            if not entry:
                return None
            if entry["revoked"]:
                return None
            now = datetime.now(timezone.utc)
            exp = entry["expires_at"]
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if now >= exp:
                del self._store[token_hash]
                return None
            return dict(entry)

    async def delete(self, token_hash: str) -> None:
        with self._lock:
            self._store.pop(token_hash, None)

    async def consume(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._store.pop(token_hash, None)
            if not entry or entry["revoked"]:
                return None
            exp = entry["expires_at"]
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            return dict(entry) if exp > datetime.now(timezone.utc) else None

    async def revoke_all_for_user(self, user_id: str) -> None:
        with self._lock:
            keys = [k for k, v in self._store.items() if v["user_id"] == str(user_id)]
            for key in keys:
                del self._store[key]


class SQLiteTokenStore:
    """Persistent store shared by workers on one host using the same DB path.

    For multiple hosts, implement TokenStore using a shared database or Redis.
    SQLite operations run in a thread; consume uses a database transaction.
    """

    def __init__(self, path: str) -> None:
        if path == ":memory:":
            raise ValueError("SQLiteTokenStore requires a persistent file path")
        self.path = str(Path(path).resolve())
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS auth_tokens ("
                       "key TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires REAL NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS auth_tokens_user ON auth_tokens(user_id)")

    def _connect(self):
        from contextlib import closing
        return closing(sqlite3.connect(self.path, timeout=30, isolation_level=None))

    async def save(self, token_hash: str, user_id: str, expires_at: datetime) -> None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        def operation():
            with self._connect() as db:
                db.execute("DELETE FROM auth_tokens WHERE expires <= ?",
                           (datetime.now(timezone.utc).timestamp(),))
                db.execute("INSERT OR REPLACE INTO auth_tokens VALUES (?, ?, ?)",
                           (token_hash, str(user_id), expires_at.timestamp()))
        await asyncio.to_thread(operation)

    def _read(self, token_hash: str, consume: bool) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            if consume:
                db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT user_id, expires FROM auth_tokens WHERE key = ?",
                                 (token_hash,)).fetchone()
                if consume:
                    db.execute("DELETE FROM auth_tokens WHERE key = ?", (token_hash,))
                    db.execute("COMMIT")
            except Exception:
                if consume:
                    db.execute("ROLLBACK")
                raise
        if row is None or row[1] <= datetime.now(timezone.utc).timestamp():
            return None
        return {"user_id": row[0], "expires_at": datetime.fromtimestamp(row[1], timezone.utc)}

    async def get(self, token_hash: str) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(self._read, token_hash, False)

    async def consume(self, token_hash: str) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(self._read, token_hash, True)

    async def _delete(self, column: str, value: str) -> None:
        def operation():
            with self._connect() as db:
                db.execute(f"DELETE FROM auth_tokens WHERE {column} = ?", (value,))
        await asyncio.to_thread(operation)

    async def delete(self, token_hash: str) -> None:
        await self._delete("key", token_hash)

    async def revoke_all_for_user(self, user_id: str) -> None:
        await self._delete("user_id", str(user_id))
