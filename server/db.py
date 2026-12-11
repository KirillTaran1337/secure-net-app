"""Сховище облікових записів і токенів (SQLite)."""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    pwd_hash      TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    totp_secret   TEXT,
    totp_pending  TEXT,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    failed_count  INTEGER NOT NULL DEFAULT 0,
    locked_until  INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    username  TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (username, code_hash)
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    jti      TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    family   TEXT NOT NULL,
    amr      TEXT NOT NULL,
    exp      INTEGER NOT NULL,
    revoked  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS revoked_access (
    jti TEXT PRIMARY KEY,
    exp INTEGER NOT NULL
);
"""


class Database:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    # ---------- користувачі ----------
    def get_user(self, username: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM users WHERE username=?", (username,))
        return dict(rows[0]) if rows else None

    def create_user(self, username: str, pwd_hash: str, role: str = "user") -> None:
        self._q("INSERT INTO users(username,pwd_hash,role,created_at) VALUES(?,?,?,?)",
                (username, pwd_hash, role, int(time.time())))

    def list_users(self) -> list[dict[str, Any]]:
        rows = self._q("SELECT username, role, totp_secret IS NOT NULL AS mfa, failed_count, "
                       "locked_until, created_at FROM users ORDER BY username")
        return [dict(r) for r in rows]

    def set_role(self, username: str, role: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE users SET role=? WHERE username=?", (role, username))
            return cur.rowcount == 1

    def set_password(self, username: str, pwd_hash: str) -> None:
        self._q("UPDATE users SET pwd_hash=? WHERE username=?", (pwd_hash, username))

    def register_failure(self, username: str, threshold: int, lock_seconds: int) -> tuple[int, bool]:
        """Збільшує лічильник невдач. Повертає (лічильник, чи заблоковано зараз)."""
        with self._lock:
            self._conn.execute("UPDATE users SET failed_count=failed_count+1 WHERE username=?", (username,))
            cnt = self._conn.execute("SELECT failed_count FROM users WHERE username=?",
                                     (username,)).fetchone()[0]
            locked = threshold > 0 and cnt >= threshold
            if locked:
                self._conn.execute("UPDATE users SET locked_until=?, failed_count=0 WHERE username=?",
                                   (int(time.time()) + lock_seconds, username))
            return cnt, locked

    def reset_failures(self, username: str) -> None:
        self._q("UPDATE users SET failed_count=0, locked_until=0 WHERE username=?", (username,))

    # ---------- MFA ----------
    def set_totp_pending(self, username: str, secret: str | None) -> None:
        self._q("UPDATE users SET totp_pending=? WHERE username=?", (secret, username))

    def activate_totp(self, username: str, secret: str, step: int) -> None:
        self._q("UPDATE users SET totp_secret=?, totp_pending=NULL, totp_last_step=? WHERE username=?",
                (secret, step, username))

    def disable_totp(self, username: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last_step=0 "
                               "WHERE username=?", (username,))
            self._conn.execute("DELETE FROM recovery_codes WHERE username=?", (username,))

    def consume_totp_step(self, username: str, step: int) -> bool:
        """Атомарно приймає крок TOTP лише якщо він новіший за останній використаний (анти-replay)."""
        with self._lock:
            cur = self._conn.execute("UPDATE users SET totp_last_step=? WHERE username=? AND totp_last_step<?",
                                     (step, username, step))
            return cur.rowcount == 1

    def store_recovery_codes(self, username: str, hashes: list[str]) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM recovery_codes WHERE username=?", (username,))
            self._conn.executemany("INSERT INTO recovery_codes(username, code_hash) VALUES(?,?)",
                                   [(username, h) for h in hashes])

    def use_recovery_code(self, username: str, code_hash: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE recovery_codes SET used=1 WHERE username=? AND code_hash=? AND used=0",
                                     (username, code_hash))
            return cur.rowcount == 1

    # ---------- токени ----------
    def add_refresh(self, jti: str, username: str, family: str, amr: str, exp: int) -> None:
        self._q("INSERT INTO refresh_tokens(jti,username,family,amr,exp) VALUES(?,?,?,?,?)",
                (jti, username, family, amr, exp))

    def get_refresh(self, jti: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM refresh_tokens WHERE jti=?", (jti,))
        return dict(rows[0]) if rows else None

    def revoke_refresh(self, jti: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE refresh_tokens SET revoked=1 WHERE jti=? AND revoked=0", (jti,))
            return cur.rowcount == 1

    def revoke_family(self, family: str) -> None:
        self._q("UPDATE refresh_tokens SET revoked=1 WHERE family=?", (family,))

    def revoke_all_for_user(self, username: str) -> None:
        self._q("UPDATE refresh_tokens SET revoked=1 WHERE username=?", (username,))

    def revoke_access(self, jti: str, exp: int) -> None:
        self._q("INSERT OR IGNORE INTO revoked_access(jti, exp) VALUES(?,?)", (jti, exp))

    def is_access_revoked(self, jti: str) -> bool:
        return bool(self._q("SELECT 1 FROM revoked_access WHERE jti=?", (jti,)))

    def purge_expired(self) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute("DELETE FROM revoked_access WHERE exp<?", (now,))
            self._conn.execute("DELETE FROM refresh_tokens WHERE exp<?", (now,))
