"""Accounts, sessions and roles for the SafeGate EDU backend.

Users and sessions live in their own SQLite file (``var/auth.db`` by default).
Passwords are hashed with scrypt; session tokens are random and only their SHA-256 is stored.

Roles: student (chat + analyze), teacher (+ policy, aggregated stats, experiments),
admin (everything, plus full stats and user management).

First admin (no default password exists):
    .venv/bin/python -m safegate.auth create-admin --username <name>
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable

from fastapi import Depends, Header, HTTPException

from .policy import DATA_DIR

AUTH_DB_PATH = DATA_DIR / "auth.db"
ROLES = ("student", "teacher", "admin")
SESSION_TTL = timedelta(hours=8)
USERNAME_RE = re.compile(r"[A-Za-z0-9_.]{3,32}")
MIN_PASSWORD = 10
MAX_PASSWORD = 256

# Login rate limit: MAX_FAILURES failed attempts within FAILURE_WINDOW lock the username for LOCKOUT_SECONDS.
MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 600
LOCKOUT_SECONDS = 600

SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN = 2**14, 8, 1, 32

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('student', 'teacher', 'admin')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
"""


class AuthError(ValueError):
    """Invalid username, role or password supplied by an operator or admin."""


class UserExists(Exception):
    pass


# ---------- validation and password hashing ----------

def normalize_username(username: str) -> str:
    name = username.strip().lower()
    if not USERNAME_RE.fullmatch(name):
        raise AuthError("username must be 3-32 characters: letters, digits, underscore or dot")
    return name


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"password must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"password must be at most {MAX_PASSWORD} characters")


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise AuthError(f"role must be one of: {', '.join(ROLES)}")
    return role


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            dklen=SCRYPT_DKLEN)
    return "$".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
                     base64.b64encode(salt).decode(), base64.b64encode(digest).decode()])


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), n=int(n), r=int(r),
                                p=int(p), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    # Used when the username does not exist, so unknown users cost the same time as wrong passwords.
    return hash_password(secrets.token_urlsafe(16))


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


# ---------- user and session store ----------

@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    expires_at: str


class UserStore:
    def __init__(self, path: Path = AUTH_DB_PATH, now: Callable[[], datetime] = _utcnow):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self.now = now
        with self._lock:
            self._conn.executescript(SCHEMA)

    # -- users --

    def create_user(self, username: str, role: str, password: str) -> dict:
        name = normalize_username(username)
        validate_role(role)
        validate_password(password)
        created = _iso(self.now())
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users (username, password_hash, role, disabled, created_at) VALUES (?,?,?,0,?)",
                    (name, hash_password(password), role, created))
            except sqlite3.IntegrityError as exc:
                raise UserExists(name) from exc
            self._conn.commit()
        return {"username": name, "role": role, "disabled": False, "created_at": created}

    def get_user_row(self, username: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT username, role, disabled FROM users WHERE username=?",
                                     (username.strip().lower(),)).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, role, disabled, created_at FROM users ORDER BY username").fetchall()
        return [{"username": r["username"], "role": r["role"], "disabled": bool(r["disabled"]),
                 "created_at": r["created_at"]} for r in rows]

    def set_password(self, username: str, password: str) -> bool:
        name = username.strip().lower()
        validate_password(password)
        with self._lock:
            cur = self._conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                                     (hash_password(password), name))
            if cur.rowcount:
                # A password reset ends any sessions the old password established.
                self._conn.execute("UPDATE sessions SET revoked=1 WHERE username=?", (name,))
            self._conn.commit()
            return cur.rowcount > 0

    def set_disabled(self, username: str, disabled: bool) -> bool:
        name = username.strip().lower()
        with self._lock:
            cur = self._conn.execute("UPDATE users SET disabled=? WHERE username=?", (int(disabled), name))
            if cur.rowcount and disabled:
                self._conn.execute("UPDATE sessions SET revoked=1 WHERE username=?", (name,))
            self._conn.commit()
            return cur.rowcount > 0

    def authenticate(self, username: str, password: str) -> tuple[str, str] | None:
        """Return (username, role) for valid, enabled credentials; otherwise None."""
        name = username.strip().lower()
        with self._lock:
            row = self._conn.execute(
                "SELECT username, password_hash, role, disabled FROM users WHERE username=?", (name,)).fetchone()
        if row is None:
            verify_password(password, _dummy_hash())
            return None
        if not verify_password(password, row["password_hash"]) or row["disabled"]:
            return None
        return row["username"], row["role"]

    # -- sessions --

    def create_session(self, username: str) -> tuple[str, str]:
        """Return (token, expires_at). Only the SHA-256 of the token is stored."""
        token = secrets.token_urlsafe(32)
        now = self.now()
        expires = _iso(now + SESSION_TTL)
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
            self._conn.execute(
                "INSERT INTO sessions (token_hash, username, created_at, expires_at, revoked) VALUES (?,?,?,?,0)",
                (_token_hash(token), username, _iso(now), expires))
            self._conn.commit()
        return token, expires

    def session_principal(self, token: str) -> Principal | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT s.username, s.expires_at, s.revoked, u.role, u.disabled FROM sessions s "
                "JOIN users u ON u.username = s.username WHERE s.token_hash=?", (_token_hash(token),)).fetchone()
        if row is None or row["revoked"] or row["disabled"]:
            return None
        if datetime.fromisoformat(row["expires_at"]) <= self.now():
            return None
        return Principal(row["username"], row["role"], row["expires_at"])

    def revoke_session(self, token: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE sessions SET revoked=1 WHERE token_hash=?", (_token_hash(token),))
            self._conn.commit()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------- login rate limit (in memory) ----------

class LoginLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def retry_after(self, key: str) -> float:
        """Seconds left on a lockout for this username, or 0 if it may try."""
        with self._lock:
            now = self.clock()
            until = self._locked_until.get(key, 0.0)
            if until > now:
                return until - now
            self._locked_until.pop(key, None)
            return 0.0

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            window = self._failures.setdefault(key, deque())
            while window and now - window[0] > FAILURE_WINDOW_SECONDS:
                window.popleft()
            window.append(now)
            if len(window) >= MAX_FAILURES:
                self._locked_until[key] = now + LOCKOUT_SECONDS
                window.clear()

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)


limiter = LoginLimiter()

# ---------- process-wide store and FastAPI dependencies ----------

_store: UserStore | None = None
_store_lock = threading.Lock()


def get_store() -> UserStore:
    global _store
    with _store_lock:
        if _store is None:
            _store = UserStore(AUTH_DB_PATH)
        return _store


def set_store(store: UserStore | None) -> None:
    """Swap the store (tests). None makes the next get_store() open the default file again."""
    global _store
    with _store_lock:
        _store = store


def bearer_token(authorization: str | None = Header(default=None)) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
    return token


def current_principal(token: str = Depends(bearer_token)) -> Principal:
    principal = get_store().session_principal(token)
    if principal is None:
        raise HTTPException(401, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
    return principal


def require_role(*roles: str):
    """Dependency factory: 401 without a valid token, 403 if the user's role is not allowed."""
    allowed = frozenset(roles)

    def dependency(principal: Principal = Depends(current_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(403, "forbidden")
        return principal

    return dependency


# ---------- CLI ----------

def create_account(store: UserStore, username: str, role: str, password: str) -> dict:
    """Non-interactive account creation (used by the CLI after prompting, and by tests)."""
    return store.create_user(username, role, password)


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise AuthError("passwords do not match")
    return first


def _create_cli(role: str, args: argparse.Namespace) -> int:
    try:
        name = normalize_username(args.username)
        password = _read_password(args.password_stdin)
        validate_password(password)
        create_account(get_store(), name, role, password)
    except UserExists:
        print(f"error: user {args.username!r} already exists", file=sys.stderr)
        return 1
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"created {role} account {name!r}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m safegate.auth", description="SafeGate EDU account management")
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in ("create-admin", "create-user"):
        p = sub.add_parser(cmd, help="create an account (password is prompted, never a default)")
        p.add_argument("--username", required=True)
        p.add_argument("--password-stdin", action="store_true",
                       help="read the password from the first line of stdin instead of prompting")
        if cmd == "create-user":
            p.add_argument("--role", required=True, choices=["student", "teacher"])
    args = parser.parse_args(argv)
    role = "admin" if args.command == "create-admin" else args.role
    return _create_cli(role, args)


if __name__ == "__main__":
    sys.exit(main())
