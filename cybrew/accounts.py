"""Local account registry and process-scoped browser sessions."""

import hashlib
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass

from . import store

ROUNDS = 600_000
TIMEOUT = 3600


def legacy_available(root):
    if not (root / "cybrew.sqlite3").is_file():
        return False
    if not (root / "accounts.sqlite3").is_file():
        return True
    with closing(sqlite3.connect(root / "accounts.sqlite3")) as db:
        return not db.execute("SELECT 1 FROM users WHERE directory='.'").fetchone()


def authenticate(root, username, password, *, create=False, adopt=False):
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError("Use 3–32 letters (A–Z), digits, dots, underscores or hyphens.")
    if not isinstance(password, str) or not 15 <= len(password) <= 256:
        raise ValueError("Use a password of 15–256 characters.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(root / "accounts.sqlite3")) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY COLLATE NOCASE, directory TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL, rounds INTEGER NOT NULL, verifier BLOB NOT NULL)""")
        row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        salt, rounds = row[2:4] if row and not create else (secrets.token_bytes(16), ROUNDS)
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
        if create:
            if adopt and not (root / "cybrew.sqlite3").is_file():
                raise ValueError("No previous database found.")
            directory = "." if adopt else secrets.token_hex(16)
            try:
                db.execute("INSERT INTO users VALUES (?,?,?,?,?)",
                           (username, directory, salt, rounds, key))
            except sqlite3.IntegrityError:
                raise ValueError("Username or previous database already claimed.") from None
        else:
            if not row or not secrets.compare_digest(row[4], key):
                raise ValueError("Incorrect username or password.")
            username, directory = row[:2]
        return username, root if directory == "." else root / "accounts" / directory


@dataclass
class Session:
    username: str
    base: object
    expires: float


class Sessions:
    def __init__(self, root):
        self.root = root
        self.lock = threading.Lock()
        self.signins = threading.Lock()
        self.active = {}
        self.failures = []

    def start(self, mode, payload):
        with self.signins:
            now = time.monotonic()
            self.failures = [t for t in self.failures if now - t < 60]
            if mode == "guest":
                username, base = "", store.Guest()
            else:
                if len(self.failures) >= 6:
                    raise ValueError("Too many attempts. Try again in a minute.")
                try:
                    username, base = authenticate(
                        self.root, payload["username"], payload["password"], create=mode == "register"
                    )
                except ValueError:
                    self.failures.append(now)
                    raise
            token = secrets.token_urlsafe(32)
            with self.lock:
                self.active[token] = Session(username, base, time.monotonic() + TIMEOUT)
            return token

    def end(self, token):
        with self.lock:
            session = self.active.pop(token, None)
            if session and not session.username:
                session.base.close()

    def expire(self, shutdown=False):
        with self.lock:
            for token, session in list(self.active.items()):
                if shutdown or session.expires <= time.monotonic():
                    self.active.pop(token)
                    if not session.username:
                        session.base.close()

    def get(self, token, renew=True):
        with self.lock:
            session = self.active.get(token)
            now = time.monotonic()
            if not session or session.expires <= now:
                return None
            if renew:
                session.expires = now + TIMEOUT
            return session

    def bases(self):
        with self.lock:
            return set(s.base for s in self.active.values() if s.expires > time.monotonic())
