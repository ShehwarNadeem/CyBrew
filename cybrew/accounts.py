"""Local account registry and process-scoped browser sessions."""

import base64
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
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


def check_password(password):
    if not isinstance(password, str) or not 8 <= len(password) <= 256:
        raise ValueError("Use a password of 8–256 characters.")


def authenticate(root, username, password, *, create=False, adopt=False, browser=False):
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError("Use 3–32 letters (A–Z), digits, dots, underscores or hyphens.")
    check_password(password)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(root / "accounts.sqlite3")) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY COLLATE NOCASE, directory TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL, rounds INTEGER NOT NULL, verifier BLOB NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS profiles(
            username TEXT PRIMARY KEY COLLATE NOCASE, body TEXT, recovery BLOB)""")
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
        base = root if directory == "." else root / "accounts" / directory
        return (username, base, salt) if browser else (username, base)


PRESETS = tuple(f"avatar{i}.svg" for i in range(1, 9))
PHOTO_PREFIX = "data:image/png;base64,"


def validate_profile(fields):
    result = {}
    for field, limit in (("name", 80), ("email", 254), ("role", 80), ("organization", 100)):
        value = fields[field]
        if not isinstance(value, str) or len(value) > limit or not value.strip().isprintable():
            raise ValueError("Check profile field lengths and characters.")
        result[field] = value.strip()
    if result["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", result["email"]):
        raise ValueError("Enter a valid email address.")
    image = fields["avatar"]
    if image not in ("", *PRESETS):
        if not isinstance(image, str) or not image.startswith(PHOTO_PREFIX) or len(image) > 225000:
            raise ValueError("Choose a preset or upload a photo.")
        try:
            raw = base64.b64decode(image[len(PHOTO_PREFIX):], validate=True)
        except ValueError:
            raise ValueError("Invalid photo.") from None
        if (not raw.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (192).to_bytes(4, "big") * 2)
                or not raw.endswith(b"IEND\xae\x42\x60\x82")):
            raise ValueError("Expected a square profile thumbnail.")
    return dict(result, avatar=image)


def profile(root, session, fields=None):
    if not session.username:
        if fields is None:
            return {}
        raise ValueError("Sign in to edit a profile.")
    with closing(sqlite3.connect(root / "accounts.sqlite3")) as db, db:
        if fields is not None:
            body = json.dumps(validate_profile(fields))
            db.execute("""INSERT INTO profiles(username,body) VALUES (?,?)
                ON CONFLICT(username) DO UPDATE SET body=excluded.body""", (session.username, body))
        row = db.execute("SELECT body,recovery IS NOT NULL FROM profiles WHERE username=?",
                         (session.username,)).fetchone()
        result = json.loads(row[0]) if row and row[0] else {}
        result["hasCode"] = bool(row and row[1])
        return result


@dataclass
class Session:
    username: str
    base: object
    expires: float
    salt: bytes = b""


class Sessions:
    def __init__(self, root):
        self.root = root
        self.lock = threading.Lock()
        self.signins = threading.Lock()
        self.active = {}
        self.failures = []

    @contextmanager
    def attempt(self):
        with self.signins:
            now = time.monotonic()
            self.failures = [t for t in self.failures if now - t < 60]
            if len(self.failures) >= 6:
                raise ValueError("Too many attempts. Try again in a minute.")
            try:
                yield
            except ValueError:
                self.failures.append(now)
                raise

    def start(self, mode, payload):
        if mode == "guest":
            username, base, salt = "", store.Guest(), b""
        else:
            with self.attempt():
                username, base, salt = authenticate(
                    self.root, payload["username"], payload["password"],
                    create=mode == "register", browser=True
                )
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.active[token] = Session(username, base, time.monotonic() + TIMEOUT, salt)
        return token

    def credentials(self, action, payload, session=None):
        username = payload["username"] if action == "reset" else session.username
        if not isinstance(username, str) or not username:
            raise ValueError("Enter a username.")
        if action != "recovery":
            check_password(payload["password"])
        path = self.root / "accounts.sqlite3"
        if action == "reset" and not path.is_file():
            raise ValueError("Invalid username or recovery code.")
        with self.attempt(), closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if action == "reset":
                error = "Invalid username or recovery code."
                code = payload["code"]
                if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", code):
                    raise ValueError(error)
                if not db.execute("SELECT 1 FROM sqlite_master WHERE name='profiles'").fetchone():
                    raise ValueError(error)
                row = db.execute("SELECT recovery FROM profiles WHERE username=?", (username,)).fetchone()
                digest = hashlib.sha256(code.encode()).digest()
                if not row or not row[0] or not secrets.compare_digest(row[0], digest):
                    raise ValueError(error)
            else:
                current = payload["current"]
                check_password(current)
                row = db.execute("SELECT salt,rounds,verifier FROM users WHERE username=?",
                                 (username,)).fetchone()
                if not row or row[0] != session.salt or not secrets.compare_digest(
                    row[2], hashlib.pbkdf2_hmac("sha256", current.encode(), row[0], row[1])
                ):
                    raise ValueError("Incorrect current password.")
            if action == "recovery":
                code = secrets.token_urlsafe(24)
                db.execute("""INSERT INTO profiles(username,recovery) VALUES (?,?)
                    ON CONFLICT(username) DO UPDATE SET recovery=excluded.recovery""",
                    (username, hashlib.sha256(code.encode()).digest()))
                return {"code": code}
            salt = secrets.token_bytes(16)
            key = hashlib.pbkdf2_hmac("sha256", payload["password"].encode(), salt, ROUNDS)
            db.execute("UPDATE users SET salt=?,rounds=?,verifier=? WHERE username=?",
                       (salt, ROUNDS, key, username))
            db.execute("UPDATE profiles SET recovery=NULL WHERE username=?", (username,))
        return {"ok": True}

    def valid(self, session):
        if not session.username:
            return True
        with closing(sqlite3.connect(self.root / "accounts.sqlite3")) as db:
            row = db.execute("SELECT salt FROM users WHERE username=?", (session.username,)).fetchone()
            return bool(row and row[0] == session.salt)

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
            if not session or session.expires <= now or not self.valid(session):
                return None
            if renew:
                session.expires = now + TIMEOUT
            return session

    def bases(self):
        with self.lock:
            return set(s.base for s in self.active.values() if s.expires > time.monotonic() and self.valid(s))
