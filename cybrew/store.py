"""Workspace storage shared by the two interfaces."""

import json
import os
import threading
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from . import scoring
from .ingest import LEVELS, STATUSES, clean

DEFAULT = "My workspace"
DEMO = "Atlas Lab"
SCHEMA = """
CREATE TABLE IF NOT EXISTS workspaces(name TEXT PRIMARY KEY COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS lab(
    ws TEXT, exercise TEXT, stamp TEXT, PRIMARY KEY(ws,exercise));
CREATE TABLE IF NOT EXISTS retests(
    ws TEXT, id TEXT, time TEXT, outcome TEXT, evidence TEXT, previous TEXT, status TEXT);
CREATE INDEX IF NOT EXISTS retests_ws ON retests(ws,id);
CREATE TABLE IF NOT EXISTS recent(id INTEGER PRIMARY KEY, ws TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(
    id INTEGER PRIMARY KEY, ws TEXT NOT NULL, created TEXT NOT NULL,
    format TEXT NOT NULL, content BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS assets(
    ws TEXT, name TEXT, source TEXT, detail TEXT, first_seen TEXT, last_seen TEXT,
    PRIMARY KEY(ws,name,source));
CREATE TABLE IF NOT EXISTS findings(
    ws TEXT, id TEXT, source TEXT, asset TEXT, rule TEXT, title TEXT, severity TEXT,
    location TEXT, advice TEXT, status TEXT, note TEXT, first_seen TEXT, last_seen TEXT,
    PRIMARY KEY(ws,id));
CREATE TABLE IF NOT EXISTS imports(
    ws TEXT, source TEXT, filename TEXT, time TEXT, assets INTEGER, records INTEGER, added INTEGER);
CREATE TABLE IF NOT EXISTS changes(
    ws TEXT, id TEXT, time TEXT, status TEXT);
CREATE INDEX IF NOT EXISTS changes_ws ON changes(ws,id);
CREATE INDEX IF NOT EXISTS imports_ws ON imports(ws,time);
CREATE TABLE IF NOT EXISTS ratings(
    ws TEXT, id TEXT, origin TEXT, score REAL, vector TEXT, PRIMARY KEY(ws,id,origin));
CREATE TABLE IF NOT EXISTS documents(
    ws TEXT, kind TEXT, body TEXT, version INTEGER, PRIMARY KEY(ws,kind));
CREATE TABLE IF NOT EXISTS agents(
    id TEXT PRIMARY KEY, ws TEXT, name TEXT, digest TEXT UNIQUE, last_seen TEXT, UNIQUE(ws,name));
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, ws TEXT, agent TEXT, uid TEXT, received TEXT, occurred TEXT,
    source TEXT, severity TEXT, message TEXT, acknowledged INTEGER DEFAULT 0, UNIQUE(agent,uid));
CREATE INDEX IF NOT EXISTS event_workspace ON events(ws,id);
CREATE INDEX IF NOT EXISTS event_agent ON events(agent,received);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def home():
    return Path(os.environ.get("CYBREW_HOME", Path.home() / ".cybrew")).expanduser()


def workspace_name(value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > 48
        or clean(value) != value.strip()
    ):
        raise ValueError("Use 1–48 printable characters for the workspace name.")
    return value.strip()


def archive(db, ws, fmt, content):
    db.execute("INSERT INTO reports(ws,created,format,content) VALUES (?,?,?,?)",
               (ws, now(), fmt, content))


class Guest:
    def __init__(self):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        with self.db:
            self.db.execute("INSERT INTO workspaces VALUES (?)", (DEFAULT,))

    def close(self):
        with self.lock:
            self.db.close()


@contextmanager
def connect(base=None):
    if isinstance(base, Guest):
        with base.lock, base.db:
            yield base.db
        return
    directory = base or home()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(directory / "cybrew.sqlite3", timeout=10)
    db.row_factory = sqlite3.Row
    try:
        if db.execute("PRAGMA user_version").fetchone()[0] < 4:
            db.executescript(SCHEMA)
            with db:
                db.execute("INSERT OR IGNORE INTO workspaces VALUES (?)", (DEFAULT,))
                db.execute("PRAGMA user_version=4")
        with db:
            yield db
    finally:
        db.close()


def workspace(db, name, create=False):
    name = workspace_name(name)
    row = db.execute("SELECT name FROM workspaces WHERE name=?", (name,)).fetchone()
    if row:
        return row["name"]
    if name.casefold() == DEMO.casefold():
        from .sample import seed

        db.execute("INSERT OR IGNORE INTO workspaces VALUES (?)", (DEMO,))
        if db.execute("SELECT changes()").fetchone()[0]:
            seed(db)
        return DEMO
    if not create:
        raise ValueError("Workspace not found. Create one with 'workspaces --create NAME'.")
    db.execute("INSERT INTO workspaces VALUES (?)", (name,))
    return name


def names(db):
    return [r["name"] for r in db.execute("SELECT name FROM workspaces ORDER BY name")]


def fingerprint(source, finding):
    parts = [source, finding["asset"], finding["rule"], finding["location"]]
    return sha256(json.dumps(parts).encode()).hexdigest()[:12]


def save(db, ws, batch, filename, *, sample_time=None):
    if ws == DEMO and not sample_time:
        raise ValueError("Choose a personal workspace for imports.")
    stamp = sample_time or now()
    for name, detail in batch.assets.items():
        db.execute(
            """INSERT INTO assets VALUES (?,?,?,?,?,?) ON CONFLICT(ws,name,source)
            DO UPDATE SET detail=excluded.detail,last_seen=excluded.last_seen""",
            (ws, name, batch.source, detail, stamp, stamp),
        )
    added = 0
    for item in batch.findings:
        fid = fingerprint(batch.source, item)
        if item.get("numeric") is not None:
            db.execute(
                "INSERT OR REPLACE INTO ratings VALUES(?,?,?,?,?)",
                (ws, fid, "Imported", item["numeric"], ""),
            )
        else:
            db.execute("DELETE FROM ratings WHERE ws=? AND id=? AND origin='Imported'", (ws, fid))
        result = db.execute(
            """INSERT OR IGNORE INTO findings
            VALUES (:ws,:id,:source,:asset,:rule,:title,:severity,:location,:advice,
                    'Open','',:stamp,:stamp)""",
            dict(item, ws=ws, id=fid, source=batch.source, stamp=stamp),
        )
        if result.rowcount:
            added += 1
            db.execute("INSERT INTO changes VALUES (?,?,?,'Open')", (ws, fid, stamp))
        else:
            db.execute(
                """UPDATE findings SET last_seen=?,title=?,severity=?,advice=?
                       WHERE ws=? AND id=?""",
                (stamp, item["title"], item["severity"], item["advice"], ws, fid),
            )
    log = {
        "source": batch.source,
        "filename": clean(filename),
        "time": stamp,
        "assets": len(batch.assets),
        "records": len(batch.findings),
        "added": added,
    }
    db.execute("INSERT INTO imports VALUES (?,?,?,?,?,?,?)", (ws, *log.values()))
    return log


def update(db, ws, fid, status=None, note=None, *, stamp=None):
    found = db.execute("SELECT * FROM findings WHERE ws=? AND id=?", (ws, fid)).fetchone()
    if not found:
        raise ValueError("Finding not found.")
    if status is None:
        status = found["status"]
    if status not in STATUSES:
        raise ValueError("Unknown status.")
    if note is None:
        note = found["note"]
    if not isinstance(note, str) or len(note) > 2000:
        raise ValueError("Notes must be at most 2,000 characters.")
    note = "\n".join(clean(line, 2000) for line in note.splitlines())
    db.execute("UPDATE findings SET status=?,note=? WHERE ws=? AND id=?", (status, note, ws, fid))
    if status != found["status"]:
        db.execute("INSERT INTO changes VALUES (?,?,?,?)", (ws, fid, stamp or now(), status))


def snapshot(db, ws):
    if not db.in_transaction:
        db.execute("BEGIN")
    assets = {}
    for row in db.execute("SELECT * FROM assets WHERE ws=? ORDER BY name,source", (ws,)):
        item = assets.setdefault(
            row["name"],
            {
                "name": row["name"],
                "sources": [],
                "details": [],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "active": 0,
            },
        )
        item["sources"].append(row["source"])
        if row["detail"]:
            item["details"].append(row["detail"])
        item["first_seen"] = min(item["first_seen"], row["first_seen"])
        item["last_seen"] = max(item["last_seen"], row["last_seen"])
    findings = {}
    for row in db.execute(
        "SELECT * FROM findings WHERE ws=? ORDER BY last_seen DESC,rowid DESC", (ws,)
    ):
        f = dict(row)
        del f["ws"]
        f["history"] = []
        findings[f["id"]] = f
        if f["status"] in STATUSES[:2]:
            assets[f["asset"]]["active"] += 1
    scoring.annotate(db, ws, findings)
    for row in db.execute(
        "SELECT id,time,outcome,evidence,previous,status FROM retests WHERE ws=? ORDER BY rowid",
        (ws,),
    ):
        findings[row["id"]].setdefault("retests", []).append(dict(row))
    for row in db.execute("SELECT id,time,status FROM changes WHERE ws=? ORDER BY rowid", (ws,)):
        findings[row["id"]]["history"].append([row["time"], row["status"]])
    imports = db.execute(
        """SELECT source, filename, time, assets, records, added FROM imports
                           WHERE ws=? ORDER BY time DESC,rowid DESC""",
        (ws,),
    )
    return {
        "workspace": ws,
        "demo": ws == DEMO,
        "generated": now(),
        "assets": list(assets.values()),
        "imports": [dict(r) for r in imports],
        "findings": sorted(findings.values(), key=lambda f: LEVELS.index(f["severity"])),
    }
