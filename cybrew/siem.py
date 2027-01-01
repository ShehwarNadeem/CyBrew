"""Small event collector and local agent. Enrollment is explicit and workspace-scoped."""

import hashlib
import http.client
import json
import os
import platform
import re
import secrets
import sqlite3
import ssl
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import store
from .ingest import LEVELS, Batch, clean

MAX_BODY = 256 * 1024
MAX_EVENTS = 5000
ENDPOINT = "/v1/events"


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def enroll(db, ws, name):
    if ws == store.DEMO:
        raise ValueError("Choose a personal workspace for agent events.")
    name = store.workspace_name(name)
    token = secrets.token_urlsafe(32)
    agent = secrets.token_hex(8)
    try:
        db.execute("INSERT INTO agents VALUES(?,?,?,?,NULL)", (agent, ws, name, digest(token)))
    except sqlite3.IntegrityError as e:
        raise ValueError("This agent name is already in use.") from e
    return {"id": agent, "name": name, "token": token}


def revoke(db, ws, agent):
    if not db.execute(
        "UPDATE agents SET digest=NULL WHERE ws=? AND id=? AND digest IS NOT NULL", (ws, agent)
    ).rowcount:
        raise ValueError("Agent is not active.")
    return {"revoked": True}


def normalize(record):
    if not isinstance(record, dict) or not isinstance(record.get("message"), str):
        raise TypeError("Expected an event object with a message.")
    msg = clean(record.get("message"), 1000)
    origin = clean(record.get("source", "Agent"), 80)
    severity = clean(record.get("severity", "Info")).title()
    if not msg or not origin or severity not in LEVELS:
        raise ValueError("Provide a message, source and valid severity.")
    stamp = record.get("time")
    if stamp:
        if not isinstance(stamp, str) or len(stamp) > 40:
            raise ValueError("Invalid event time.")
        stamp = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", stamp.replace("Z", "+00:00"))
        stamp = re.sub(r"\.(\d+)(?=[+-])", lambda m: "." + m[1][:6].ljust(6, "0"), stamp)
        instant = datetime.fromisoformat(stamp)
        if instant.tzinfo is None:
            raise ValueError("Event time requires a time zone.")
        stamp = instant.astimezone(timezone.utc).isoformat(timespec="seconds")
    uid = clean(record.get("id"), 128) or digest(json.dumps([stamp, origin, severity, msg]))
    return (uid, stamp, origin, severity, msg)


def ingest(db, token, events):
    if not isinstance(events, list) or not 1 <= len(events) <= 100:
        raise ValueError("Send 1 to 100 events per request.")
    db.execute("BEGIN IMMEDIATE")
    agent = db.execute("SELECT * FROM agents WHERE digest=?", (digest(token),)).fetchone()
    if not agent:
        raise PermissionError()
    ws = agent["ws"]
    stamp = store.now()
    normalized = [normalize(e) for e in events]
    count = 0
    for uid, occurred, source, severity, msg in normalized:
        count += db.execute(
            """INSERT OR IGNORE INTO events(ws,agent,uid,received,occurred,source,severity,message)
          VALUES(?,?,?,?,?,?,?,?)""",
            (ws, agent["id"], uid, stamp, occurred or stamp, source, severity, msg),
        ).rowcount
    db.execute("UPDATE agents SET last_seen=? WHERE id=?", (stamp, agent["id"]))
    db.execute(
        """DELETE FROM events WHERE ws=? AND id <= (SELECT id FROM events
        WHERE ws=? ORDER BY id DESC LIMIT 1 OFFSET ?)""",
        (ws, ws, MAX_EVENTS),
    )
    return {"accepted": count, "duplicates": len(events) - count}


def feed(db, ws, query="", level="", agent="", pending=False, limit=100, before=0):
    if not all(isinstance(x, str) for x in (query, level, agent)) or len(query) > 120:
        raise ValueError("Invalid event filters.")
    if not isinstance(limit, int) or not 1 <= limit <= MAX_EVENTS or not isinstance(before, int):
        raise ValueError("Invalid event range.")
    agents = [
        dict(r)
        for r in db.execute(
            """SELECT id,name,last_seen,digest IS NULL AS revoked
        FROM agents WHERE ws=? ORDER BY name""",
            (ws,),
        )
    ]
    counts = dict(
        db.execute("SELECT severity,count(*) FROM events WHERE ws=? GROUP BY severity", (ws,))
    )
    unreviewed = db.execute(
        """SELECT count(*) FROM events WHERE ws=? AND acknowledged=0
      AND severity IN ('High','Critical')""",
        (ws,),
    ).fetchone()[0]
    bursts = [
        dict(row)
        for row in db.execute(
            """SELECT a.name,e.source,e.agent,count(*) AS n
        FROM events e JOIN agents a ON a.id=e.agent
        WHERE e.ws=? AND e.severity IN ('High','Critical') AND e.acknowledged=0
        AND datetime(e.received)>=datetime('now','-10 minutes')
        GROUP BY e.agent,e.source HAVING count(*)>=3 ORDER BY n DESC LIMIT 10""",
            (ws,),
        )
    ]
    rows = db.execute(
        """SELECT e.id,a.name,e.agent,e.occurred,e.received,e.source,e.severity,e.message,e.acknowledged
        FROM events e JOIN agents a ON a.id=e.agent WHERE e.ws=?
        AND (?='' OR e.severity=?) AND (?='' OR e.agent=?) AND (?=0 OR e.acknowledged=0)
        AND instr(lower(e.message||' '||e.source||' '||a.name),lower(?))
        AND (?=0 OR e.id<?) ORDER BY e.id DESC LIMIT ?""",
        (ws, level, level, agent, agent, int(bool(pending)), query, before, before, limit + 1),
    )
    items = [dict(r) for r in rows]
    return {
        "agents": agents,
        "counts": counts,
        "alerts": unreviewed,
        "bursts": bursts,
        "total": sum(counts.values()),
        "events": items[:limit],
        "more": len(items) > limit,
    }


def triage(db, ws, event_id, promote=False):
    event = db.execute(
        """SELECT e.*,a.name FROM events e JOIN agents a ON e.agent=a.id
        WHERE e.ws=? AND e.id=?""",
        (ws, event_id),
    ).fetchone()
    if not event:
        raise ValueError("Event not found.")
    if promote:
        batch = Batch("SIEM")
        batch.add(
            event["name"],
            event["agent"] + "/" + event["uid"],
            event["message"],
            event["severity"],
            event["source"],
            "Validate the original log and document your response.",
        )
        store.save(db, ws, batch, "Agent event")
    db.execute("UPDATE events SET acknowledged=1 WHERE ws=? AND id=?", (ws, event_id))
    return {"reviewed": True}


def receive(handler):
    def reply(code, value):
        raw = json.dumps(value).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(raw)

    if handler.path != ENDPOINT:
        return reply(404, {"error": "Unknown endpoint."})
    auth = handler.headers.get("Authorization", "")
    if handler.headers.get("Origin") or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", auth):
        return reply(401, {"error": "An agent token is required."})
    try:
        length = int(handler.headers.get("Content-Length", "0"))
        if not 1 <= length <= MAX_BODY or handler.headers.get("Transfer-Encoding"):
            return reply(413, {"error": "Check request length."})
        payload = json.loads(handler.rfile.read(length))
        srv = handler.server
        bases = srv.sessions.bases() if hasattr(srv, "sessions") else [srv.base]
        for base in bases:
            with store.connect(base) as db:
                if db.execute("SELECT 1 FROM agents WHERE digest=?", (digest(auth[7:]),)).fetchone():
                    response = ingest(db, auth[7:], payload["events"])
                    break
        else:
            raise PermissionError()
        return reply(200, response)
    except PermissionError:
        return reply(401, {"error": "Unknown or revoked token."})
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return reply(400, {"error": "Invalid event batch."})
    except sqlite3.Error:
        return reply(503, {"error": "Storage busy."})


class Receiver(BaseHTTPRequestHandler):
    timeout = 15
    do_POST = receive

    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, ConnectionError):
            # Clients may decline the server certificate before sending HTTP.
            return

    def log_message(self, *args):
        pass


def collector(bind, port, cert, key, base):
    if not 1 <= port <= 65535 or bool(cert) != bool(key):
        raise ValueError("Select a valid port and provide both certificate and key for TLS.")
    if bind != "127.0.0.1" and not cert:
        raise ValueError("Remote agents require a TLS certificate and private key.")
    with ThreadingHTTPServer((bind, port), Receiver) as srv:
        srv.base = base
        if cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key, password="")
            srv.socket = ctx.wrap_socket(
                srv.socket, server_side=True, do_handshake_on_connect=False
            )
        print(f"CyBrew collector listening on {bind}:{port}{ENDPOINT}", flush=True)
        srv.serve_forever()


def send(url, events, token, cafile=None):
    dest = urlsplit(url)
    if (
        not dest.hostname
        or dest.path not in ("", "/", ENDPOINT)
        or dest.username
        or dest.query
        or dest.fragment
    ):
        raise ValueError("Supply the collector origin or its /v1/events URL.")
    if dest.scheme == "https":
        conn = http.client.HTTPSConnection(
            dest.hostname, dest.port, timeout=15, context=ssl.create_default_context(cafile=cafile)
        )
    elif dest.scheme == "http" and dest.hostname == "127.0.0.1":
        conn = http.client.HTTPConnection(dest.hostname, dest.port, timeout=15)
    else:
        raise ValueError("Only loopback HTTP or verified HTTPS is allowed.")
    body = json.dumps({"events": events}, ensure_ascii=False).encode()
    if len(body) > MAX_BODY:
        raise ValueError("Batch exceeds 256 KiB.")
    try:
        conn.request(
            "POST",
            ENDPOINT,
            body,
            {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"Collector returned HTTP {response.status}.")
        return json.loads(response.read(2048))
    except (http.client.HTTPException, UnicodeError) as e:
        raise ValueError("Invalid collector response.") from e
    finally:
        conn.close()


def output(args):
    p = subprocess.run(
        args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12, check=False
    )
    if p.returncode:
        raise ValueError("Cannot read this event stream. Check local permissions.")
    return p.stdout.decode("utf-8-sig", errors="replace")


def system_events():
    """Read a bounded local window. No arbitrary commands or remote queries."""
    system = platform.system()
    if system == "Windows":
        events = []
        for log in ["System", "Microsoft-Windows-Windows Defender/Operational"]:
            try:
                xml = output(
                    ["wevtutil.exe", "qe", log, "/c:30", "/rd:true", "/f:xml", "/e:Events"]
                )
                root = ET.fromstring(xml)
            except (ET.ParseError, OSError, ValueError):
                continue
            for node in root.findall(".//{*}System"):
                eid = node.findtext("{*}EventID")
                record = node.findtext("{*}EventRecordID")
                source = node.find("{*}Provider").get("Name")
                when = node.find("{*}TimeCreated").get("SystemTime")
                level = {"1": "Critical", "2": "High", "3": "Medium"}.get(
                    node.findtext("{*}Level"), "Info"
                )
                title = f"{source} · Event {eid}"
                if log != "System" and eid in ("1116", "1117"):
                    level = "High"
                    title = (
                        "Defender threat detection"
                        if eid == "1116"
                        else "Defender remediation action"
                    )
                events.append(
                    {
                        "id": digest(f"{log}/{record}/{when}"),
                        "time": when,
                        "message": title,
                        "source": log,
                        "severity": level,
                    }
                )
        return events
    if system == "Linux":
        events = []
        for line in output(["journalctl", "--no-pager", "-n", "50", "-o", "json"]).splitlines():
            e = json.loads(line)
            stamp = datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
            level = int(e.get("PRIORITY", 6))
            events.append(
                {
                    "time": stamp.isoformat(),
                    "id": digest(e["__CURSOR"]),
                    "source": e.get("SYSLOG_IDENTIFIER") or "journal",
                    "severity": "Critical"
                    if level < 3
                    else "High"
                    if level == 3
                    else "Medium"
                    if level == 4
                    else "Info",
                    "message": str(e.get("MESSAGE") or "System event")[:800],
                }
            )
        return events
    if system == "Darwin":
        raw = output(
            [
                "/usr/bin/log",
                "show",
                "--last",
                "1m",
                "--style",
                "ndjson",
                "--predicate",
                'messageType == "error" OR messageType == "fault"',
            ]
        )
        events = []
        for line in raw.splitlines()[-50:]:
            e = json.loads(line)
            if e.get("eventMessage"):
                events.append(
                    {
                        "id": digest(line),
                        "source": "macOS unified log",
                        "severity": "High",
                        "message": e["eventMessage"][:800],
                        "time": e["timestamp"],
                    }
                )
        return events
    raise ValueError("Select a JSONL log on this operating system.")


def agent(url, file, follow, interval, cafile):
    token = os.environ.get("CYBREW_AGENT_TOKEN", "").strip()
    if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", token):
        raise ValueError("Set CYBREW_AGENT_TOKEN to an enrolled agent token.")
    if interval < 5:
        raise ValueError("Use an interval of at least 5 seconds.")
    pos = 0
    identity = None
    while True:
        if file:
            with file.open("rb") as stream:
                stat = os.fstat(stream.fileno())
                if identity != stat.st_ino or pos > stat.st_size:
                    pos = 0
                identity = stat.st_ino
                stream.seek(pos)
                events = []
                while len(events) < 25:
                    line = stream.readline(8193)
                    if len(line) > 8192:
                        raise ValueError("Event lines must not exceed 8192 bytes.")
                    if not line or (follow and not line.endswith(b"\n")):
                        break
                    if line.strip():
                        record = json.loads(line)
                        try:
                            uid, stamp, source, severity, msg = normalize(record)
                        except (TypeError, OverflowError) as e:
                            raise ValueError("Invalid event record.") from e
                        events.append(
                            {
                                "id": uid,
                                "time": stamp,
                                "source": source,
                                "severity": severity,
                                "message": msg,
                            }
                        )
                    pos = stream.tell()
        else:
            events = system_events()
        for start in range(0, len(events), 25):
            result = send(url, events[start : start + 25], token, cafile)
            print(f"{result['accepted']} accepted, {result['duplicates']} duplicates", flush=True)
        if file and len(events) == 25:
            continue
        if not follow:
            if not events and not pos:
                print("No readable events in the selected stream.")
            return
        time.sleep(interval)
