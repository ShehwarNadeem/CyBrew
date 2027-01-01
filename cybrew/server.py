"""Serve the bundled UI over a loopback-only, per-process session."""

import json
import os
import secrets
import sqlite3
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import unquote

from . import AUTHOR, __version__, accounts, checks, malware, planning, scoring, siem, store, vapt
from .ingest import LEVELS, LIMIT, STATUSES, parse, review_headers
from .reports import render

STATIC = {
    **{name: "image/svg+xml" for name in accounts.PRESETS},
    "profile.js": "text/javascript; charset=utf-8",
    "profile.css": "text/css; charset=utf-8",
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "studio.css": "text/css; charset=utf-8",
    "studio.js": "text/javascript; charset=utf-8",
    "manrope.woff2": "font/woff2",
    "icons.svg": "image/svg+xml",
    "mark.svg": "image/svg+xml",
    "geist-mono.woff2": "font/woff2",
    "geist.woff2": "font/woff2",
}
REPORTS = {"json": "application/json", "csv": "text/csv", "html": "text/html"}


class Server(ThreadingHTTPServer):
    def __init__(self, port=0, initial=None, base=None):
        if not 0 <= port <= 65535:
            raise ValueError("Port must be between 0 and 65535.")
        self.sessions = accounts.Sessions(base or store.home())
        self.initial = initial
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.url = f"http://{self.host}/#{self.token}"

    def service_actions(self):
        self.sessions.expire()

    def server_close(self):
        super().server_close()
        self.sessions.expire(shutdown=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "CyBrew"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(20)

    def log_message(self, *args):
        pass

    def send(self, body, mime="application/json", code=200, filename=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Host") != self.server.host:
            return self.send({"error": "Invalid host."}, code=403)
        name = "index.html" if self.path == "/" else self.path[1:]
        if name not in STATIC:
            return self.send({"error": "Not found."}, code=404)
        self.send(files("cybrew").joinpath("web").joinpath(name).read_bytes(), STATIC[name])

    def do_POST(self):
        srv = self.server
        if self.path == siem.ENDPOINT:
            return siem.receive(self)
        if (
            self.headers.get("Host") != srv.host
            or self.headers.get("Origin") != f"http://{srv.host}"
            or not secrets.compare_digest(
                self.headers.get("X-CyBrew", "").encode(), srv.token.encode()
            )
        ):
            return self.send(
                {"error": "Session unavailable. Open the link printed by CyBrew."}, code=403
            )
        try:
            length = int(self.headers.get("Content-Length", "0"))
            binary = {"/api/compare": LIMIT, "/api/import": LIMIT, "/api/check": LIMIT, "/api/malware": malware.MAX_FILE}
            if self.headers.get("Transfer-Encoding") or not 0 <= length <= binary.get(
                self.path, 512 * 1024 if self.path == "/api/document" else 256 * 1024
            ):
                return self.send({"error": "Upload exceeds the size limit."}, code=413)
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete upload.")
            payload = {} if self.path in binary else json.loads(raw or b"{}")
            if not isinstance(payload, dict):
                raise TypeError("Expected a JSON object.")
            if self.path == "/api/setup":
                return self.send({"legacy": accounts.legacy_available(srv.sessions.root)})
            if self.path == "/api/reset":
                return self.send(srv.sessions.credentials("reset", payload))
            if self.path in ("/api/login", "/api/register", "/api/guest"):
                token = srv.sessions.start(self.path[5:], payload)
                return self.send({"session": token})
            token = self.headers.get("X-Session", "")
            session = srv.sessions.get(token, renew=self.path not in ("/api/events", "/api/session"))
            if not session:
                return self.send({"error": "Session ended. Sign in again."}, code=401)
            if self.path == "/api/profile":
                return self.send(accounts.profile(srv.sessions.root, session, payload))
            if self.path in ("/api/password", "/api/recovery"):
                if not session.username:
                    raise ValueError("Sign in to manage your password.")
                return self.send(srv.sessions.credentials(self.path[5:], payload, session))
            if self.path == "/api/session":
                return self.send({"ok": True})
            if self.path == "/api/logout":
                srv.sessions.end(token)
                return self.send({"ok": True})
            with store.connect(session.base) as db:
                name = unquote(self.headers.get("X-Workspace", ""))
                if not name:
                    last = db.execute(
                        "SELECT ws FROM imports WHERE ws!=? ORDER BY rowid DESC LIMIT 1",
                        (store.DEMO,),
                    ).fetchone()
                    name = srv.initial if srv.initial in store.names(db) else None
                    recent = db.execute("SELECT ws FROM recent WHERE id=1").fetchone()
                    name = name or (recent[0] if recent else None)
                    name = name or (last[0] if last else store.DEMO)
                store.workspace(db, store.DEMO)
                ws = store.workspace(db, name)
                if self.path == "/api/compare":
                    result = vapt.compare(db, ws, parse(raw))
                elif self.path == "/api/lab":
                    result = vapt.grade(db, ws, payload["exercise"], payload["answers"])
                elif self.path == "/api/retest":
                    result = vapt.retest(db, ws, payload["id"], payload["outcome"],
                                         payload["evidence"], payload["status"])
                elif self.path == "/api/score":
                    result = scoring.calculate(payload["vector"])
                elif self.path == "/api/rate":
                    scoring.assign(db, ws, payload["id"], payload["vector"])
                    result = {"saved": True}
                elif self.path == "/api/document":
                    kind = payload["kind"]
                    result = planning.save(
                        db, "" if kind == "theme" else ws, kind, payload["body"], payload["version"]
                    )
                elif self.path == "/api/enroll":
                    result = siem.enroll(db, ws, payload["name"])
                elif self.path == "/api/revoke":
                    result = siem.revoke(db, ws, payload["agent"])
                elif self.path == "/api/events":
                    result = siem.feed(db, ws, **payload)
                elif self.path == "/api/triage":
                    result = siem.triage(db, ws, payload["id"], payload.get("promote", False))
                elif self.path == "/api/malware":
                    result = malware.inspect(raw)
                elif self.path == "/api/virustotal":
                    result = malware.lookup(payload["sha256"], payload.get("key", ""))
                elif self.path == "/api/check":
                    kind = self.headers.get("X-Check")
                    batch, details = checks.check(
                        kind, unquote(self.headers.get("X-Asset", "")), raw
                    )
                    result = {
                        "log": store.save(db, ws, batch, "Local " + kind + " review"),
                        "details": details,
                        "asset": next(iter(batch.assets)),
                        "records": batch.findings,
                    }
                elif self.path == "/api/create":
                    name = store.workspace_name(payload["name"])
                    if name.casefold() in {n.casefold() for n in store.names(db)}:
                        raise ValueError("Workspace already exists.")
                    ws = store.workspace(db, name, create=True)
                elif self.path == "/api/import":
                    filename = (
                        unquote(self.headers.get("X-Filename", "report"))
                        .replace("\\", "/")
                        .split("/")[-1]
                    )
                    result = store.save(db, ws, parse(raw), filename)
                elif self.path == "/api/headers":
                    result = store.save(
                        db, ws, review_headers(payload["asset"], payload["text"]), "Pasted headers"
                    )
                elif self.path == "/api/update":
                    if not isinstance(payload["id"], str):
                        raise ValueError("Invalid ID.")
                    store.update(db, ws, payload["id"], payload["status"], payload["note"])
                elif self.path == "/api/export":
                    fmt = payload["format"]
                    if fmt not in REPORTS:
                        raise ValueError("Invalid report format.")
                    report = render(store.snapshot(db, ws), fmt).encode()
                    if session.username:
                        store.archive(db, ws, fmt, report)
                        db.commit()
                    return self.send(report, REPORTS[fmt], filename=f"CyBrew.{fmt}")
                elif self.path == "/api/saved":
                    row = db.execute("SELECT format,content FROM reports WHERE id=?",
                                     (payload["id"],)).fetchone()
                    if not row:
                        return self.send({"error": "Report unavailable."}, code=404)
                    fmt, report = row
                    return self.send(report, REPORTS[fmt], filename=f"CyBrew.{fmt}")
                elif self.path != "/api/state":
                    return self.send({"error": "Not found."}, code=404)
                if self.path in ("/api/state", "/api/create", "/api/update"):
                    if session.username:
                        db.execute("INSERT OR REPLACE INTO recent VALUES (1, ?)", (ws,))
                    result = dict(
                        store.snapshot(db, ws),
                        workspaces=store.names(db),
                        username=session.username,
                        profile=accounts.profile(srv.sessions.root, session),
                        savedReports=[dict(r) for r in db.execute(
                            "SELECT id,ws,created,format FROM reports ORDER BY id DESC"
                        )],
                        default=store.DEFAULT,
                        sample=store.DEMO,
                        levels=LEVELS,
                        statuses=STATUSES,
                        author=AUTHOR,
                        version=__version__,
                        preferences=planning.read(db, "", "theme"),
                        plan=planning.read(db, ws, "plan"),
                        mindmap=planning.read(db, ws, "mindmap"),
                        steps=planning.STEPS,
                        exercises=vapt.catalog(db, ws),
                        vt=bool(os.environ.get("CYBREW_VT_KEY", "").strip()),
                    )
            return self.send(result)
        except (
            KeyError,
            TypeError,
            UnicodeError,
            RecursionError,
            OverflowError,
            json.JSONDecodeError,
        ):
            return self.send({"error": "Invalid request."}, code=400)
        except ValueError as exc:
            return self.send({"error": str(exc)[:200]}, code=400)
        except sqlite3.Error:
            return self.send({"error": "Database error. Check permissions or retry."}, code=500)


def serve(initial=None, port=0, no_browser=False):
    with Server(port, initial) as server:
        print(
            f"CyBrew {__version__} by {AUTHOR}\nOpen this private session link on this computer:\n{server.url}\nPress Ctrl+C to stop.",
            flush=True,
        )
        if not no_browser:
            webbrowser.open(server.url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
