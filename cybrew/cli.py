"""Command-line front end. Use --json before a command for structured output."""

import argparse
import getpass
from contextlib import closing, nullcontext
import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from . import AUTHOR, __version__, accounts, checks, malware, planning, scoring, siem, store, vapt
from .ingest import LEVELS, LIMIT, STATUSES, parse, review_headers
from .reports import active, render, summary


def parser():
    p = argparse.ArgumentParser(
        prog="cybrew", description=f"CyBrew {__version__} · Local security workbench by {AUTHOR}"
    )
    p.add_argument("--version", action="version", version=f"CyBrew {__version__}")
    p.add_argument("-w", "--workspace", help="Workspace name (default: My workspace)")
    p.add_argument("--json", action="store_true", help="Print machine-readable results")
    access = p.add_mutually_exclusive_group()
    access.add_argument("--user", help="Local account name (prompts for password)")
    access.add_argument("--guest", action="store_true", help="Temporary single-command session")
    sub = p.add_subparsers(dest="command")
    signup = sub.add_parser("signup", help="Create a local account")
    signup.add_argument("name")
    signup.add_argument("--adopt-existing", action="store_true", help="Use the pre-account database")
    passwd = sub.add_parser("passwd", help="Change a local password or manage recovery")
    passwd.add_argument("name")
    mode = passwd.add_mutually_exclusive_group()
    mode.add_argument("--reset", action="store_true", help="Use a saved recovery code")
    mode.add_argument("--recovery", action="store_true", help="Generate a one-time recovery code")
    gui = sub.add_parser("gui", help="Open the local GUI (default)")
    gui.add_argument("--no-browser", action="store_true")
    gui.add_argument("--port", type=int, default=0, help="Use a fixed local port")
    ws = sub.add_parser("workspaces", help="List or create workspaces")
    ws.add_argument("--create", metavar="NAME")
    sub.add_parser("demo", help="Prepare the fictional Atlas Lab and show its summary")
    sub.add_parser("overview", help="Show totals and active severity counts")
    imp = sub.add_parser("import", help="Import one or more saved reports atomically")
    imp.add_argument("files", nargs="+", type=Path)
    find = sub.add_parser("findings", help="List and filter findings")
    find.add_argument("--severity", type=str.title, choices=LEVELS)
    find.add_argument("--status", type=str.capitalize, choices=STATUSES + ("Active",))
    find.add_argument("--asset")
    find.add_argument("--query", default="")
    show = sub.add_parser("show", help="Inspect a finding and its history")
    show.add_argument("id")
    edit = sub.add_parser("update", help="Change a finding's status or replace its note")
    edit.add_argument("id")
    edit.add_argument("--status", type=str.capitalize, choices=STATUSES)
    edit.add_argument("--note")
    sub.add_parser("assets", help="List inventory and sources")
    sub.add_parser("history", help="List imports and deduplication counts")
    graph = sub.add_parser("map", help="Show links between assets, sources and findings")
    graph.add_argument("asset", nargs="?")
    head = sub.add_parser("headers", help="Review saved HTTPS response headers for an HTML page")
    head.add_argument("file", type=Path)
    head.add_argument("--asset", required=True)
    digest = sub.add_parser("hash", help="Calculate or verify a file checksum")
    digest.add_argument("file", type=Path)
    digest.add_argument("--algorithm", choices=["sha256", "sha512"], default="sha256")
    digest.add_argument("--expect", help="Trusted hexadecimal digest (mismatch exits 1)")
    report = sub.add_parser("report", help="Export a workspace as HTML, JSON or CSV")
    report.add_argument("-o", "--output", type=Path, required=True)
    report.add_argument("--force", action="store_true", help="Replace an existing report")
    check = sub.add_parser("scan", help="Review this computer or a local export")
    check.add_argument("kind", choices=["system", "website", "application", "network"])
    check.add_argument("file", nargs="?", type=Path)
    check.add_argument("--asset", required=True)
    mal = sub.add_parser("malware", help="Inspect file content locally")
    mal.add_argument("file", type=Path)
    mal.add_argument(
        "--virustotal", action="store_true", help="Also send the SHA-256 digest to VirusTotal"
    )
    cvss = sub.add_parser("cvss", help="Calculate CVSS v3.1 Base and optionally apply it")
    cvss.add_argument("vector", nargs="?")
    cvss.add_argument("--finding")
    cvss.add_argument("--clear", action="store_true")
    sub.add_parser("enroll", help="Issue an agent token once").add_argument("name")
    sub.add_parser("revoke", help="Revoke an agent token").add_argument("id")
    events = sub.add_parser("events", help="View SIEM events")
    events.add_argument("--severity", choices=LEVELS)
    events.add_argument("--query", default="")
    events.add_argument("--limit", type=int, default=100)
    events.add_argument("--pending", action="store_true")
    review = sub.add_parser("review", help="Acknowledge an event")
    review.add_argument("id", type=int)
    review.add_argument("--promote", action="store_true")
    agent = sub.add_parser("agent", help="Forward selected events with CYBREW_AGENT_TOKEN")
    agent.add_argument("url")
    source = agent.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", type=Path)
    source.add_argument("--system", action="store_true")
    agent.add_argument("--follow", action="store_true")
    agent.add_argument("--interval", type=int, default=30)
    agent.add_argument("--ca", type=Path)
    collector = sub.add_parser("collector", help="Run an event-only listener")
    collector.add_argument("--bind", default="127.0.0.1")
    collector.add_argument("--port", type=int, default=8877)
    collector.add_argument("--cert", type=Path)
    collector.add_argument("--key", type=Path)
    compare = sub.add_parser("compare", help="Compare a saved report with workspace findings")
    compare.add_argument("file", type=Path)
    lab = sub.add_parser("lab", help="List offline VAPT exercises or grade a decision matrix")
    lab.add_argument("exercise", nargs="?", choices=vapt.CASES)
    lab.add_argument("answers", nargs="*", help="One allow or deny decision per row")
    retest = sub.add_parser("retest", help="Record a finding retest from reviewed evidence")
    retest.add_argument("id")
    retest.add_argument("outcome", choices=vapt.OUTCOMES)
    retest.add_argument("--evidence", required=True, help="Redacted reference or observation")
    for name in ("plan", "mindmap"):
        sub.add_parser(name, help="Read the workspace document")
    return p


def checksum(args):
    digest = hashlib.new(args.algorithm)
    with args.file.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    value = digest.hexdigest()
    result = {"algorithm": args.algorithm, "digest": value}
    if args.expect is not None:
        expected = args.expect.strip().lower()
        if len(expected) != len(value) or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError(f"Expected {len(value)} hexadecimal characters.")
        result["match"] = value == expected
    return result


def read(path, limit=LIMIT):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds the size limit ({limit} bytes).")
    return data


def run(args, base):
    cmd = args.command
    if cmd == "hash":
        return checksum(args)
    if cmd == "malware":
        value = malware.inspect(read(args.file, malware.MAX_FILE))
        if args.virustotal:
            value["virustotal"] = malware.lookup(value["sha256"])
        return value
    if cmd == "cvss" and not args.finding:
        if args.clear:
            raise ValueError("Provide --finding with --clear.")
        return scoring.calculate(args.vector)
    with store.connect(base) as db:
        if cmd == "workspaces":
            if args.create is not None:
                store.workspace(db, args.create, create=True)
            return store.names(db)
        ws = store.workspace(db, store.DEMO if cmd == "demo" else args.workspace or store.DEFAULT)
        if cmd == "compare":
            return vapt.compare(db, ws, parse(read(args.file)))
        if cmd == "lab":
            if not args.answers:
                return [c for c in vapt.catalog(db, ws)
                        if not args.exercise or c["id"] == args.exercise]
            if any(a not in ("allow", "deny") for a in args.answers):
                raise ValueError("Use allow or deny for each decision.")
            return vapt.grade(db, ws, args.exercise, [a == "allow" for a in args.answers])
        if cmd == "retest":
            return vapt.retest(db, ws, args.id, args.outcome, args.evidence)
        if cmd == "cvss":
            if bool(args.vector) == args.clear:
                raise ValueError("Choose either a vector or --clear.")
            scoring.assign(db, ws, args.finding, args.vector or "")
            return next(f for f in store.snapshot(db, ws)["findings"] if f["id"] == args.finding)
        if cmd == "scan":
            if bool(args.file) == (args.kind == "system"):
                raise ValueError("Use a file only for website, application and network checks.")
            batch, details = checks.check(
                args.kind, args.asset, read(args.file) if args.file else b""
            )
            return {
                "log": store.save(
                    db, ws, batch, args.file.name if args.file else "Local system review"
                ),
                "details": details,
                "records": batch.findings,
            }
        if cmd == "enroll":
            return siem.enroll(db, ws, args.name)
        if cmd == "revoke":
            return siem.revoke(db, ws, args.id)
        if cmd == "events":
            return siem.feed(
                db,
                ws,
                query=args.query,
                level=args.severity or "",
                limit=args.limit,
                pending=args.pending,
            )
        if cmd == "review":
            return siem.triage(db, ws, args.id, args.promote)
        if cmd in ("plan", "mindmap"):
            return planning.read(db, ws, cmd)
        if cmd == "import":
            return [store.save(db, ws, parse(read(file)), file.name) for file in args.files]
        if cmd == "headers":
            batch = review_headers(args.asset, read(args.file, 65536).decode("utf-8-sig"))
            store.save(db, ws, batch, args.file.name)
            return batch.findings
        if cmd == "update":
            if args.status is None and args.note is None:
                raise ValueError("Provide --status, --note or both.")
            store.update(db, ws, args.id, args.status, args.note)
        data = store.snapshot(db, ws)
    findings = data["findings"]
    if cmd in ("overview", "demo"):
        return summary(data)
    if cmd in ("show", "update"):
        for f in findings:
            if f["id"] == args.id:
                return f
        raise ValueError("Finding not found.")
    if cmd == "assets":
        return data["assets"]
    if cmd == "history":
        return data["imports"]
    if cmd == "map":
        out = []
        for asset in data["assets"]:
            if not args.asset or asset["name"] == args.asset:
                out.append(
                    {
                        "asset": asset["name"],
                        "sources": asset["sources"],
                        "findings": [f["id"] for f in findings if f["asset"] == asset["name"]],
                    }
                )
        return out
    if cmd == "findings":
        return [
            f
            for f in findings
            if (not args.asset or f["asset"] == args.asset)
            and (not args.severity or f["severity"] == args.severity)
            and (
                not args.status
                or f["status"] == args.status
                or args.status == "Active"
                and active(f)
            )
            and args.query.casefold()
            in " ".join(
                str(f[k]) for k in ("title", "source", "asset", "rule", "id", "note", "location")
            ).casefold()
        ]
    if cmd == "report":
        output = args.output
        content = render(data, output.suffix.lower().lstrip("."))
        with output.open("w" if args.force else "x", encoding="utf-8", newline="") as stream:
            stream.write(content)
        if not isinstance(base, store.Guest):
            with store.connect(base) as db:
                store.archive(db, ws, output.suffix[1:].lower(), content.encode())
        return {"output": str(output), "workspace": ws}


def display(value):
    if isinstance(value, list):
        if not value:
            print("No matching records.")
        for item in value:
            if isinstance(item, str):
                print(item)
            elif "title" in item:
                print(
                    f"{item.get('id', ''):12}  {item['severity']:8}  {item.get('status', ''):11}  {item['asset']}  {item['title']}"
                )
            elif "findings" in item:
                print(
                    f"{', '.join(item['sources'])} -> {item['asset']} -> {', '.join(item['findings']) or 'Inventory only'}"
                )
            elif "filename" in item:
                print(
                    f"{item['time']}  {item['source']:12}  {item['filename']}  {item['assets']} assets, {item['records']} records, {item['added']} new"
                )
            else:
                print(
                    f"{item['name']}  {item['active']} active  {', '.join(item['sources'])}  {' '.join(item['details'])}"
                )
    else:
        for key, val in value.items():
            if isinstance(val, dict):
                val = "  ".join(f"{k} {n}" for k, n in val.items())
            if isinstance(val, list):
                val = "\n".join("  ".join(pair) for pair in val)
            print(f"{key.replace('_', ' ').capitalize():12} {val}")


def main(argv=None):
    if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure") and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    args = parser().parse_args(argv)
    try:
        if args.command == "passwd":
            sessions = accounts.Sessions(store.home())
            fields = {"username": args.name}
            session = None
            if args.reset:
                fields["code"] = getpass.getpass("Recovery code: ").strip()
            else:
                fields["current"] = getpass.getpass("Current password: ")
                token = sessions.start("login", dict(fields, password=fields["current"]))
                session = sessions.get(token)
                if args.recovery:
                    result = sessions.credentials("recovery", fields, session)
                    print("Save this one-time recovery code privately:", result["code"])
                    return 0
            fields["password"] = getpass.getpass("New password (8–256 characters): ")
            if getpass.getpass("Repeat password: ") != fields["password"]:
                raise ValueError("Passwords do not match.")
            sessions.credentials("reset" if args.reset else "password", fields, session)
            print("Password updated. Sign in again and generate a new recovery code.")
            return 0
        if args.command == "signup":
            password = getpass.getpass("New password (8–256 characters): ")
            if getpass.getpass("Repeat password: ") != password:
                raise ValueError("Passwords do not match.")
            accounts.authenticate(store.home(), args.name, password, create=True,
                                  adopt=args.adopt_existing)
            print("Account created. Sign in with --user " + args.name)
            return 0
        if args.command == "agent":
            siem.agent(args.url, args.file, args.follow, args.interval, args.ca)
            return 0
        if args.command in (None, "gui"):
            from .server import serve

            serve(args.workspace, getattr(args, "port", 0), getattr(args, "no_browser", False))
            return 0
        if not args.user and not args.guest and sys.stdin.isatty():
            args.user = input("Username (leave blank for guest): ").strip()
            args.guest = not args.user
        if args.guest:
            context = closing(store.Guest())
        elif args.user:
            _, base = accounts.authenticate(store.home(), args.user, getpass.getpass())
            context = nullcontext(base)
        else:
            raise ValueError("Choose --user NAME or --guest before the command.")
        with context as base:
            if args.command == "collector":
                siem.collector(args.bind, args.port, args.cert, args.key, base)
                return 0
            result = run(args, base)
        if args.json or args.command in ("compare", "lab", "retest", "scan", "events", "plan", "mindmap", "malware"):
            print(json.dumps(result, indent=None if args.json else 2))
        else:
            display(result)
        return int(args.command == "hash" and result.get("match") is False)
    except (EOFError, ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"cybrew: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
