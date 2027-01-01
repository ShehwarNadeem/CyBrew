"""Command-line front end. Use --json before a command for structured output."""

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

from . import AUTHOR, __version__, store
from .ingest import LEVELS, LIMIT, STATUSES, parse, review_headers
from .reports import active, render, summary


def parser():
    p = argparse.ArgumentParser(
        prog="cybrew", description=f"CyBrew {__version__} · Local security workbench by {AUTHOR}"
    )
    p.add_argument("--version", action="version", version=f"CyBrew {__version__}")
    p.add_argument("-w", "--workspace", help="Workspace name (default: My workspace)")
    p.add_argument("--json", action="store_true", help="Print machine-readable results")
    sub = p.add_subparsers(dest="command")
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


def run(args):
    cmd = args.command
    if cmd == "hash":
        return checksum(args)
    with store.connect() as db:
        if cmd == "workspaces":
            if args.create is not None:
                store.workspace(db, args.create, create=True)
            return store.names(db)
        ws = store.workspace(db, store.DEMO if cmd == "demo" else args.workspace or store.DEFAULT)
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
        if args.command in (None, "gui"):
            from .server import serve

            serve(args.workspace, getattr(args, "port", 0), getattr(args, "no_browser", False))
            return 0
        result = run(args)
        if args.json:
            print(json.dumps(result))
        else:
            display(result)
        return int(args.command == "hash" and result.get("match") is False)
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"cybrew: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
