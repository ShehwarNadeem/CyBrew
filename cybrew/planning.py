"""Workspace documents with optimistic concurrency control."""

import json

from .ingest import clean

STEPS = (
    "Confirm written authorization and scope",
    "Record owners, exclusions and review window",
    "Collect approved reports and inventories",
    "Validate the evidence with the owner",
    "Score and prioritize confirmed findings",
    "Assign remediation and due dates",
    "Record independent retest evidence",
    "Review the final report and sign-off",
)


def read(db, ws, kind):
    if kind not in ("plan", "mindmap", "theme"):
        raise ValueError("Unknown document.")
    row = db.execute(
        "SELECT body,version FROM documents WHERE ws=? AND kind=?", (ws, kind)
    ).fetchone()
    if row:
        return {"body": json.loads(row[0]), "version": row[1]}
    return {"body": None, "version": 0}


def validate_nodes(nodes):
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 100:
        raise ValueError("Use 1–100 nodes per workspace.")
    parents = {}
    for n in nodes:
        if not isinstance(n, dict) or set(n) != {"id", "parent", "title", "note", "state"}:
            raise ValueError("Invalid node format.")
        if (
            not all(isinstance(v, str) for v in n.values())
            or not n["id"].isalnum()
            or len(n["id"]) > 40
            or n["id"] in parents
        ):
            raise ValueError("Invalid node ID.")
        if (
            not clean(n["title"])
            or len(n["title"]) > 90
            or len(n["note"]) > 800
            or n["state"] not in ("Planned", "Reviewing", "Verified")
        ):
            raise ValueError("Check node title, status and notes.")
        parents[n["id"]] = n["parent"]
    if parents.get("root") != "" or sum(not v for v in parents.values()) != 1:
        raise ValueError("Keep exactly one root.")
    for key in parents:
        for _ in range(10):
            if key == "root":
                break
            key = parents.get(key)
        else:
            raise ValueError("Choose a valid parent within ten levels without loops.")


def save(db, ws, kind, body, version):
    if kind == "mindmap":
        validate_nodes(body)
    elif kind == "plan":
        if not isinstance(body, dict) or set(body) != {"title", "scope", "owner", "notes", "done"}:
            raise ValueError("Expected a complete assessment plan.")
        for key, size in (("title", 120), ("scope", 2400), ("owner", 120), ("notes", 4000)):
            if not isinstance(body[key], str) or len(body[key]) > size:
                raise ValueError("Plan fields exceed their length limits.")
        if (
            not isinstance(body["done"], list)
            or len(body["done"]) != len(STEPS)
            or not all(type(x) is bool for x in body["done"])
        ):
            raise ValueError("Invalid checklist.")
    elif kind != "theme" or body not in ("system", "light", "dark"):
        raise ValueError("Unknown preference.")
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    current = read(db, ws, kind)
    if current["version"] != version:
        raise ValueError("This document changed in another tab. Refresh before saving.")
    db.execute(
        "INSERT OR REPLACE INTO documents VALUES(?,?,?,?)",
        (ws, kind, json.dumps(body), version + 1),
    )
    return {"body": body, "version": version + 1}
