"""Offline exercises and reviewer-supplied retest records."""

from . import store
from .ingest import clean

# A case contains a policy followed by (observation, expected decision, rationale).
CASES = {
    "roles": (
        "Role permissions",
        "Only editors can publish. Editors and readers may view drafts. Guests may only read published articles.",
        [
            ("Reader · publish a draft", False, "Reading drafts does not confer publishing rights."),
            ("Guest · read a published article", True, "Published material is public."),
            ("Editor · publish a draft", True, "Publishing belongs to the editor role."),
            ("Guest · preview a draft", False, "Drafts are restricted to readers and editors."),
        ],
    ),
    "tenants": (
        "Workspace isolation",
        "An active member may read their own team’s reports. A reviewer may read a different team’s report only with an unexpired grant for that report. Suspended accounts have no access.",
        [
            ("Active Blue member · Blue report 4", True, "Active membership covers the same team."),
            ("Blue reviewer · Red report 7 · grant for Red 8", False, "The grant covers a different report."),
            ("Suspended Red member · Red report 3", False, "Suspension overrides membership."),
            ("Active Red reviewer · Blue report 5 · valid grant for Blue 5", True, "Both the report and grant match."),
        ],
    ),
    "logs": (
        "Audit log privacy",
        "Approve a log entry only if it contains an event ID and an outcome. Account aliases are optional. Exclude contact details, passwords and session tokens.",
        [
            ("Event 31 · denied · includes a session token", False, "Remove session credentials before logging."),
            ("Event 32 · approved · alias Cedar", True, "The alias is permitted and both mandatory fields are present."),
            ("Event 33 · alias Elm", False, "The outcome is missing."),
            ("Event 34 · approved · includes an email address", False, "Email addresses are contact details."),
        ],
    ),
    "release": (
        "Release approval",
        "A release needs an independent review and a passing test run for the same build. A documented emergency waiver can replace review, but never the tests.",
        [
            ("Build 9 · self-review · tests passed on 9", False, "Self-review is not independent."),
            ("Build 10 · independent review · tests passed on 9", False, "The evidence refers to another build."),
            ("Build 11 · waiver · tests passed on 11", True, "The waiver replaces review and the tested build matches."),
            ("Build 12 · waiver · tests pending", False, "A waiver cannot replace test evidence."),
        ],
    ),
}

OUTCOMES = {"fixed": "Resolved", "persists": "Open", "inconclusive": None}


def catalog(db, ws):
    completed = dict(db.execute("SELECT exercise,stamp FROM lab WHERE ws=?", (ws,)))
    return [
        {"id": key, "title": title, "policy": policy, "rows": [r[0] for r in rows],
         "completed": completed.get(key)}
        for key, (title, policy, rows) in CASES.items()
    ]


def grade(db, ws, exercise, answers):
    if not isinstance(exercise, str) or exercise not in CASES:
        raise ValueError("Choose a lab exercise.")
    rows = CASES[exercise][2]
    if (not isinstance(answers, list) or len(answers) != len(rows)
            or not all(type(v) is bool for v in answers)):
        raise ValueError("Choose Allow or Deny for every example.")
    results = [{"correct": answer == expected, "reason": reason, "expected": expected}
               for answer, (_, expected, reason) in zip(answers, rows)]
    passed = all(r["correct"] for r in results)
    if passed:
        db.execute("INSERT OR IGNORE INTO lab VALUES (?,?,?)", (ws, exercise, store.now()))
    return {"passed": passed, "correct": sum(r["correct"] for r in results), "results": results}


def retest(db, ws, fid, outcome, evidence, expected=None):
    if not isinstance(outcome, str) or outcome not in OUTCOMES:
        raise ValueError("Choose a retest outcome.")
    if not isinstance(evidence, str) or not clean(evidence) or len(evidence) > 1200:
        raise ValueError("Record 1–1,200 characters of redacted evidence.")
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT status FROM findings WHERE ws=? AND id=?", (ws, fid)).fetchone()
    if not row:
        raise ValueError("Finding not found in this workspace.")
    if expected is not None and expected != row[0]:
        raise ValueError("Status changed. Refresh before recording the retest.")
    stamp = store.now()
    status = OUTCOMES[outcome] or row[0]
    store.update(db, ws, fid, status=status, stamp=stamp)
    db.execute("INSERT INTO retests VALUES (?,?,?,?,?,?,?)",
               (ws, fid, stamp, outcome, clean(evidence, 1200), row[0], status))
    return {"id": fid, "outcome": outcome, "status": status, "time": stamp}


def compare(db, ws, batch):
    """Compare one source with its workspace history, without importing anything."""
    current = {store.fingerprint(batch.source, f): f for f in batch.findings}
    baseline = {row["id"]: dict(row) for row in db.execute(
        "SELECT id,asset,title,status,severity,location FROM findings WHERE ws=? AND source=?",
        (ws, batch.source),
    )}
    groups = {"New": [], "Repeated": [], "Not observed": [], "Outside report": []}
    for fid, item in current.items():
        old = baseline.get(fid)
        groups["Repeated" if old else "New"].append({
            "id": fid, "asset": item["asset"], "title": item["title"],
            "location": item["location"], "severity": item["severity"],
            "status": old["status"] if old else None,
        })
    for fid, row in baseline.items():
        if fid not in current:
            groups["Not observed" if row["asset"] in batch.assets else "Outside report"].append(row)
    return {"source": batch.source, "groups": groups}
