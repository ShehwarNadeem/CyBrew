"""CVSS v3.1 Base. FIRST specification sections 7 and 8 and Appendix A."""

import math

from .ingest import score_level

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": False, "C": True},
    **{x: {"H": 0.56, "L": 0.22, "N": 0} for x in "CIA"},
}


def calculate(vector):
    if not isinstance(vector, str) or len(vector) > 128:
        raise ValueError("Expected a CVSS 3.1 base vector.")
    parts = vector.strip().upper().split("/")
    if len(parts) != 9 or parts[0] != "CVSS:3.1":
        raise ValueError("Supply all eight CVSS v3.1 base metrics.")
    try:
        fields = dict(p.split(":") for p in parts[1:])
        weights = {k: v[fields[k]] for k, v in WEIGHTS.items()}
    except (ValueError, KeyError) as e:
        raise ValueError("Invalid or missing base metric.") from e
    changed = weights["S"]
    if changed:
        weights["PR"] = {"N": 0.85, "L": 0.68, "H": 0.5}[fields["PR"]]
    iss = 1 - math.prod(1 - weights[k] for k in "CIA")
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    ease = 8.22 * math.prod(weights[k] for k in ("AV", "AC", "PR", "UI"))
    base = min(10, (impact + ease) * (1.08 if changed else 1)) if impact > 0 else 0
    score = math.ceil(round(base * 100000) / 10000) / 10
    canonical = "CVSS:3.1" + "".join(f"/{k}:{fields[k]}" for k in WEIGHTS)
    return {"score": score, "vector": canonical, "rating": score_level(score) if score else "None"}


def assign(db, ws, fid, vector):
    if not db.execute("SELECT 1 FROM findings WHERE ws=? AND id=?", (ws, fid)).fetchone():
        raise ValueError("Finding not found.")
    if vector == "":
        db.execute("DELETE FROM ratings WHERE ws=? AND id=? AND origin='Analyst'", (ws, fid))
        return
    result = calculate(vector)
    db.execute(
        "INSERT OR REPLACE INTO ratings VALUES(?,?,?,?,?)",
        (ws, fid, "Analyst", result["score"], result["vector"]),
    )


def annotate(db, ws, findings):
    for r in db.execute("SELECT * FROM ratings WHERE ws=? ORDER BY origin DESC", (ws,)):
        f = findings[r["id"]]
        f.setdefault("source_severity", f["severity"])
        f.update(
            cvss=f"{r['score']:.1f}",
            vector=r["vector"],
            score_origin=r["origin"],
            severity=score_level(r["score"]),
        )
