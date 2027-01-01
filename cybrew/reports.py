"""Portable exports from one workspace snapshot."""

import csv
import io
import json
from html import escape

from . import AUTHOR, __version__
from .ingest import LEVELS, STATUSES


def active(item):
    return item["status"] in STATUSES[:2]


def summary(data):
    findings = data["findings"]
    return {
        "workspace": data["workspace"],
        "assets": len(data["assets"]),
        "findings": len(findings),
        "active": sum(map(active, findings)),
        "severity": {s: sum(active(f) and f["severity"] == s for f in findings) for s in LEVELS},
        "status": {s: sum(f["status"] == s for f in findings) for s in STATUSES},
    }


def cell(value):
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def render(data, fmt):
    if fmt == "json":
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    if fmt == "csv":
        out = io.StringIO(newline="")
        writer = csv.writer(out, quoting=csv.QUOTE_ALL)
        fields = [
            "id",
            "severity",
            "cvss",
            "score_origin",
            "vector",
            "status",
            "title",
            "source",
            "asset",
            "rule",
            "location",
            "advice",
            "note",
            "first_seen",
            "last_seen",
        ]
        writer.writerow(["workspace", *fields])
        for f in data["findings"]:
            writer.writerow([cell(data["workspace"]), *[cell(f.get(key, "")) for key in fields]])
        return out.getvalue()
    if fmt != "html":
        raise ValueError("Choose .html, .csv or .json for the report.")
    s = summary(data)
    title = escape(data["workspace"]) + (" · Fictional demo" if data["demo"] else "")
    parts = [
        f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CyBrew • {title}</title>
<style>
body{{font:15px/1.55 system-ui,sans-serif;color:#162233;margin:4% auto;max-width:940px;padding:0 5%;overflow-wrap:anywhere}}
header{{border-top:5px solid #008769;padding:20px 0}}h1,h2,h3,p{{margin:.4em 0}}
article,li{{break-inside:avoid;border-top:1px solid #d8e0ea;padding:14px 0}}
strong{{color:#006b60}}small{{font:13px monospace;color:#42516a}}ul{{list-style:none;padding:0}}p{{white-space:pre-line}}
.Critical,.High{{color:#b42b47}}h2{{margin-top:32px;break-after:avoid}}@page{{margin:18mm}}
</style><header><strong>CyBrew / Security report</strong><h1>{title}</h1>
<small>Generated {data["generated"]} · Internal review</small></header>
<h2>{s["assets"]} assets · {s["findings"]} findings</h2>
<p>{" · ".join(f"{n} {k.lower()}" for k, n in s["status"].items())}</p>
<p><strong>Active by severity</strong> &nbsp; {" · ".join(f"{n} {k.lower()}" for k, n in s["severity"].items())}</p>
<h2>Findings and remediation</h2>"""
    ]
    for row in data["findings"]:
        f = {k: escape(v) for k, v in row.items() if isinstance(v, str)}
        parts.append(f"""<article><strong class="{f["severity"]}">{f["severity"]}</strong> · {f["status"]} · {f["source"]}
<h3>{f["title"]}</h3><p>{f["asset"]} {f["location"]}</p>
<small>{f["rule"]} · #{f["id"]} · Last seen {f["last_seen"][:10]}</small>
<p>{f["advice"] or "See the source report for guidance."}</p>""")
        if f.get("cvss"):
            parts.append(
                f"<p>{'CVSS 3.1' if f['vector'] else 'Source score'} {f['cvss']} · {f['score_origin']} {f['vector']}</p>"
            )
        if f["note"]:
            parts.append(f"<p><strong>Analyst note</strong> {f['note']}</p>")
        for entry in row.get("retests", []):
            r = {k: escape(v) for k, v in entry.items()}
            parts.append(
                f"<p><strong>Retest · {r['outcome']}</strong> · {r['time']} · "
                f"{r['previous']} → {r['status']}<br>{r['evidence']}</p>"
            )
        parts.append("</article>")
    parts.append("<h2>Asset inventory</h2><ul>")
    for item in data["assets"]:
        parts.append(f"""<li><b>{escape(item["name"])}</b> · {escape(", ".join(item["sources"]))}
 · {item["active"]} active<p>{escape(" · ".join(item["details"]))}</p></li>""")
    parts.append(f"""</ul><footer>CyBrew v{__version__} · Created by {AUTHOR}
<p>This report summarizes supplied evidence. Confirm findings and remediation with the asset owner.</p></footer></html>""")
    return "\n".join(parts)
