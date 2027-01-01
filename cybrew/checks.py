"""Defensive local checks. Inputs are never executed or fetched."""

import json
import platform
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from .ingest import LIMIT, Batch, clean, review_headers, rows


def run_local(command):
    try:
        p = subprocess.run(
            command, timeout=12, capture_output=True, text=True, errors="replace", check=False
        )
        return p.stdout.strip() if not p.returncode else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def protections():
    system = platform.system()
    if system == "Windows":
        raw = run_local(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "$s=Get-MpComputerStatus -ErrorAction SilentlyContinue; $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue);"
                    "@{Antivirus=$s.AntivirusEnabled; 'Real-time protection'=$s.RealTimeProtectionEnabled; 'Firewall profiles'=$(if ($profiles.Count) {($profiles.Enabled -notcontains 'False')})} | ConvertTo-Json -Compress"
                ),
            ]
        )
        if raw:
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass
        return {"Antivirus": None, "Real-time protection": None, "Firewall profiles": None}
    if system == "Darwin":
        fw = run_local(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        sip = run_local(["/usr/bin/csrutil", "status"])

        def enabled(text):
            return (
                True if "enabled" in text.lower() else False if "disabled" in text.lower() else None
            )

        return {"Application firewall": enabled(fw), "System Integrity Protection": enabled(sip)}
    checks = {}
    for label, path, values in [
        ("Address randomization", "/proc/sys/kernel/randomize_va_space", ("2",)),
        ("Restricted kernel log access", "/proc/sys/kernel/dmesg_restrict", ("1",)),
        ("Protected symlinks", "/proc/sys/fs/protected_symlinks", ("1",)),
    ]:
        try:
            checks[label] = Path(path).read_text().strip() in values
        except OSError:
            checks[label] = None
    return checks


def host(asset):
    checks = protections()
    batch = Batch("System review")
    batch.asset(asset, platform.system() + " " + platform.release())
    for name, enabled in checks.items():
        if enabled is False:
            batch.add(
                asset,
                name,
                f"Review {name.lower()} setting",
                "Medium",
                advice="Check the local baseline and any compensating controls with the system owner.",
            )
    return batch, [
        {
            "label": name,
            "value": {True: "Enabled", False: "Review", None: "Unknown"}.get(value, "Unknown"),
        }
        for name, value in checks.items()
    ]


def website(asset, text):
    if text.lstrip().startswith("{"):
        entries = rows(json.loads(text)["log"]["entries"])
        target = urlsplit(asset if "://" in asset else "https://" + asset).hostname
        for entry in reversed(entries):
            u = urlsplit(entry["request"]["url"])
            r = entry["response"]
            if (
                u.scheme == "https"
                and u.hostname == target
                and r["status"] == 200
                and "text/html" in r["content"]["mimeType"].lower()
            ):
                text = "\n".join(
                    h["name"] + ": " + h["value"].replace("\n", " ").replace("\r", " ")
                    for h in rows(r["headers"])
                )
                break
        else:
            raise ValueError("No successful HTTPS HTML response matched this hostname in the HAR.")
    b = review_headers(asset, text)
    return b, [
        {"label": "Header checks", "value": "5"},
        {"label": "Review items", "value": str(len(b.findings))},
    ]


def application(asset, text):
    doc = json.loads(text)
    if not isinstance(doc, dict) or not doc:
        raise ValueError("Expected a JSON manifest.")
    if doc.get("bomFormat") == "CycloneDX":
        components = rows(doc["components"])
        fmt = "CycloneDX"
    elif isinstance(doc.get("packages"), dict) and doc.get("lockfileVersion"):
        components = [v for k, v in doc["packages"].items() if k and isinstance(v, dict)]
        fmt = "npm lockfile"
    elif "dependencies" in doc or "devDependencies" in doc:
        components = [
            {"version": v, "name": k}
            for field in ("dependencies", "devDependencies")
            for k, v in doc.get(field, {}).items()
        ]
        fmt = "npm manifest"
    else:
        raise ValueError("Expected CycloneDX JSON, package.json or a v2/v3 package-lock.json.")
    if len(components) > 100000:
        raise ValueError("Use a smaller inventory.")
    missing = sum(not c.get("version") for c in components)
    broad = sum(c.get("version") in ("*", "latest", "x", "X") for c in components)
    integrity = sum(bool(c.get("resolved")) and not c.get("integrity") for c in components)
    b = Batch("Application review")
    b.asset(asset, f"{fmt} · {len(components)} dependency entries")
    for rule, count, advice in [
        ("Missing version", missing, "Record versions in the software inventory."),
        (
            "Unrestricted version",
            broad,
            "Review version constraints and commit the resolved lockfile.",
        ),
        (
            "Missing integrity metadata",
            integrity,
            "Confirm that resolved dependency origins have appropriate integrity controls.",
        ),
    ]:
        if count:
            b.add(asset, rule, f"{rule} · {count} entries", "Info", advice=advice)
    return b, [
        {"label": "Format", "value": fmt},
        {"label": "Components", "value": str(len(components))},
        {"label": "Versioned", "value": str(len(components) - missing)},
    ]


def network(asset, text):
    counts = {"Allowed": 0, "Blocked": 0}
    skipped = 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = re.search(r"\b(ALLOW|ACCEPT|PERMIT|BLOCK|DROP|DENY|REJECT)\b", line, re.IGNORECASE)
        if not match:
            skipped += 1
            continue
        counts["Allowed" if match[1].upper() in ("ALLOW", "ACCEPT", "PERMIT") else "Blocked"] += 1
    if not sum(counts.values()):
        raise ValueError("No recognized firewall decisions in this file.")
    b = Batch("Firewall review")
    b.asset(
        asset, f"{counts['Allowed']} allowed · {counts['Blocked']} blocked · {skipped} unclassified"
    )
    if counts["Blocked"]:
        b.add(
            asset,
            "blocked",
            "Firewall block observations",
            "Info",
            advice="Compare aggregate decisions with normal traffic. A blocked request alone does not confirm a threat.",
        )
    return b, [
        {"label": k, "value": str(v)} for k, v in {**counts, "Unclassified": skipped}.items()
    ]


def check(kind, asset, raw):
    asset = clean(asset, 200)
    if not asset or len(raw) > LIMIT:
        raise ValueError("Name the asset and select a file up to 10 MiB.")
    if kind == "system":
        return host(asset)
    try:
        return {"website": website, "application": application, "network": network}[kind](
            asset, raw.decode("utf-8-sig")
        )
    except (
        KeyError,
        UnicodeError,
        TypeError,
        AttributeError,
        RecursionError,
        json.JSONDecodeError,
    ) as e:
        raise ValueError("Input does not match the selected check.") from e
