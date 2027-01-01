"""Parse local evidence. Never execute files, follow links, or contact assets."""

import json
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import urlsplit

LIMIT = 10 * 1024 * 1024
LEVELS = ("Critical", "High", "Medium", "Low", "Info")
STATUSES = ("Open", "In progress", "Resolved", "Accepted")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]")


def clean(value, length=300):
    if not isinstance(value, (str, int, float)):
        return ""
    return CONTROL.sub(" ", str(value)).strip()[:length]


def plain(value):
    return clean(unescape(re.sub(r"<[^<>]*>", " ", clean(value, 3000))), 1500)


def label(value):
    text = clean(value)
    if "://" in text:
        parsed = urlsplit(text)
        return parsed.hostname or parsed.path or "Unknown asset"
    return text or "Unknown asset"


def path(value):
    return clean(urlsplit(clean(value, 1500)).path, 500)


def score_level(score):
    n = float(score)
    if not math.isfinite(n) or not -3 <= n <= 10:
        raise ValueError("Invalid severity score.")
    return LEVELS[0 if n >= 9 else 1 if n >= 7 else 2 if n >= 4 else 3 if n > 0 else 4]


def rows(values):
    if not isinstance(values, list) or not all(isinstance(v, dict) for v in values):
        raise ValueError("Expected an array of report entries.")
    return values


@dataclass
class Batch:
    source: str
    assets: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    size: int = 0

    def charge(self, count):
        self.size += count
        if self.size > 16_000_000 or len(self.findings) + len(self.assets) >= 20_000:
            raise ValueError("Too many records. Split the report into smaller files.")

    def asset(self, name, detail=""):
        name = label(name)
        self.charge(len(name) + len(detail))
        self.assets[name] = clean(detail, 600) or self.assets.get(name, "")
        return name

    def add(self, asset, rule, title, severity, location="", advice="", numeric=None):
        asset = self.asset(asset)
        title = clean(title)
        if not title:
            raise ValueError("Missing finding title or rule.")
        record = {
            "asset": asset,
            "rule": clean(rule) or title,
            "title": title,
            "severity": severity if severity in LEVELS else "Info",
            "location": clean(location, 500),
            "advice": clean(advice, 1500),
        }
        self.charge(sum(map(len, record.values())))
        if numeric is not None and 0 <= float(numeric) <= 10:
            record["numeric"] = float(numeric)
        self.findings.append(record)


def zap(data):
    b = Batch("ZAP")
    for site in rows(data["site"]):
        asset = b.asset(site.get("@host") or site["@name"])
        for alert in rows(site["alerts"]):
            risk = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
            severity = risk[clean(alert["riskcode"])]
            for instance in rows(alert.get("instances", [])) or [{}]:
                route = path(instance.get("uri"))
                param = clean(instance.get("param"))
                location = " ".join(filter(None, [clean(instance.get("method")), route, param]))
                b.add(
                    asset,
                    alert.get("pluginid"),
                    alert.get("name") or alert["alert"],
                    severity,
                    location,
                    plain(alert.get("solution")),
                )
    return b


def sarif(data):
    b = Batch("SARIF")
    levels = {"error": "High", "warning": "Medium", "note": "Low", "none": "Info"}
    for run in rows(data["runs"]):
        driver = run["tool"]["driver"]
        rules = {r["id"]: r for r in rows(driver.get("rules", []))}
        for result in rows(run.get("results", [])):
            rule_id = result.get("ruleId", "")
            rule = rules.get(rule_id, {})
            loc = (rows(result.get("locations", [])) or [{}])[0].get("physicalLocation", {})
            file = path(loc.get("artifactLocation", {}).get("uri")) or "Unspecified file"
            line = clean(loc.get("region", {}).get("startLine"))
            score = rule.get("properties", {}).get("security-severity")
            level = result.get("level") or rule.get("defaultConfiguration", {}).get(
                "level", "warning"
            )
            severity = score_level(score) if score is not None else levels.get(level, "Info")
            title = (
                rule.get("shortDescription", {}).get("text")
                or result["message"].get("text")
                or rule_id
            )
            key = clean(driver["name"]) + "/" + clean(rule_id or title)
            b.add(
                file,
                key,
                title,
                severity,
                f"Line {line}" if line else "",
                plain(rule.get("help", {}).get("text")),
                numeric=score,
            )
    return b


def trivy(data):
    b = Batch("Trivy")
    for result in rows(data["Results"]):
        asset = b.asset(data.get("ArtifactName") or result["Target"])
        target = clean(result.get("Target"))
        for item in rows(result.get("Vulnerabilities") or []):
            rule = item["VulnerabilityID"]
            pkg = clean(item["PkgName"])
            fixed = clean(item.get("FixedVersion"))
            advice = (
                f"Review the fixed version for {pkg}: {fixed}"
                if fixed
                else "Check the vendor advisory for a supported update."
            )
            b.add(
                asset,
                rule,
                item.get("Title") or f"{pkg} · {rule}",
                clean(item.get("Severity")).title(),
                f"{target} · {pkg}",
                advice,
            )
        for item in rows(result.get("Misconfigurations") or []):
            if item.get("Status", "FAIL") == "FAIL":
                b.add(
                    asset,
                    item["ID"],
                    item["Title"],
                    clean(item.get("Severity")).title(),
                    target,
                    plain(item.get("Resolution")),
                )
    return b


def modsecurity(data, batch=None):
    tx = data["transaction"]
    b = batch or Batch("ModSecurity")
    asset = b.asset(tx.get("host_ip") or tx.get("server_ip") or tx["request"]["headers"]["Host"])
    for item in rows(tx["messages"]):
        details = item["details"]
        rule = clean(details["ruleId"])
        if not rule:
            raise ValueError("Missing WAF rule ID.")
        b.add(
            asset,
            rule,
            item.get("message") or f"WAF rule {rule}",
            "Info",
            "",
            "Review the original WAF event and confirm the outcome. A rule match alone does not establish a vulnerability.",
        )
    return b


def xml_report(text):
    # Nmap commonly includes this empty declaration. No other DTDs are accepted.
    text = re.sub(r"<!DOCTYPE\s+nmaprun\s*>", "", text, count=1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ValueError("XML entities and custom document types are disabled.")
    root = ET.fromstring(text)
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    if root.tag == "nmaprun":
        b = Batch("Nmap")
        for host in root.findall("host"):
            if host.find("status[@state='down']") is not None:
                continue
            addr = host.find("address")
            named = host.find("hostnames/hostname")
            name = named.get("name") if named is not None else ""
            address = addr.get("addr") if addr is not None else ""
            if not (name or address):
                continue
            services = []
            for port in host.findall("ports/port"):
                if port.find("state[@state='open']") is not None:
                    service = port.find("service")
                    proto = port.get("protocol", "")
                    services.append(
                        f"{port.get('portid')}/{proto} "
                        + (service.get("name", "") if service is not None else "")
                    )
            detail = " · ".join(filter(None, [address if name else "", ", ".join(services)]))
            b.asset(name or address, detail)
        return b
    if (
        root.tag in ("report", "get_reports_response", "results")
        and next(root.iter("results"), None) is not None
    ):
        b = Batch("Greenbone")
        for result in (
            root.findall(".//results/result") if root.tag != "results" else root.findall("result")
        ):
            nvt = result.find("nvt")
            title = result.findtext("name") or result.findtext("nvt/name")
            b.add(
                result.findtext("host"),
                nvt.get("oid") if nvt is not None else title,
                title,
                score_level(result.findtext("severity")),
                result.findtext("port"),
                plain(result.findtext("nvt/solution") or result.findtext("solution")),
                numeric=result.findtext("severity"),
            )
        return b
    raise ValueError("Expected Nmap or Greenbone XML.")


def parse(raw: bytes):
    if len(raw) > LIMIT:
        raise ValueError("Report exceeds 10 MiB.")
    try:
        text = raw.decode("utf-8-sig").strip()
        if "\x00" in text:
            raise ValueError("Expected UTF-8 text.")
        if text.startswith("<"):
            return xml_report(text)
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # Audit logs can contain one JSON transaction per line.
            if "\n" not in text:
                raise
            batch = Batch("ModSecurity")
            for line in text.split("\n"):
                if line.strip():
                    modsecurity(json.loads(line), batch)
            return batch
        if isinstance(data, dict):
            for key, reader in (
                ("site", zap),
                ("runs", sarif),
                ("Results", trivy),
                ("transaction", modsecurity),
            ):
                if key in data:
                    return reader(data)
    except (
        ET.ParseError,
        UnicodeError,
        json.JSONDecodeError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise ValueError("Invalid report. Check the format and required fields.") from exc
    raise ValueError("Expected ZAP, SARIF, Trivy, ModSecurity, Nmap or Greenbone data.")


def review_headers(asset, text):
    """Targeted checks for a single HTTPS HTML response. Discard raw values."""
    if not clean(asset) or not isinstance(text, str) or len(text.encode("utf-8")) > 65536:
        raise ValueError("Supply an asset and up to 64 KiB of headers.")
    values = {}
    for line in text.strip().splitlines():
        if not line.strip():
            break
        if line.startswith("HTTP/"):
            continue
        key, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[a-zA-Z0-9-]+", key):
            raise ValueError("Paste a single HTTP response header block.")
        values[key.lower()] = value.strip().lower()
    if not values:
        raise ValueError("No headers found.")
    b = Batch("Header review")
    asset = b.asset(asset)
    csp = values.get("content-security-policy", "")
    hsts = values.get("strict-transport-security", "")
    checks = [
        (
            csp,
            "Content-Security-Policy",
            "Medium",
            "Design a policy for this page and test it in report-only mode before enforcement.",
        ),
        (
            re.search(r"(?:^|;)\s*max-age\s*=\s*0*[1-9]\d*\s*(?:;|$)", hsts),
            "Strict-Transport-Security",
            "Medium",
            "Confirm HTTPS readiness, then configure HSTS with a positive max-age.",
        ),
        (
            values.get("x-content-type-options") == "nosniff",
            "X-Content-Type-Options",
            "Low",
            "Check MIME types and set X-Content-Type-Options to nosniff.",
        ),
        (
            values.get("referrer-policy")
            in ("no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"),
            "Referrer-Policy",
            "Low",
            "Review cross-origin referrer exposure and choose an explicit restrictive policy.",
        ),
        (
            re.search(r"(?:^|;)\s*frame-ancestors\s+\S", csp)
            or values.get("x-frame-options") in ("deny", "sameorigin"),
            "Framing protection",
            "Medium",
            "Specify allowed parents with CSP frame-ancestors for pages that need framing protection.",
        ),
    ]
    for ok, name, severity, advice in checks:
        if not ok:
            b.add(asset, name, f"Review {name}", severity, "", advice)
    return b
