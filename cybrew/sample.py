"""A fictional, isolated workspace for learning both interfaces."""

from datetime import datetime, timedelta, timezone
from random import Random

from .ingest import Batch
from .store import DEMO, fingerprint, save, update

# All names, observations, and identifiers are illustrative.
ASSETS = [
    "api.atlas.test",
    "portal.atlas.test",
    "auth.atlas.test",
    "cdn.atlas.test",
    "payments.atlas.test",
    "gateway.atlas.test",
    "docs.atlas.test",
    "build-worker",
    "billing-service",
    "frontend-app",
    "worker-02",
    "192.0.2.17",
]
ISSUES = {
    "Critical": [
        (
            "Trivy",
            "Critical dependency update required",
            "Update the affected package to the supported release and rebuild the artifact.",
        ),
        (
            "Greenbone",
            "Unsupported operating system",
            "Move the workload to a maintained operating system and verify patch coverage.",
        ),
        (
            "SARIF",
            "Private key in source control",
            "Revoke and replace the key. Store its replacement in a managed secret store.",
        ),
        (
            "Trivy",
            "Revoked signing certificate",
            "Rotate the signing identity and verify currently deployed artifacts.",
        ),
        (
            "Greenbone",
            "Security updates disabled",
            "Restore the managed update policy and check the most recent patch status.",
        ),
        (
            "SARIF",
            "Production credentials in logs",
            "Rotate the affected credentials and remove sensitive fields from logs.",
        ),
    ],
    "High": [
        (
            "ZAP",
            "Missing access control policy",
            "Require authorization checks for every protected action. Verify with role-based tests.",
        ),
        (
            "Trivy",
            "Outdated container base image",
            "Rebuild from a maintained base image and review the dependency inventory.",
        ),
        (
            "Greenbone",
            "Expired TLS certificate",
            "Renew the certificate, validate the chain and set renewal reminders.",
        ),
        (
            "SARIF",
            "Sensitive data written to logs",
            "Remove sensitive fields and review access to existing logs.",
        ),
    ],
    "Medium": [
        (
            "ZAP",
            "Content Security Policy missing",
            "Design a resource policy and test it in report-only mode.",
        ),
        (
            "Trivy",
            "Container runs as root",
            "Use a dedicated unprivileged account and limit file permissions.",
        ),
        (
            "ZAP",
            "Session cookie missing Secure flag",
            "Set Secure on session cookies served over HTTPS.",
        ),
        (
            "Greenbone",
            "Database backup overdue",
            "Check backup jobs and verify recovery in an isolated environment.",
        ),
    ],
    "Low": [
        ("ZAP", "Missing Referrer-Policy", "Set a policy appropriate to the application."),
        ("SARIF", "Debug logging enabled", "Disable verbose logging in production builds."),
        ("Greenbone", "Certificate renewal approaching", "Schedule a renewal before expiry."),
    ],
    "Info": [
        (
            "ModSecurity",
            "Request policy match",
            "Review the original audit event and verify the outcome.",
        ),
        (
            "ZAP",
            "Server version header observed",
            "Check whether the disclosed metadata is necessary.",
        ),
    ],
}


def seed(db):
    rng = Random(19)
    today = datetime.now(timezone.utc)

    def when(days):
        return (today - timedelta(days=days)).isoformat(timespec="seconds")

    inventory = Batch("Nmap")
    for i, name in enumerate(ASSETS[:5]):
        inventory.asset(name, f"192.0.2.{10 + i} · 443/tcp https")
    save(db, DEMO, inventory, "inventory.xml", sample_time=when(29))
    # Build a repeatable timeline with changes in both directions.
    opened = [
        1,
        0,
        3,
        4,
        1,
        0,
        3,
        1,
        0,
        4,
        2,
        1,
        0,
        2,
        4,
        5,
        1,
        0,
        3,
        5,
        1,
        1,
        0,
        2,
        4,
        5,
        1,
        1,
        0,
        2,
    ]
    queue = []
    for level, count in zip(ISSUES, (6, 14, 19, 14, 7)):
        for j in range(count):
            source, title, advice = ISSUES[level][j % len(ISSUES[level])]
            asset = ASSETS[(j * 5 + list(ISSUES).index(level)) % len(ASSETS)]
            queue.append((source, title, advice, asset, level))
    rng.shuffle(queue)
    serial = 0
    for day, count in enumerate(opened):
        if day == len(opened) - 1:
            count = len(queue)
        groups = {}
        for _ in range(count):
            source, title, advice, asset, level = queue.pop()
            serial += 1
            batch = groups.setdefault(source, Batch(source))
            batch.add(asset, f"DEMO-{serial:03}", title, level, "", advice)
        for source, batch in groups.items():
            ext = "xml" if source == "Greenbone" else "json"
            save(
                db,
                DEMO,
                batch,
                f"{source.lower()}-review-{day + 1:02}.{ext}",
                sample_time=when(29 - day),
            )
            for f in batch.findings:
                fid = fingerprint(source, f)
                if day < 28 and rng.random() < 0.43:
                    update(
                        db,
                        DEMO,
                        fid,
                        "Resolved",
                        "Reviewed in the sample workspace.",
                        stamp=when(rng.randrange(0, 29 - day)),
                    )
                elif rng.random() < 0.23:
                    update(db, DEMO, fid, "In progress", stamp=when(29 - day))
