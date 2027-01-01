import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cybrew import accounts, cli, ingest, reports, store

SAMPLES = Path(__file__).resolve().parents[1] / "examples"


def example(name):
    return ingest.parse((SAMPLES / name).read_bytes())


class Readers(unittest.TestCase):
    def test_zap(self):
        f = example("zap.json").findings[0]
        self.assertEqual(f["location"], "GET /account")
        self.assertEqual(f["severity"], "Medium")
        self.assertNotIn("<p>", f["advice"])

    def test_zap_omits_request_data(self):
        item = {
            "site": [
                {
                    "@name": "https://user:private@sample.test",
                    "alerts": [
                        {
                            "name": "Example",
                            "riskcode": "1",
                            "instances": [
                                {
                                    "uri": "https://sample.test/main?token=private",
                                    "evidence": "private",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        self.assertNotIn("private", repr(ingest.parse(json.dumps(item).encode())))

    def test_sarif(self):
        f = example("code.sarif").findings[0]
        self.assertEqual(
            (f["asset"], f["location"], f["severity"]), ("src/account.py", "Line 15", "High")
        )

    def test_trivy(self):
        items = example("trivy.json").findings
        self.assertEqual([f["severity"] for f in items], ["Critical", "Medium"])
        self.assertIn("2.0.0", items[0]["advice"])

    def test_greenbone(self):
        f = example("greenbone.xml").findings[0]
        self.assertEqual(
            (f["asset"], f["rule"], f["severity"]), ("192.0.2.20", "example.cert", "High")
        )

    def test_nmap_is_inventory(self):
        b = example("inventory.xml")
        self.assertEqual(b.findings, [])
        self.assertEqual(b.assets["portal.example.test"], "192.0.2.10 · 443/tcp https")

    def test_waf_is_observation(self):
        items = example("modsecurity.jsonl").findings
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["severity"], "Info")
        single = ingest.parse((SAMPLES / "modsecurity.jsonl").read_bytes().splitlines()[0])
        self.assertEqual(single.findings[0], items[0])

    def test_refuse_malformed(self):
        for raw in [
            b"",
            b"<report",
            b'{"runs":null}',
            b"{}",
            b"\xff",
            b"<other/>",
            b'{"transaction":[]}',
            b'{"site":[1]}',
            b'{"Results":false}',
            b'<!DOCTYPE nmaprun [<!ENTITY a "sample">]><nmaprun/>',
            b'<!DOCTYPE nmaprun SYSTEM "sample"><nmaprun/>',
            b'{"site":[]}\n{}',
            b"0" * (ingest.LIMIT + 1),
        ]:
            with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                ingest.parse(raw)

    def test_score_boundaries(self):
        self.assertEqual([ingest.score_level(x) for x in (9, 7, 4, 0.1, 0)], list(ingest.LEVELS))
        for n in (11, -4, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                ingest.score_level(n)

    def test_headers(self):
        body = (SAMPLES / "headers.txt").read_text()
        self.assertEqual(len(ingest.review_headers("sample.test", body).findings), 3)
        body += "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'\nStrict-Transport-Security: max-age=100\n"
        self.assertEqual(ingest.review_headers("sample.test", body).findings, [])
        self.assertEqual(
            len(ingest.review_headers("sample.test", body.replace("100", "0")).findings), 1
        )

    def test_raw_headers_discarded(self):
        batch = ingest.review_headers("sample.test", "Set-Cookie: sensitive")
        self.assertNotIn("sensitive", repr(batch))
        with self.assertRaises(ValueError):
            ingest.review_headers("sample.test", "not headers")


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, CYBREW_HOME=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.secret = "test local passphrase"
        _, self.base = accounts.authenticate(self.root, "tester", self.secret, create=True)

    def command(self, *args, code=0):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with patch("getpass.getpass", return_value=self.secret):
                result = cli.main(["--user", "tester", "--json", *map(str, args)])
        self.assertEqual(result, code, err.getvalue())
        return json.loads(out.getvalue()) if out.getvalue() else None

    def test_fixtures_and_deduplication(self):
        files = [
            file
            for file in SAMPLES.iterdir()
            if file.suffix in (".xml", ".sarif", ".json", ".jsonl")
            and file.name not in ("events.jsonl", "application.json")
        ]
        logs = self.command("import", *files)
        self.assertEqual(sum(x["added"] for x in logs), 7)
        self.assertFalse(any(x["added"] for x in self.command("import", *files)))
        self.assertEqual(self.command("overview")["assets"], 4)
        self.assertEqual(len(self.command("history")), 12)
        self.assertEqual(len(self.command("map", "portal.example.test")[0]["sources"]), 2)

    def test_update_retained(self):
        file = SAMPLES / "zap.json"
        self.command("import", file)
        fid = self.command("findings", "--severity", "medium")[0]["id"]
        self.command("update", fid, "--status", "resolved", "--note", "Checked ✓")
        self.command("import", file)
        f = self.command("show", fid)
        self.assertEqual(f["note"], "Checked ✓")
        self.assertEqual([x[1] for x in f["history"]], ["Open", "Resolved"])
        self.assertEqual(len(self.command("findings", "--status", "active")), 1)
        self.assertEqual(self.command("overview")["severity"]["Medium"], 0)
        self.assertEqual(len(self.command("findings", "--query", "checked")), 1)

    def test_compare(self):
        file = SAMPLES / "zap.json"
        diff = self.command("compare", file)["groups"]
        self.assertEqual(len(diff["New"]), 2)
        self.assertFalse(self.command("history"))
        self.command("import", file)
        diff = self.command("compare", file)["groups"]
        self.assertEqual(len(diff["Repeated"]), 2)
        self.assertFalse(diff["New"])
        partial = json.loads(file.read_bytes())
        partial["site"][0]["alerts"].pop()
        later = self.root / "later.json"
        later.write_text(json.dumps(partial), encoding="utf8")
        diff = self.command("compare", later)["groups"]
        self.assertEqual(len(diff["Not observed"]), 1)
        partial["site"][0]["@host"] = "another.example.test"
        later.write_text(json.dumps(partial), encoding="utf8")
        diff = self.command("compare", later)["groups"]
        self.assertEqual(len(diff["Outside report"]), 2)
        self.assertEqual(len(diff["New"]), 1)
        self.assertEqual(len(self.command("history")), 1)

    def test_cli_password(self):
        out = io.StringIO()
        with redirect_stdout(out), patch("getpass.getpass", return_value=self.secret):
            self.assertEqual(cli.main(["passwd", "tester", "--recovery"]), 0)
        code = out.getvalue().strip().split()[-1]
        with redirect_stdout(out), patch("getpass.getpass", side_effect=[code, "password", "password"]):
            self.assertEqual(cli.main(["passwd", "tester", "--reset"]), 0)
        with redirect_stdout(out), patch("getpass.getpass", side_effect=["password", self.secret, self.secret]):
            self.assertEqual(cli.main(["passwd", "tester"]), 0)
        self.assertIn(store.DEFAULT, self.command("workspaces"))

    def test_lab(self):
        self.assertEqual(len(self.command("lab")), 4)
        self.command("lab", "roles", "allow", code=2)
        self.assertFalse(self.command("lab", "roles", *["deny"] * 4)["passed"])
        self.assertTrue(self.command("lab", "roles", "deny", "allow", "allow", "deny")["passed"])
        self.assertTrue(self.command("lab", "roles")[0]["completed"])
        self.assertIsNone(self.command("-w", store.DEMO, "lab", "roles")[0]["completed"])
        self.assertFalse(self.command("findings"))

    def test_retests(self):
        self.command("import", SAMPLES / "zap.json")
        fid = self.command("findings")[0]["id"]
        self.command("update", fid, "--note", "Original")
        self.command("-w", store.DEMO, "retest", fid, "fixed", "--evidence", "QA", code=2)
        self.command("retest", fid, "fixed", "--evidence", "  ", code=2)
        for outcome, status in [("fixed", "Resolved"), ("inconclusive", "Resolved"),
                                ("persists", "Open")]:
            result = self.command("retest", fid, outcome, "--evidence", "<QA>")
            self.assertEqual(result["status"], status)
        f = self.command("show", fid)
        self.assertEqual(f["note"], "Original")
        self.assertEqual(len(f["retests"]), 3)
        self.assertEqual(len(f["history"]), 3)
        with store.connect(self.base) as db:
            snap = store.snapshot(db, store.DEFAULT)
        self.assertIn("&lt;QA&gt;", reports.render(snap, "html"))
        self.assertIn("retests", reports.render(snap, "json"))

    def test_demo_is_separate(self):
        self.assertEqual(self.command("demo")["findings"], 60)
        self.command("-w", store.DEMO, "import", SAMPLES / "zap.json", code=2)
        self.assertEqual(self.command("overview")["findings"], 0)
        self.assertEqual(self.command("demo")["findings"], 60)

    def test_atomic_import(self):
        self.command("import", SAMPLES / "zap.json", SAMPLES / "headers.txt", code=2)
        self.assertFalse(self.command("assets"))
        self.assertFalse(self.command("history"))

    def test_workspaces(self):
        self.command("workspaces", "--create", "Test")
        self.command("-w", "test", "import", SAMPLES / "trivy.json")
        self.assertEqual(len(self.command("-w", "Test", "findings")), 2)
        self.assertFalse(self.command("findings"))
        self.command("-w", "unknown", "overview", code=2)
        self.command("workspaces", "--create", "   ", code=2)

    def test_adopt_existing(self):
        with store.connect(self.root) as db:
            store.workspace(db, "Earlier work", create=True)
        self.assertNotIn("Earlier work", self.command("workspaces"))
        _, base = accounts.authenticate(self.root, "owner", self.secret, create=True, adopt=True)
        with store.connect(base) as db:
            self.assertIn("Earlier work", store.names(db))
        with self.assertRaises(ValueError):
            accounts.authenticate(self.root, "other", self.secret, create=True, adopt=True)

    def test_safe_reports(self):
        f = self.command("import", SAMPLES / "code.sarif")
        self.assertEqual(f[0]["added"], 1)
        fid = self.command("findings")[0]["id"]
        self.command("update", fid, "--note", "=1+2\n<script>test</script>")
        with store.connect(self.base) as db:
            data = store.snapshot(db, store.DEFAULT)
        html = reports.render(data, "html")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        row = next(csv.DictReader(io.StringIO(reports.render(data, "csv"))))
        self.assertTrue(row["note"].startswith("'="))
        self.assertEqual(json.loads(reports.render(data, "json")), data)

    def test_report_output_protection(self):
        result = self.root / "demo.html"
        self.command("report", "-o", result)
        first = result.read_bytes()
        self.command("report", "-o", result, code=2)
        self.command("report", "-o", result, "--force")
        with store.connect(self.base) as db:
            rows = db.execute("SELECT content FROM reports ORDER BY id").fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][0], first)
            self.assertEqual(rows[1][0], result.read_bytes())
        self.command("report", "-o", self.root / "no.exe", code=2)

    def test_header_cli(self):
        self.assertEqual(
            len(self.command("headers", SAMPLES / "headers.txt", "--asset", "example.test")), 3
        )
        self.assertEqual(len(self.command("assets")), 1)

    def test_checksum(self):
        file = SAMPLES / "headers.txt"
        digest = hashlib.sha512(file.read_bytes()).hexdigest()
        self.assertTrue(
            self.command("hash", file, "--algorithm", "sha512", "--expect", digest)["match"]
        )
        self.assertFalse(self.command("hash", file, "--expect", "0" * 64, code=1)["match"])
        self.command("hash", file, "--expect", "bad", code=2)
