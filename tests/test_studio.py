import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cybrew import checks, malware, planning, reports, scoring, siem, store
from cybrew.ingest import parse
from cybrew.server import Server

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class Scoring(unittest.TestCase):
    def test_base(self):
        for vector, n in [
            (VECTOR, 9.8),
            (VECTOR.replace("S:U", "S:C"), 10),
            (VECTOR.replace("PR:N", "PR:L"), 8.8),
            (VECTOR.replace("C:H/I:H/A:H", "C:N/I:N/A:N"), 0),
        ]:
            self.assertEqual(scoring.calculate(vector)["score"], n)

    def test_invalid(self):
        for vector in [
            None,
            "",
            VECTOR.replace("3.1", "3.0"),
            VECTOR + "/X:1",
            VECTOR.replace("C:H", "A:N"),
        ]:
            with self.assertRaises(ValueError):
                scoring.calculate(vector)

    def test_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            batch = parse((EXAMPLES / "code.sarif").read_bytes())
            with store.connect(base) as db:
                store.save(db, store.DEFAULT, batch, "code.sarif")
                fid = store.fingerprint("SARIF", batch.findings[0])
                store.update(db, store.DEFAULT, fid, "Accepted", "Retain this note")
                db.executescript(
                    "DROP TABLE documents; DROP TABLE ratings; DROP TABLE events; DROP TABLE agents; PRAGMA user_version=1;"
                )
            with store.connect(base) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)
                f = store.snapshot(db, store.DEFAULT)["findings"][0]
                self.assertEqual(f["note"], "Retain this note")
                self.assertEqual(f["status"], "Accepted")
                scoring.assign(db, store.DEFAULT, fid, VECTOR)
                store.save(db, store.DEFAULT, batch, "code.sarif")
                data = store.snapshot(db, store.DEFAULT)
                self.assertEqual(data["findings"][0]["severity"], "Critical")
                self.assertIn(VECTOR, reports.render(data, "html"))
                self.assertIn("9.8", reports.render(data, "csv"))
                scoring.assign(db, store.DEFAULT, fid, "")
                f = store.snapshot(db, store.DEFAULT)["findings"][0]
                self.assertEqual((f["cvss"], f["severity"]), ("7.5", "High"))


class LocalChecks(unittest.TestCase):
    def test_website(self):
        raw = (EXAMPLES / "website.har").read_bytes()
        b, stats = checks.check("website", "portal.example.test", raw)
        self.assertEqual(len(b.findings), 3)
        self.assertNotIn("same-origin", repr((b, stats)))
        with self.assertRaises(ValueError):
            checks.check("website", "other.example.test", raw)

    def test_application(self):
        b, _ = checks.check("application", "app", (EXAMPLES / "application.json").read_bytes())
        self.assertEqual(b.findings[0]["rule"], "Unrestricted version")
        bom = b'{"bomFormat":"CycloneDX","components":[{"name":"demo"}]}'
        self.assertEqual(
            checks.check("application", "app", bom)[0].findings[0]["rule"], "Missing version"
        )
        lock = b'{"packages":{"node_modules/example":{"version":"1","resolved":"test"}},"lockfileVersion":3}'
        self.assertIn("integrity", checks.check("application", "app", lock)[0].findings[0]["rule"])

    @patch("cybrew.checks.protections", return_value={"One": True, "Two": False, "Three": None})
    def test_system(self, _):
        b, stats = checks.check("system", "PC", b"")
        self.assertEqual(len(b.findings), 1)
        self.assertEqual(stats[-1]["value"], "Unknown")

    def test_network(self):
        b, stats = checks.check("network", "Office", (EXAMPLES / "firewall.txt").read_bytes())
        self.assertEqual([s["value"] for s in stats], ["2", "2", "0"])
        self.assertEqual(b.findings[0]["severity"], "Info")


class FileReview(unittest.TestCase):
    @patch("cybrew.malware.shutil.which", return_value=None)
    @patch("cybrew.malware.sys.platform", "linux")
    def test_no_engine(self, _):
        self.assertEqual(malware.inspect(b"local")["verdict"], "Unavailable")
        with self.assertRaises(ValueError):
            malware.inspect(b"")

    @patch("cybrew.malware.sys.platform", "linux")
    @patch("cybrew.malware.shutil.which", return_value="/local/clamscan")
    @patch("cybrew.malware.subprocess.run")
    def test_clam(self, run, _):
        for code, verdict in [(0, "No detection"), (1, "Detected"), (2, "Inconclusive")]:
            run.return_value = Mock(returncode=code, stdout=b"stdin: OK", stderr=b"")
            self.assertEqual(malware.inspect(b"local")["verdict"], verdict)
            self.assertEqual(run.call_args.kwargs["input"], b"local")

    @patch.dict(os.environ, CYBREW_VT_KEY="")
    @patch("cybrew.malware.http.client.HTTPSConnection")
    def test_lookup_disabled(self, conn):
        with self.assertRaises(ValueError):
            malware.lookup("f" * 64)
        conn.assert_not_called()

    @patch.dict(os.environ, CYBREW_VT_KEY="fictional")
    @patch("cybrew.malware.http.client.HTTPSConnection")
    def test_lookup_digest_only(self, conn):
        digest = "a" * 64
        response = conn.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(
            {
                "data": {
                    "id": digest,
                    "attributes": {
                        "sha256": digest,
                        "last_analysis_stats": {"malicious": 1, "undetected": 3},
                        "last_analysis_results": {
                            "Test": {"category": "malicious", "result": "Example"}
                        },
                    },
                }
            }
        ).encode()
        result = malware.lookup(digest)
        self.assertEqual(result["detections"][0]["label"], "Example")
        self.assertEqual(
            conn.return_value.request.call_args.args, ("GET", "/api/v3/files/" + digest)
        )
        with self.assertRaises(ValueError):
            malware.lookup("c" * 64)
        response.status = 404
        self.assertFalse(malware.lookup(digest)["found"])
        for code in (429, 401, 302):
            response.status = code
            with self.assertRaises(ValueError):
                malware.lookup(digest)


class Documents(unittest.TestCase):
    def test_tree(self):
        root = {"id": "root", "parent": "", "title": "Test", "note": "", "state": "Planned"}
        leaf = dict(root, id="child", parent="root")
        planning.validate_nodes([root, leaf])
        for nodes in (
            [],
            [root, root],
            [root, dict(leaf, parent="child")],
            [root, dict(leaf, parent="missing")],
            [dict(root, id='bad"')],
            [root, dict(leaf, state="unknown")],
        ):
            with self.assertRaises(ValueError):
                planning.validate_nodes(nodes)

    def test_stale_documents(self):
        with tempfile.TemporaryDirectory() as tmp, store.connect(Path(tmp)) as db:
            planning.save(db, "", "theme", "light", 0)
            with self.assertRaises(ValueError):
                planning.save(db, "", "theme", "dark", 0)
            self.assertEqual(planning.read(db, "", "theme")["body"], "light")


class Agent(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        with store.connect(self.base) as db:
            self.agent = siem.enroll(db, store.DEFAULT, "Laptop")
        self.server = Server(base=self.base)
        self.server.sessions.bases = lambda: {self.base}
        thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://" + self.server.host
        self.token = self.agent["token"]
        self.event = {
            "message": "Sample detection",
            "id": "123",
            "severity": "High",
            "time": "2026-12-17T14:11:00.1234567Z",
        }

    def test_accept_review_and_revoke(self):
        result = siem.send(self.url, [self.event, self.event], self.token)
        self.assertEqual(result, {"accepted": 1, "duplicates": 1})
        with store.connect(self.base) as db:
            data = siem.feed(db, store.DEFAULT, query="Detection", pending=True)
            self.assertEqual(data["alerts"], 1)
            self.assertNotIn(self.token, repr(data))
            self.assertEqual(siem.feed(db, store.DEMO)["total"], 0)
            eid = data["events"][0]["id"]
            siem.triage(db, store.DEFAULT, eid, True)
            self.assertEqual(siem.feed(db, store.DEFAULT)["alerts"], 0)
            self.assertEqual(store.snapshot(db, store.DEFAULT)["findings"][0]["source"], "SIEM")
            siem.revoke(db, store.DEFAULT, self.agent["id"])
        with self.assertRaisesRegex(ValueError, "401"):
            siem.send(self.url, [self.event], self.token)

    def test_transport_boundaries(self):
        with self.assertRaises(ValueError):
            siem.collector("0.0.0.0", 8765, None, None, self.base)
        with self.assertRaises(ValueError):
            siem.send("http://example.test", [], self.token)
        with self.assertRaisesRegex(ValueError, "401"):
            siem.send(self.url, [self.event], "x" * 43)
        with self.assertRaisesRegex(ValueError, "400"):
            siem.send(self.url, [self.event, {}], self.token)
        with store.connect(self.base) as db:
            self.assertEqual(siem.feed(db, store.DEFAULT)["total"], 0)

    @patch("cybrew.siem.MAX_EVENTS", 2)
    def test_retention(self):
        siem.send(self.url, [dict(self.event, id=str(i)) for i in range(3)], self.token)
        with store.connect(self.base) as db:
            feed = siem.feed(db, store.DEFAULT, limit=1)
            self.assertEqual(feed["total"], 2)
            self.assertTrue(feed["more"])

    def test_correlated_alerts(self):
        siem.send(self.url, [dict(self.event, id=str(i)) for i in range(3)], self.token)
        with store.connect(self.base) as db:
            feed = siem.feed(db, store.DEFAULT)
            self.assertEqual(feed["bursts"][0]["n"], 3)
            siem.triage(db, store.DEFAULT, feed["events"][0]["id"])
            self.assertFalse(siem.feed(db, store.DEFAULT)["bursts"])

    @patch("cybrew.siem.send", return_value={"accepted": 1, "duplicates": 0})
    def test_allowlisted_fields(self, send):
        src = self.base / "events.jsonl"
        src.write_text(json.dumps(dict(self.event, extra="sensitive")))
        with patch.dict(os.environ, CYBREW_AGENT_TOKEN=self.token):
            siem.agent(self.url, src, False, 10, None)
        self.assertNotIn("sensitive", repr(send.call_args.args[1]))
