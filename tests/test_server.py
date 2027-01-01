import http.client
import json
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from cybrew.server import STATIC, Server


class LocalServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.s = Server(base=Path(cls.tmp.name))
        cls.thread = Thread(target=cls.s.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        cls.thread.join()
        cls.tmp.cleanup()

    def call(self, route, body=None, method="POST", **headers):
        h = {"Origin": f"http://{self.s.host}", "X-CyBrew": self.s.token}
        h.update(headers)
        conn = http.client.HTTPConnection(self.s.host, timeout=3)
        try:
            conn.request(method, route, body=body, headers=h)
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def test_loopback(self):
        self.assertEqual(self.s.server_address[0], "127.0.0.1")
        for headers in [
            {"Origin": "https://example.test"},
            {"Host": "example.test"},
            {"X-CyBrew": "invalid"},
        ]:
            self.assertEqual(self.call("/api/state", **headers)[0], 403)

    def test_static(self):
        for path in ("/", *("/" + name for name in STATIC)):
            status, body = self.call(path, method="GET")
            self.assertEqual(status, 200)
            self.assertNotIn(self.s.token.encode(), body)
        self.assertEqual(self.call("/../store.py", method="GET")[0], 404)
        self.assertEqual(self.call("/api/state", method="GET")[0], 404)

    def test_bad_input(self):
        for route, body in [
            ("import", b"bad"),
            ("export", b'{"format":"unknown"}'),
            ("headers", b"[]"),
            ("update", b'{"id":"000"}'),
            ("create", b"{}"),
        ]:
            self.assertEqual(self.call("/api/" + route, body)[0], 400)
        # The server must reject the declared length before a client sends the body.
        self.assertEqual(self.call("/api/state", **{"Content-Length": "300000"})[0], 413)

    def test_lifecycle(self):
        self.assertTrue(json.loads(self.call("/api/state")[1])["demo"])
        self.assertEqual(self.call("/api/create", b'{"name":"QA"}')[0], 200)
        h = {"X-Workspace": "QA"}
        raw = (Path(__file__).resolve().parents[1] / "examples" / "zap.json").read_bytes()
        self.assertEqual(json.loads(self.call("/api/import", raw, **h)[1])["added"], 2)
        state = json.loads(self.call("/api/state", **h)[1])
        fid = state["findings"][0]["id"]
        change = json.dumps({"id": fid, "status": "Accepted", "note": "Decision recorded"}).encode()
        self.assertEqual(self.call("/api/update", change, **h)[0], 200)
        self.assertIn(b"Decision recorded", self.call("/api/export", b'{"format":"html"}', **h)[1])
