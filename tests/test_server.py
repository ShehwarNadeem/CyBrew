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
        cls.session = cls.s.sessions.start("guest", {})
        cls.thread = Thread(target=cls.s.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.s.shutdown()
        cls.s.server_close()
        cls.thread.join()
        cls.tmp.cleanup()

    def call(self, route, body=None, method="POST", **headers):
        h = {"X-Session": self.session, "Origin": f"http://{self.s.host}", "X-CyBrew": self.s.token}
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

    def test_account_boundaries(self):
        def post(action, session="", **fields):
            return self.call("/api/" + action, json.dumps(fields), **{"X-Session": session})

        def open_session(action, user):
            status, body = post(action, username=user, password="test only passphrase")
            self.assertEqual(status, 200, body)
            return json.loads(body)["session"]

        for action in ("state", "create", "export", "saved", "document", "events"):
            self.assertEqual(post(action)[0], 401)
        alice = open_session("register", "Alice")
        self.assertEqual(post("register", username="ALICE", password="test only passphrase")[0], 400)
        self.assertEqual(post("login", username="Alice", password="bad test passphrase")[0], 400)
        self.assertEqual(post("create", alice, name="Private")[0], 200)
        status, original = post("export", alice, format="json")
        self.assertEqual(status, 200)
        self.assertEqual(post("logout", alice)[0], 200)
        self.assertEqual(post("state", alice)[0], 401)
        for other in (open_session("register", "Bob"), open_session("guest", "")):
            state = json.loads(post("state", other)[1])
            self.assertNotIn("Private", state["workspaces"])
            self.assertEqual(state["savedReports"], [])
            self.assertEqual(post("saved", other, id=1)[0], 404)
        again = open_session("login", "alice")
        state = json.loads(post("state", again)[1])
        self.assertIn("Private", state["workspaces"])
        self.assertEqual(state["username"], "Alice")
        self.assertEqual(post("saved", again, id=state["savedReports"][0]["id"]), (200, original))

    def test_guest_expiry(self):
        guest = self.s.sessions.start("guest", {})
        headers = {"X-Session": guest}
        self.assertEqual(self.call("/api/export", b'{"format":"html"}', **headers)[0], 200)
        self.assertEqual(json.loads(self.call("/api/state", **headers)[1])["savedReports"], [])
        self.s.sessions.get(guest).expires = 0
        self.s.sessions.expire()
        self.assertEqual(self.call("/api/state", **headers)[0], 401)

    def test_profile_and_recovery(self):
        # Isolate failed sign-in attempts from other boundary tests.
        self.s.sessions.failures.clear()
        self.addCleanup(self.s.sessions.failures.clear)
        def request(route, session="", expected=200, **fields):
            code, raw = self.call("/api/" + route, json.dumps(fields), **{"X-Session": session})
            self.assertEqual(code, expected, raw)
            return json.loads(raw)

        user = "profile-test"
        original = "12345678"
        request("register", expected=400, username=user, password="1234567")
        token = request("register", username=user, password=original)["session"]
        second = request("login", username=user, password=original)["session"]
        fields = dict(avatar="avatar4.svg", email="sample@example.test",
                      name="Display", role="Reviewer", organization="Lab")
        request("profile", self.session, expected=400, **fields)
        for change in [dict(email="bad@"), dict(avatar="https://example.test/photo"),
                       dict(avatar="data:image/png;base64,bad"), dict(role="x"*81)]:
            request("profile", token, expected=400, **(fields | change))
        request("profile", token, **fields)
        self.assertEqual(request("state", second)["profile"]["name"], "Display")
        self.assertEqual(request("state", self.session)["profile"], {})
        request("password", token, expected=400, current="incorrect", password="abcdefgh")
        request("password", token, current=original, password="abcdefgh")
        for revoked in (token, second):
            request("state", revoked, expected=401)
        token = request("login", username=user, password="abcdefgh")["session"]
        first = request("recovery", token, current="abcdefgh")["code"]
        code = request("recovery", token, current="abcdefgh")["code"]
        request("reset", expected=400, username=user, code=first, password=original)
        request("reset", username=user, code=code, password=original)
        request("state", token, expected=401)
        request("reset", expected=400, username=user, code=code, password="abcdefgh")
        again = request("login", username=user, password=original)["session"]
        self.assertEqual(request("state", again)["profile"], dict(fields, hasCode=False))
