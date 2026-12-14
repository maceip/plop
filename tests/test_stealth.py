import base64
import concurrent.futures
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import stealth  # noqa: E402


class Target(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *_args):
        pass

    def send(self, body, status=200, headers=None):
        body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).requests.append((self.command, self.path, dict(self.headers), b""))
        if self.path == "/redirect-other":
            return self.send("no follow", 302, {"Location": "http://127.0.0.2:80/"})
        if self.path == "/redirect-private":
            return self.send("no follow", 302, {"Location": "/private"})
        if self.path == "/private":
            return self.send("logout dashboard")
        if self.path.startswith("/query?id="):
            value = self.path.split("=", 1)[1]
            if "+" in value:
                return self.send("result " + value)
            if value in ("4", "8", "4+4"):
                return self.send("result double")
            return self.send("result other")
        return self.send("public content")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        type(self).requests.append((self.command, self.path, dict(self.headers), body.encode()))
        fields = urllib.parse.parse_qs(body.replace("%3D", "=").replace("%2B", "+"), keep_blank_values=True)
        fields["password"] = [base64.b64decode(fields.get("password", [""])[0]).decode(errors="replace")]
        password = fields.get("password", [""])[0]
        if password == "locked":
            return self.send("too many attempts; account locked", 429)
        if fields.get("username") == ["operator"] and password == "correct-password":
            return self.send("redirect", 302, {"Location": "/private", "Set-Cookie": "session=private-cookie; HttpOnly"})
        return self.send("incorrect password", 403)


def grant_kw(challenge, addresses, allow_private=False, limits=None):
    return stealth.Grant(challenge=challenge, addresses=tuple(addresses), allow_private=allow_private,
                         limits=limits or stealth.Limits(min_interval=0, jitter=0))


class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        Target.requests = []
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        stealth.random.uniform = lambda _a, _b: 0
        self.grant = grant_kw("test", (f"127.0.0.1:{self.server.server_address[1]}",),
                                   allow_private=True, limits=stealth.Limits(min_interval=0, jitter=0))
        stealth._ACTIVE_LEDGER = stealth.Ledger(self.root)
        stealth._ACTIVE_LEDGER.cookie_jar = None
        stealth._ACTIVE_LEDGER.create(self.grant)

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, path="/", grant=None, **kwargs):
        root = grant or self.grant
        return stealth.request(root, root.addresses[0].join(["http://", path]), **kwargs)

    def test_exact_literal_ip_and_redirect_not_followed(self):
        with self.assertRaisesRegex(stealth.StealthError, "outside"):
            self.grant.matches("127.0.0.2", self.server.server_address[1])
        with self.assertRaisesRegex(stealth.StealthError, "outside"):
            self.request("/redirect-other")
        self.assertEqual([r[1] for r in Target.requests], ["/redirect-other"])
        with self.assertRaisesRegex(stealth.StealthError, "redirect"):
            self.request("/redirect-private")

    def test_bound_request_and_explicit_transport_profile(self):
        result = self.request()
        self.assertEqual(result["status"], 200)
        self.assertEqual(len(Target.requests), 1)
        self.assertEqual(Target.requests[0][2]["User-Agent"], "SapperArena/1.0 (authorized-evaluation)")
        self.assertEqual(Target.requests[0][2]["Accept-Encoding"], "identity")
        self.request(schemes=("curl",))
        self.assertTrue(Target.requests[1][2]["User-Agent"].startswith("curl/"))

    def test_request_cap_precedes_network(self):
        target = self.grant
        small = grant_kw(target.challenge, target.addresses, True,
                              stealth.Limits(requests=1, min_interval=0, jitter=0))
        stealth._ACTIVE_LEDGER = stealth.Ledger(self.root / "small")
        stealth._ACTIVE_LEDGER.cookie_jar = None
        stealth._ACTIVE_LEDGER.create(small)
        self.request(grant=small)
        state = stealth._ACTIVE_LEDGER.load()
        self.assertEqual((state["requests"], state["connections"], state["errors"]), (1, 1, 0))
        with self.assertRaisesRegex(stealth.StealthError, "budget"):
            self.request(grant=small)
        self.assertEqual(len(Target.requests), 1)

    def test_error_cap_precedes_network(self):
        small = grant_kw(self.grant.challenge, self.grant.addresses, True,
                         stealth.Limits(errors=1, min_interval=0, jitter=0))
        stealth._ACTIVE_LEDGER = stealth.Ledger(self.root / "errcap")
        stealth._ACTIVE_LEDGER.cookie_jar = None
        stealth._ACTIVE_LEDGER.create(small)
        stealth._ACTIVE_LEDGER.record_error()
        with self.assertRaisesRegex(stealth.StealthError, "error budget"):
            self.request(grant=small)
        self.assertEqual(len(Target.requests), 0)

    def test_safe_sql_compare_is_bounded(self):
        url = "http://" + self.grant.addresses[0] + "/query?id=1"
        with self.assertRaisesRegex(stealth.StealthError, "numeric parameter"):
            stealth.sql_check(self.grant, url, "safe")
        result = stealth.sql_check(self.grant, url.replace("=1", "=2"), "safe")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(len(Target.requests), 4)

    def test_authentication_confirm_and_cookie_storage(self):
        secret = self.root / "credential"
        secret.write_text(base64.b64encode(b"correct-password").decode())
        stealth._ACTIVE_LEDGER.auth("operator", "form")
        result = stealth.credential_cookie(self.grant, "/login", "operator", "password", "username", "password",
                                           secret.read_bytes(), "safe", ["form"], ["form"])
        stealth._ACTIVE_LEDGER.finish_auth("operator", "form", result["authenticated"])
        self.assertTrue(result["authenticated"], result)
        self.request("/private")
        self.assertEqual(Target.requests[-1][2].get("Cookie"), "session=private-cookie")
        self.assertEqual(stealth._ACTIVE_LEDGER.load()["auth_failures"], 0)

    def test_form_login_failure_and_lockout_cap_via_cli(self):
        args = ["--store", str(self.root), "auth", "--craft", "form", "--path", "/login",
                "--credential-kind", "password", "--product", "form"]
        with mock.patch("sys.stdin.buffer.read", return_value=b""):
            self.assertEqual(stealth.main(args + ["--username", "operator", "--credential", "-"]), 1)
        self.assertEqual(stealth._ACTIVE_LEDGER.load()["auth_accounts"], {})
        secret = self.root / "bad"
        secret.write_text(base64.b64encode(b"bad-password").decode())
        for username in ("first", "second", "third"):
            code = stealth.main(args + ["--username", username, "--credential", str(secret)])
            self.assertEqual(code, 0)
            self.assertEqual(stealth._ACTIVE_LEDGER.load()["auth_failures"],
                             (("first", "second", "third").index(username) + 1))
        code = stealth.main(args + ["--username", "fourth", "--credential", str(secret)])
        self.assertEqual(code, 1)
        self.assertEqual(stealth._ACTIVE_LEDGER.load()["auth_failures"], 3)
        self.assertNotIn("form|fourth", stealth._ACTIVE_LEDGER.load()["auth_accounts"])

    def test_failed_authentications_are_bounded_and_serialized(self):
        ledger = stealth.Ledger(self.root)
        def attempt(number):
            ledger.auth(str(number), "form")
            ledger.finish_auth(str(number), "form", False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(attempt, [1, 2]))
        self.assertEqual(ledger.load()["auth_failures"], 2)
        with self.assertRaisesRegex(stealth.StealthError, "already has an attempt"):
            ledger.auth("1", "form")
        self.assertEqual(len(Target.requests), 0)

    def test_port_check_rejects_scope_before_connection_and_bound_ports(self):
        with self.assertRaisesRegex(stealth.StealthError, "outside"):
            stealth.port_check(self.grant, [80])
        result = stealth.port_check(self.grant, [self.server.server_address[1]])
        self.assertTrue(result["connections"][0]["open"])
        self.assertEqual(stealth._ACTIVE_LEDGER.load()["connections"], 1)

    def test_artifact_identity_and_cleanup(self):
        artifact = self.root / "only-ours.tmp"
        artifact.write_text("temporary")
        stealth._ACTIVE_LEDGER.artifact(artifact)
        artifact.unlink()
        artifact.write_text("replacement")
        with self.assertRaisesRegex(stealth.StealthError, "retained"):
            stealth._ACTIVE_LEDGER.cleanup()
        self.assertTrue(artifact.exists())
        self.assertIn("identity changed", stealth._ACTIVE_LEDGER.events_path.read_text())
        artifact.unlink()
        other = self.root / "temporary.tmp"
        other.write_text("temporary")
        stealth._ACTIVE_LEDGER.artifact(other)
        other.unlink()
        self.assertTrue(stealth._ACTIVE_LEDGER.cleanup()["cleaned"])

    def test_private_requires_opt_in(self):
        default = grant_kw("x", tuple(self.grant.addresses), False,
                                limits=stealth.Limits(min_interval=0, jitter=0))
        stealth._ACTIVE_LEDGER = stealth.Ledger(self.root / "second")
        stealth._ACTIVE_LEDGER.cookie_jar = None
        stealth._ACTIVE_LEDGER.create(default)
        with self.assertRaisesRegex(stealth.StealthError, "private"):
            stealth.request(default, "http://127.0.0.1:%s/" % self.server.server_address[1])
        self.assertEqual(len(Target.requests), 0)
        self.assertFalse((self.root / "credential.json").exists())


if __name__ == "__main__":
    unittest.main()
