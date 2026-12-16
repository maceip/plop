"""Work order D: standard adapters and per-access session state."""
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_adapters as adapters  # noqa: E402
from runtime_schemas import OperationRequest  # noqa: E402
from runtime_state import RuntimeState  # noqa: E402


class Target(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *_args):
        pass

    def _send(self, body, *, status=200, headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).requests.append((self.command, self.path, dict(self.headers)))
        if self.path == "/redirect":
            return self._send(b"", status=302, headers={"Location": "/private"})
        if self.path == "/private":
            return self._send(b"private")
        return self._send(b"public")

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        type(self).requests.append((self.command, self.path, dict(self.headers), body))
        self._send(b"posted:" + body)


class AdapterCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = RuntimeState(Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "adapters"},
            engagement_id="eng_0123456789abcdef")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.resource = self.state.add_resource(
            self.engagement, f"127.0.0.1:{self.port}")
        self.grant = self.state.create_grant(
            self.engagement, addresses=[f"127.0.0.1:{self.port}"],
            actions=["http.request", "tcp.connect"],
            transport_profiles=["https_application"],
            grant_id="grant_0123456789abcdef")
        Target.requests = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, **overrides):
        base = {
            "schema_version": 1, "engagement_id": self.engagement,
            "operation_id": "op_0123456789abcdef",
            "operator_request_id": "req-1", "principal_id": "worker-a",
            "grant_id": self.grant, "operation": "http.request",
            "resource_id": self.resource, "credential_ref": None,
            "arguments": {"method": "GET",
                           "url": f"http://127.0.0.1:{self.port}/"},
            "timeout_seconds": 5, "fence_token": 1,
        }
        base.update(overrides)
        return OperationRequest.from_dict(base)

    def test_cookie_state_is_per_access_session(self):
        sessions = adapters.SessionStore()
        first = sessions.create("first", "account-a")
        second = sessions.create("second", "account-b")
        first.cookies.store(
            f"http://127.0.0.1:{self.port}/login",
            ["session=alpha; Path=/; Max-Age=100"])
        second.cookies.store(
            f"http://127.0.0.1:{self.port}/login",
            ["session=beta; Path=/; Max-Age=100"])
        one = adapters.StandardAdapters(self.state).http_request(
            self.request(), session=first)
        two = adapters.StandardAdapters(self.state).http_request(
            self.request(), session=second)
        self.assertEqual(one.request_headers["Cookie"], "session=alpha")
        self.assertEqual(two.request_headers["Cookie"], "session=beta")

    def test_redirect_is_validated_but_not_automatically_followed(self):
        result = adapters.StandardAdapters(self.state).http_request(
            self.request(arguments={"method": "GET",
                                    "url": f"http://127.0.0.1:{self.port}/redirect"}))
        self.assertEqual(result.redirect, "/private")
        self.assertTrue(result.redirect_url.endswith("/private"))
        self.assertEqual([item[1] for item in Target.requests], ["/redirect"])

    def test_request_is_bound_to_authorized_address(self):
        result = adapters.StandardAdapters(self.state).http_request(
            self.request(), destination=None)
        self.assertEqual(result.status, 200)
        self.assertIn("SapperCore/1.0", Target.requests[0][2]["User-Agent"])

    def test_tcp_probe_consumes_one_measured_operation(self):
        request = self.request(operation="tcp.connect",
                               arguments={"authority": f"127.0.0.1:{self.port}"})
        result = adapters.StandardAdapters(self.state).tcp_connect(
            request, payload=b"ping")
        self.assertEqual(result.budget_class, "tcp_connections")
        self.assertGreaterEqual(result.response_bytes, 0)

    def test_session_cookie_expiry(self):
        jar = adapters.CookieJar()
        url = f"http://127.0.0.1:{self.port}/"
        jar.store(url, ["sid=old; Path=/; Max-Age=1"], now=100.0)
        self.assertEqual(jar.header_for(url, now=100.5), "sid=old")
        self.assertIsNone(jar.header_for(url, now=102.0))


if __name__ == "__main__":
    unittest.main()
