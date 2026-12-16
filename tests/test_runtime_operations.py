"""Work order E/F: one operation dispatcher and durable evidence."""
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_operations as operations  # noqa: E402
import runtime_state as state_module  # noqa: E402
from runtime_adapters import StandardAdapters  # noqa: E402


class Target(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *_args):
        pass

    def do_GET(self):
        type(self).requests.append(self.path)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class DispatcherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = state_module.RuntimeState(
            Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "dispatcher"},
            engagement_id="eng_0123456789abcdef")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.resource = self.state.add_resource(
            self.engagement, f"127.0.0.1:{self.port}")
        self.grant = self.state.create_grant(
            self.engagement, addresses=[f"127.0.0.1:{self.port}"],
            actions=["http.request"],
            transport_profiles=["https_application"],
            grant_id="grant_0123456789abcdef")
        self.fence = self.state.acquire_lease(
            "worker-a", self.engagement, ttl_seconds=60)
        Target.requests = []
        self.dispatcher = operations.OperationDispatcher(
            self.state, adapters=StandardAdapters(self.state))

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
                           "url": f"http://127.0.0.1:{self.port}/health"},
            "timeout_seconds": 5, "fence_token": self.fence,
        }
        base.update(overrides)
        return state_module.OperationRequest.from_dict(base)

    def test_submit_is_idempotent_and_has_evidence(self):
        request = self.request()
        first = self.dispatcher.submit(request)
        self.assertTrue(first.created)
        self.assertEqual(first.status, "complete")
        second = self.dispatcher.submit(request)
        self.assertFalse(second.created)
        self.assertEqual(second.status, "complete")
        self.assertEqual(len(Target.requests), 1)
        status = self.dispatcher.status(request.operation_id)
        self.assertTrue(status["terminal"])
        self.assertEqual(len(status["observations"]), 1)
        self.assertEqual(len(status["attempts"]), 1)
        self.assertEqual(status["attempts"][0]["dispatch_state"], "result")

    def test_stale_fence_cannot_submit(self):
        stale = self.fence
        self.state.acquire_lease("worker-b", self.engagement, ttl_seconds=60)
        request = self.request(fence_token=stale)
        with self.assertRaises(state_module.LeaseError):
            context = operations.OperationContext(
                principal_id="worker-a", engagement_id=self.engagement,
                grant_id=self.grant, resource_id=self.resource,
                fence_token=stale)
            self.dispatcher.submit(request, context=context)
        self.assertEqual(len(Target.requests), 0)

    def test_recover_pending_marks_uncertain_and_never_replays(self):
        request = self.request()
        submitted = self.state.submit_operation(request)
        sequence = self.state.begin_attempt(submitted.operation_id)
        recovered = self.dispatcher.recover_pending()
        self.assertEqual(recovered[0]["status"], "uncertain")
        self.assertEqual(len(Target.requests), 0)
        status = self.dispatcher.status(request.operation_id)
        self.assertEqual(status["status"], "uncertain")
        self.assertEqual(status["attempts"][0]["sequence"], sequence)

    def test_exposure_counters_survive_reopen(self):
        request = self.request()
        self.dispatcher.submit(request)
        first = self.state.budget_remaining(self.grant, "http_requests")
        reopened = state_module.RuntimeState(
            Path(self.tmp.name) / "state").open()
        self.assertEqual(reopened.budget_remaining(
            self.grant, "http_requests"), first)
        self.assertEqual(first, 191)

    def test_shutdown_reports_outstanding(self):
        request = self.request()
        self.state.submit_operation(request)
        self.state.begin_attempt(request.operation_id)
        result = self.dispatcher.engage_shutdown(
            self.engagement, reason="test")
        self.assertTrue(result["frozen"])
        self.assertEqual(result["outstanding"][0]["operation_id"],
                         request.operation_id)


if __name__ == "__main__":
    unittest.main()
