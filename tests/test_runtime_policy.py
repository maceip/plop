"""Work order B: authorization before any socket, exposure and retry budgets."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_exposure as exposure  # noqa: E402
import runtime_journal as journal  # noqa: E402
import runtime_policy as policy  # noqa: E402
import runtime_schemas as schemas  # noqa: E402
import runtime_state as state  # noqa: E402

ENGAGEMENT = "eng_0123456789abcdef"
RESOURCE = "res_0123456789abcdef"
GRANT = "grant_0123456789abcdef"


def resolver(mapping):
    def resolve(host, port):
        return mapping.get(f"{host}:{port}", [])
    return resolve


def request(**overrides):
    base = {
        "schema_version": 1, "engagement_id": ENGAGEMENT, "operation_id": "op_0123456789abcdef",
        "operator_request_id": "caller-request-1", "principal_id": "worker-a", "grant_id": GRANT,
        "operation": "http.request", "resource_id": RESOURCE, "credential_ref": None,
        "arguments": {"method": "GET", "url": "http://example.com:80/health"},
        "timeout_seconds": 30, "fence_token": 1,
    }
    base.update(overrides)
    return schemas.OperationRequest.from_dict(base)


class PolicyCase(unittest.TestCase):
    allow_private = False
    addresses = ("example.com:80",)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / ".sapper-control"
        self.state = state.RuntimeState(self.root).open()
        self.engagement = self.state.create_engagement(
            {"allow_private": self.allow_private}, {"policy": "test"}, engagement_id=ENGAGEMENT)
        self.resource = self.state.add_resource(self.engagement, self.addresses[0], resource_id=RESOURCE)
        self.state.create_grant(
            self.engagement, addresses=list(self.addresses),
            actions=[item.value for item in schemas.Operation],
            transport_profiles=("https_application", "native_ssh"), grant_id=GRANT)

    def tearDown(self):
        self.tmp.cleanup()

    def grant(self):
        return self.state.load_grant(GRANT)


class ScopeTests(PolicyCase):
    def test_out_of_scope_authority_denies_before_socket(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("must not resolve")):
            with self.assertRaisesRegex(policy.DestinationDenied, "outside grant"):
                policy.authorize_authority(self.state, self.grant(), "other.example:80",
                                           allow_private=False, resolver=resolver({}))
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("must not resolve")):
            with self.assertRaisesRegex(policy.DestinationDenied, "outside grant"):
                policy.authorize_authority(self.state, self.grant(), "example.com:8080",
                                           allow_private=False, resolver=resolver({}))

    def test_private_requires_engagement_authorization(self):
        with self.assertRaisesRegex(policy.DestinationDenied, "without operator authorization"):
            policy.authorize_authority(self.state, self.grant(), "example.com:80", allow_private=False,
                                       resolver=resolver({"example.com:80": ["10.0.0.5"]}))
        destination = policy.authorize_authority(self.state, self.grant(), "example.com:80",
                                                 allow_private=True,
                                                 resolver=resolver({"example.com:80": ["10.0.0.5"]}))
        self.assertEqual(destination.primary, "10.0.0.5")

    def test_multicast_and_unspecified_denied(self):
        for address in ("224.0.0.1", "0.0.0.0"):
            with self.subTest(address=address), self.assertRaises(policy.DestinationDenied):
                policy.authorize_authority(self.state, self.grant(), "example.com:80", allow_private=True,
                                           resolver=resolver({"example.com:80": [address]}))

    def test_allow_private_comes_from_stored_authorization_not_the_request(self):
        self.assertFalse(policy.engagement_allow_private(self.state, ENGAGEMENT))
        destination = policy.authorize_request(self.state, request(), self.grant(),
                                               resolver=resolver({"example.com:80": ["93.184.216.34"]}))
        self.assertEqual(destination.authority, "example.com:80")

    def test_redirect_checked_against_grant_before_following(self):
        destination = policy.authorize_redirect(self.state, self.grant(), "http://example.com:80/a",
                                                "/b", allow_private=False,
                                                resolver=resolver({"example.com:80": ["93.184.216.34"]}))
        self.assertEqual(destination.target, "/b")
        with self.assertRaisesRegex(policy.DestinationDenied, "outside grant"):
            policy.authorize_redirect(self.state, self.grant(), "http://example.com:80/a",
                                      "http://other.example:80/b", allow_private=False,
                                      resolver=resolver({"other.example:80": ["93.184.216.34"]}))


class TransportTests(PolicyCase):
    def test_undeclared_transport_denies_without_fallback(self):
        with self.assertRaisesRegex(policy.TransportDenied, "not authorized"):
            policy.check_transport(self.grant(), "mutual_tls_direct")
        with self.assertRaisesRegex(policy.TransportDenied, "no automatic fallback"):
            policy.check_transport(self.grant(), "dns_txt")
        self.assertEqual(policy.check_transport(self.grant(), "native_ssh"), "native_ssh")

    def test_permissions_are_explicit(self):
        grant = self.grant()
        with self.assertRaisesRegex(policy.PermissionDenied, "discovery"):
            policy.require_discovery(grant)
        with self.assertRaisesRegex(policy.PermissionDenied, "forwarding"):
            policy.require_forwarding(grant)
        with self.assertRaisesRegex(policy.PermissionDenied, "persistence"):
            policy.require_persistence(grant)

    def test_transport_cost_declares_observable_characteristics(self):
        cost = policy.transport_cost("native_ssh")
        self.assertEqual(cost["idle_beacons"], 0)
        self.assertIn("ssh banner and handshake", cost["observable_characteristics"])


class ExposureTests(PolicyCase):
    def test_retry_window_is_bounded_and_never_infinite(self):
        budgets = schemas.BudgetPolicy.from_mapping({"max_retry_attempts_per_window": 3,
                                                     "initial_backoff_seconds": 10,
                                                     "max_backoff_seconds": 60})
        ledger = exposure.ExposureLedger(self.state)
        delays = [ledger.schedule_retry(GRANT, "example.com:80", budgets=budgets, attempt=n).delay_seconds
                  for n in range(3)]
        self.assertEqual(delays, [10.0, 20.0, 40.0])
        final = ledger.schedule_retry(GRANT, "example.com:80", budgets=budgets, attempt=3)
        self.assertFalse(final.allowed)
        self.assertIn("exhausted", final.reason)

    def test_budget_consumption_persists_across_reopen(self):
        ledger = exposure.ExposureLedger(self.state)
        ledger.consume(GRANT, "http_requests", 2)
        reopened = state.RuntimeState(self.root).open()
        self.assertEqual(reopened.budget_remaining(GRANT, "http_requests"), 190)
        ledger2 = exposure.ExposureLedger(reopened)
        self.assertTrue(ledger2.try_consume(GRANT, "tcp_connections", 64))
        self.assertFalse(ledger2.try_consume(GRANT, "tcp_connections", 1))
        self.assertEqual(ledger2.remaining(GRANT, "tcp_connections"), 0)

    def test_exhaustion_is_a_typed_denial(self):
        self.state.create_grant(self.engagement, addresses=["example.com:80"], actions=["http.request"],
                                budgets={"http_requests": 1}, grant_id="grant_eeeeeeeeeeeeeeee")
        ledger = exposure.ExposureLedger(self.state)
        ledger.consume("grant_eeeeeeeeeeeeeeee", "http_requests")
        with self.assertRaisesRegex(state.BudgetExhausted, "budget exhausted"):
            ledger.consume("grant_eeeeeeeeeeeeeeee", "http_requests")

    def test_exposure_declaration_has_no_universal_counter(self):
        declaration = exposure.exposure_declaration(schemas.BudgetPolicy())
        self.assertIsNone(declaration["universal_request_counter"])
        self.assertIn("remote_jobs", declaration["counters"])


class JournalTests(PolicyCase):
    def test_secret_values_are_redacted_and_bounded(self):
        log = journal.Journal(self.root)
        log.record("auth", {"username": "operator", "password": "hunter2",
                            "token": "abc", "note": "x" * 5000})
        entry = next(log.events())
        payload = entry["payload"]
        self.assertEqual(payload["username"], "operator")
        self.assertNotIn("hunter2", str(payload))
        self.assertTrue(payload["password"]["redacted"])
        self.assertLessEqual(len(payload["note"]), journal.MAX_STRING)

    def test_oversized_event_is_truncated(self):
        log = journal.Journal(self.root)
        log.record("big", {f"k{index}": "v" * 1000 for index in range(200)})
        raw = log.path.read_text(encoding="utf-8").strip().splitlines()[0]
        self.assertLessEqual(len(raw.encode("utf-8")), journal.MAX_EVENT_BYTES + 64)


if __name__ == "__main__":
    unittest.main()
