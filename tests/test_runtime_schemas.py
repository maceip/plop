"""Work order A: immutable request/response contracts and state machines."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_schemas as schemas  # noqa: E402


def request(**overrides):
    base = {
        "schema_version": 1,
        "engagement_id": "eng_0123456789abcdef",
        "operation_id": "op_0123456789abcdef",
        "operator_request_id": "caller-request-1",
        "principal_id": "worker-a",
        "grant_id": "grant_0123456789abcdef",
        "operation": "http.request",
        "resource_id": "res_0123456789abcdef",
        "credential_ref": None,
        "arguments": {"method": "GET", "url": "http://example.com:80/health"},
        "timeout_seconds": 30,
        "fence_token": 1,
    }
    base.update(overrides)
    return base


class RequestSchemaTests(unittest.TestCase):
    def test_round_trip_and_digest_excludes_fence(self):
        parsed = schemas.OperationRequest.from_dict(request())
        again = schemas.OperationRequest.from_dict(request(fence_token=9))
        self.assertEqual(parsed.operation, schemas.Operation.HTTP_REQUEST)
        self.assertEqual(parsed.intent_digest(), again.intent_digest())
        rest = schemas.OperationRequest.from_dict(parsed.to_dict())
        self.assertEqual(rest, parsed)

    def test_digest_changes_with_arguments(self):
        first = schemas.OperationRequest.from_dict(request())
        second = schemas.OperationRequest.from_dict(request(arguments={"method": "GET",
                                                                      "url": "http://example.com:80/other"}))
        self.assertNotEqual(first.intent_digest(), second.intent_digest())

    def test_unknown_and_missing_fields_are_rejected(self):
        with self.assertRaisesRegex(schemas.SchemaError, "unknown request fields"):
            schemas.OperationRequest.from_dict({**request(), "surprise": 1})
        broken = request()
        del broken["grant_id"]
        with self.assertRaisesRegex(schemas.SchemaError, "missing request fields"):
            schemas.OperationRequest.from_dict(broken)

    def test_operation_specific_arguments_are_exact(self):
        with self.assertRaisesRegex(schemas.SchemaError, "does not accept arguments"):
            schemas.OperationRequest.from_dict(request(arguments={
                "method": "GET", "url": "http://example.com:80/", "redirects": True}))
        with self.assertRaisesRegex(schemas.SchemaError, "requires arguments"):
            schemas.OperationRequest.from_dict(request(arguments={"method": "GET"}))
        with self.assertRaisesRegex(schemas.SchemaError, "common verb"):
            schemas.OperationRequest.from_dict(request(arguments={
                "method": "get", "url": "http://example.com:80/"}))

    def test_schema_version_and_identity_validation(self):
        with self.assertRaisesRegex(schemas.SchemaError, "unsupported schema_version"):
            schemas.OperationRequest.from_dict(request(schema_version=2))
        with self.assertRaisesRegex(schemas.SchemaError, "engagement_id must look like"):
            schemas.OperationRequest.from_dict(request(engagement_id="nope"))
        with self.assertRaisesRegex(schemas.SchemaError, "unknown operation"):
            schemas.OperationRequest.from_dict(request(operation="ftp.get"))
        with self.assertRaisesRegex(schemas.SchemaError, "operator_request_id"):
            schemas.OperationRequest.from_dict(request(operator_request_id="bad key"))

    def test_unsupported_transport_never_falls_back(self):
        with self.assertRaisesRegex(schemas.SchemaError, "no automatic fallback"):
            schemas.transport_profile("dns_txt")
        self.assertEqual(schemas.transport_profile("native_ssh").idle_beacons, 0)
        self.assertTrue(schemas.transport_profile("https_application").application_conformance_required)

    def test_redaction_hides_body_and_headers(self):
        request_body = schemas.OperationRequest.from_dict(request(arguments={
            "method": "POST", "url": "http://example.com:80/login",
            "headers": {"Cookie": "session=secret"}, "body": "password=hunter2"}))
        redacted = request_body.redacted()
        self.assertNotIn("body", redacted["arguments"])
        self.assertNotIn("headers", redacted["arguments"])
        self.assertEqual(redacted["arguments"]["body_bytes"], len(b"password=hunter2"))
        self.assertEqual(redacted["arguments"]["header_names"], ["Cookie"])
        self.assertNotIn("hunter2", repr(redacted))

    def test_strict_json_rejects_duplicates_and_nan(self):
        with self.assertRaisesRegex(schemas.SchemaError, "duplicate JSON key"):
            schemas.loads_strict('{"a": 1, "a": 2}')
        with self.assertRaisesRegex(schemas.SchemaError, "non-finite"):
            schemas.loads_strict('{"a": NaN}')

    def test_authority_canonicalization(self):
        self.assertEqual(schemas.canonical_authority("Example.COM.:443"), ("example.com", 443))
        self.assertEqual(schemas.canonical_authority("[::1]:8080"), ("::1", 8080))
        for bad in ("example.com", "example.com:0", "a/b:80", "http://a:80", "a:80?x"):
            with self.subTest(bad=bad), self.assertRaises(schemas.SchemaError):
                schemas.canonical_authority(bad)

    def test_url_requires_explicit_port_and_no_userinfo(self):
        self.assertEqual(schemas.parse_url_authority("https://example.com:8443/a?b=c"),
                         ("example.com", 8443, "/a?b=c", "https"))
        for bad in ("https://example.com/a", "https://u:p@example.com:443/", "https://example.com:443/#x"):
            with self.subTest(bad=bad), self.assertRaises(schemas.SchemaError):
                schemas.parse_url_authority(bad)

    def test_budget_policy_rejects_unknown_and_bad_values(self):
        with self.assertRaisesRegex(schemas.SchemaError, "unknown budget keys"):
            schemas.BudgetPolicy.from_mapping({"http_requests": 4, "requests": 4})
        with self.assertRaisesRegex(schemas.SchemaError, "non-negative integer"):
            schemas.BudgetPolicy.from_mapping({"http_requests": -1})
        with self.assertRaisesRegex(schemas.SchemaError, "at least 1"):
            schemas.BudgetPolicy.from_mapping({"tcp_connections": 0})
        policy = schemas.BudgetPolicy.from_mapping({"http_requests": 7})
        self.assertEqual(policy.limit_for("http_requests"), 7)
        with self.assertRaisesRegex(schemas.SchemaError, "unknown budget class"):
            policy.limit_for("scans")

    def test_state_transitions_forbid_shortcuts(self):
        self.assertNotIn("complete", schemas.OPERATION_TRANSITIONS["submitted"])
        self.assertIn("evidence_recorded", schemas.OPERATION_TRANSITIONS["submitted"])
        self.assertEqual(schemas.CHANNEL_TRANSITIONS["revoked"], frozenset())
        self.assertIn("removed", schemas.INSTALLATION_TRANSITIONS["revoked"])
        self.assertEqual(schemas.ARTIFACT_TRANSITIONS["removed"], frozenset())


if __name__ == "__main__":
    unittest.main()
