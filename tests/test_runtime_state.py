"""Work order A: transactional state, idempotency, leases, recovery, migration."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_schemas as schemas  # noqa: E402
import runtime_state as state  # noqa: E402


ENGAGEMENT = "eng_0123456789abcdef"
RESOURCE = "res_0123456789abcdef"
GRANT = "grant_0123456789abcdef"


def request(**overrides):
    base = {
        "schema_version": 1,
        "engagement_id": ENGAGEMENT,
        "operation_id": "op_0123456789abcdef",
        "operator_request_id": "caller-request-1",
        "principal_id": "worker-a",
        "grant_id": GRANT,
        "operation": "http.request",
        "resource_id": RESOURCE,
        "credential_ref": None,
        "arguments": {"method": "GET", "url": "http://example.com:80/health"},
        "timeout_seconds": 30,
        "fence_token": 1,
    }
    base.update(overrides)
    return schemas.OperationRequest.from_dict(base)


class StateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / ".sapper-control"
        self.state = state.RuntimeState(self.root).open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"policy": "test"}, engagement_id=ENGAGEMENT)
        self.state.add_resource(self.engagement, "example.com:80", resource_id=RESOURCE)
        self.state.create_grant(
            self.engagement, addresses=["example.com:80"],
            actions=[schemas.Operation.HTTP_REQUEST.value, schemas.Operation.TCP_CONNECT.value],
            transport_profiles=("https_application",), grant_id=GRANT)

    def tearDown(self):
        self.tmp.cleanup()


class IdempotencyTests(StateCase):
    def test_repeat_request_returns_the_same_operation(self):
        first = self.state.submit_operation(request())
        self.assertTrue(first.created)
        again = self.state.submit_operation(request())
        self.assertFalse(again.created)
        self.assertEqual(again.operation_id, first.operation_id)
        with self.state._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0]
        self.assertEqual(count, 1)

    def test_conflicting_digest_is_rejected(self):
        self.state.submit_operation(request())
        with self.assertRaises(state.IdempotencyConflict):
            self.state.submit_operation(request(arguments={
                "method": "GET", "url": "http://example.com:80/other"}))

    def test_operation_lifecycle_never_shortcuts_complete(self):
        submitted = self.state.submit_operation(request())
        sequence = self.state.begin_attempt(submitted.operation_id)
        with self.assertRaisesRegex(state.StateError, "illegal operation transition"):
            self.state.transition_operation(submitted.operation_id, "complete", expected=("submitted",))
        self.state.complete_attempt(submitted.operation_id, sequence, result_ref="obs_1")
        self.state.complete_operation(submitted.operation_id)
        self.assertEqual(self.state.operation(submitted.operation_id)["status"], "complete")

    def test_disconnect_becomes_uncertain_and_never_reexecutes(self):
        submitted = self.state.submit_operation(request())
        sequence = self.state.begin_attempt(submitted.operation_id)
        self.state.fail_attempt(submitted.operation_id, sequence, error_code="timeout", uncertain=True)
        row = self.state.operation(submitted.operation_id)
        self.assertEqual(row["status"], "uncertain")
        with self.assertRaisesRegex(state.StateError, "cannot dispatch"):
            self.state.begin_attempt(submitted.operation_id)


class LeaseTests(StateCase):
    def test_stale_fence_cannot_complete_operation(self):
        first = self.state.acquire_lease("worker-a", self.engagement, ttl_seconds=60)
        second = self.state.acquire_lease("worker-b", self.engagement, ttl_seconds=60)
        self.assertGreater(second, first)
        self.state.check_lease("worker-b", self.engagement, second)
        with self.assertRaisesRegex(state.LeaseError, "stale fence"):
            self.state.check_lease("worker-b", self.engagement, first)
        with self.assertRaisesRegex(state.LeaseError, "holding a stale fence"):
            self.state.release_lease("worker-b", self.engagement, first)

    def test_expired_lease_is_rejected(self):
        token = self.state.acquire_lease("worker-a", self.engagement, ttl_seconds=1, now=100.0)
        with self.assertRaisesRegex(state.LeaseError, "expired"):
            self.state.check_lease("worker-a", self.engagement, token, now=200.0)

    def test_fence_token_is_monotonic(self):
        low = self.state.fence_token("object-x")
        high = self.state.fence_token("object-x")
        self.assertGreater(high, low)


class AuthorizationTests(StateCase):
    def test_unknown_grant_and_out_of_scope_resource_deny(self):
        with self.assertRaisesRegex(state.AuthorizationError, "not part of engagement"):
            self.state.grant_object(self.engagement, "grant_missing00000000",
                                    "res_0123456789abcdef", schemas.Operation.HTTP_REQUEST,
                                    credential_ref=None)
        other = self.state.add_resource(self.engagement, "example.com:8080", resource_id="res_aaaaaaaaaaaaaaaa")
        self.state.create_grant(self.engagement, addresses=["example.com:8080"], actions=["tcp.connect"],
                                grant_id="grant_bbbbbbbbbbbbbbbb")
        with self.assertRaisesRegex(state.AuthorizationError, "does not authorize http.request"):
            self.state.grant_object(self.engagement, "grant_bbbbbbbbbbbbbbbb", other,
                                    schemas.Operation.HTTP_REQUEST, credential_ref=None)

    def test_revoked_grant_denies_and_blocks_submission(self):
        self.state.revoke_grant("grant_0123456789abcdef")
        with self.assertRaisesRegex(state.AuthorizationError, "revoked"):
            self.state.submit_operation(request())
        with self.state._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_expired_grant_denies_before_effect(self):
        self.state.create_grant(self.engagement, addresses=["example.com:80"], actions=["http.request"],
                                grant_id="grant_cccccccccccccccc", expires_at=50.0)
        with self.assertRaisesRegex(state.AuthorizationError, "expired"):
            self.state.grant_object(self.engagement, "grant_cccccccccccccccc",
                                    "res_0123456789abcdef", schemas.Operation.HTTP_REQUEST,
                                    credential_ref=None, now=100.0)

    def test_credential_must_belong_and_not_be_revoked(self):
        with self.state._transaction() as conn:
            conn.execute("INSERT INTO credentials(id, engagement_id, secret_ref, account_ref) "
                         "VALUES ('cred_0123456789abcdef', ?, 'env:TOKEN', 'acct')", (self.engagement,))
        self.state.create_grant(
            self.engagement, addresses=["example.com:80"], actions=["http.request"],
            grant_id="grant_dddddddddddddddd")
        self.state.grant_object(self.engagement, "grant_dddddddddddddddd", "res_0123456789abcdef",
                                schemas.Operation.HTTP_REQUEST, credential_ref="cred_0123456789abcdef")
        with self.assertRaisesRegex(state.AuthorizationError, "unknown credential|not part"):
            self.state.grant_object(self.engagement, "grant_dddddddddddddddd", "res_0123456789abcdef",
                                    schemas.Operation.HTTP_REQUEST, credential_ref="cred_missing00000000")
        with self.state._transaction() as conn:
            conn.execute("UPDATE credentials SET revoked_at=1.0 WHERE id='cred_0123456789abcdef'")
        with self.assertRaisesRegex(state.AuthorizationError, "revoked"):
            self.state.grant_object(self.engagement, "grant_dddddddddddddddd", "res_0123456789abcdef",
                                    schemas.Operation.HTTP_REQUEST, credential_ref="cred_0123456789abcdef")


class RecoveryTests(StateCase):
    def test_restart_retains_state_and_pending_becomes_uncertain(self):
        submitted = self.state.submit_operation(request())
        self.state.begin_attempt(submitted.operation_id)
        reopened = state.RuntimeState(self.root).open()
        self.assertEqual(reopened.operation(submitted.operation_id)["status"], "submitted")
        recovered = reopened.recover_pending()
        self.assertEqual(recovered, [submitted.operation_id])
        row = reopened.operation(submitted.operation_id)
        self.assertEqual(row["status"], "uncertain")
        self.assertIn("interrupted", row["uncertainty_reason"])

    def test_foreign_keys_and_integrity_are_enforced(self):
        with self.assertRaises(Exception):
            with self.state._transaction() as conn:
                conn.execute("INSERT INTO operations(id, engagement_id, grant_id, resource_id, principal_id, "
                             "operator_request_id, operation, request_json, request_digest, status, fence_token, "
                             "budget_class, current_attempt, created_at) VALUES "
                             "('op_badbadbadbadbad','eng_missing','grant_0123456789abcdef',"
                             "'res_0123456789abcdef','w','r','http.request','{}','d','authorized',1,"
                             "'http_requests',0,0.0)")
        new = state.RuntimeState(self.root).open()
        new.integrity_check()


class MigrationTests(StateCase):
    def test_legacy_counters_become_history_not_a_reset(self):
        store = Path(self.tmp.name) / ".sapper"
        store.mkdir()
        legacy = {
            "challenge": "c1", "addresses": ["example.com:80"], "profile": "bounded",
            "allow_private": False,
            "limits": {"requests": 5, "connections": 2, "errors": 3, "auth_failures": 3,
                       "response_bytes": 4096, "timeout": 10.0, "min_interval": 0.0, "jitter": 0.0},
            "requests": 3, "connections": 1, "errors": 0, "auth_failures": 1,
            "auth_accounts": {}, "auth_attempts": [], "artifacts": {},
            "session_cookies": ["session=secret"], "next_at": 0,
        }
        (store / "stealth-state.json").write_text(json.dumps(legacy), encoding="utf-8")
        summary = self.state.migrate_legacy_stealth(store, approval_ref="operator:test")
        self.assertEqual(summary["historical_usage"]["http_requests"], 3)
        grant_id = summary["grant_id"]
        self.assertEqual(self.state.budget_remaining(grant_id, "http_requests"), 2)
        self.assertEqual(self.state.budget_remaining(grant_id, "tcp_connections"), 1)
        again = self.state.migrate_legacy_stealth(store, approval_ref="operator:test")
        self.assertEqual(again, summary)
        with self.state._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0], 2)

    def test_migration_requires_a_readable_state(self):
        store = Path(self.tmp.name) / "missing"
        store.mkdir()
        with self.assertRaisesRegex(state.StateError, "cannot read legacy"):
            self.state.migrate_legacy_stealth(store, approval_ref="operator:test")


class ObservationTests(StateCase):
    def test_observation_and_artifact_lifecycle(self):
        observation = self.state.record_observation(
            source="test", structured={"status": 200, "token": "secret"},
            safety_label="redacted")
        self.assertTrue(observation.startswith("obs_"))
        artifact = self.state.add_artifact(kind="temp-file", operation_id=None)
        self.state.update_artifact(artifact, "removed", removal_result="unlinked")
        with self.assertRaisesRegex(state.StateError, "illegal artifact transition"):
            self.state.update_artifact(artifact, "created")

    def test_unknown_observation_operation_is_rejected(self):
        with self.assertRaisesRegex(state.StateError, "unknown operation"):
            self.state.record_observation(source="test", structured={}, safety_label="public",
                                          operation_id="op_ffffffffffffffff")


if __name__ == "__main__":
    unittest.main()
