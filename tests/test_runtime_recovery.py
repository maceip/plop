"""Work order I/J: bounded recovery, reauthentication and reconciliation."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_recovery import RecoveryError, RecoveryManager  # noqa: E402
from runtime_state import RuntimeState  # noqa: E402


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = RuntimeState(Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "recovery"},
            engagement_id="eng_0123456789abcdef")
        self.grant = self.state.create_grant(
            self.engagement, addresses=["192.0.2.10:22", "192.0.2.10:443"],
            actions=["ssh.exec"], persistence_allowed=True,
            transport_profiles=["native_ssh", "https_application"],
            grant_id="grant_0123456789abcdef")
        self.installation = self.state.create_installation(
            self.engagement, "agent-test", platform_adapter="memory-only",
            service_identity="test", manifest_ref="test",
            profiles={"native_ssh": {"host": "192.0.2.10", "port": 22},
                      "https_application": {"host": "192.0.2.10", "port": 443}},
            auto_failover=True, credential="x" * 43,
            installation_id="inst_0123456789abcdef", grant_id=self.grant)
        self.registration = {
            "installation_id": self.installation,
            "generation": 1,
            "credential": "x" * 43,
            "workspace_root": str(Path(self.tmp.name) / "workspace"),
            "profiles": {"native_ssh": {"host": "192.0.2.10", "port": 22},
                        "https_application": {"host": "192.0.2.10", "port": 443}},
            "transport_order": ["native_ssh", "https_application"],
            "auto_failover": True, "platform": "linux", "timeout": 5,
            "request_policy": "direct_only", "retry_window_seconds": 3600,
            "retry_cap": 3,
        }
        self.state.save_installation_registration(
            self.installation, self.registration, {})

    def tearDown(self):
        self.tmp.cleanup()

    def test_next_profile_consumes_durable_budget(self):
        manager = RecoveryManager(self.state, self.installation)
        first = manager.next_profile()
        self.assertTrue(first.allowed)
        self.assertEqual(first.profile, "native_ssh")
        second = manager.next_profile(attempted=["native_ssh"])
        self.assertTrue(second.allowed)
        self.assertEqual(second.profile, "https_application")
        # Each profile has its own endpoint retry window, so the cumulative
        # counter is not decremented by another profile's window.
        self.assertEqual(self.state.budget_remaining(
            self.grant, "connect_retry"), 3)

    def test_reauthenticate_uses_same_identity_generation(self):
        calls = []
        def connector(registration, profile):
            calls.append((registration["installation_id"],
                          registration["generation"], profile))
            return {"ok": True}
        manager = RecoveryManager(
            self.state, self.installation, connector=connector)
        result = manager.reauthenticate()
        self.assertEqual(result["status"], "reauthenticated")
        self.assertEqual(result["installation_id"], self.installation)
        self.assertEqual(result["generation"], 1)
        self.assertEqual(calls[0], (self.installation, 1, "native_ssh"))
        runtime = self.state.installation_runtime(self.installation)
        self.assertEqual(runtime["last_contact_profile"], "native_ssh")

    def test_failover_stops_when_budget_is_exhausted(self):
        manager = RecoveryManager(self.state, self.installation)
        registration = dict(self.registration)
        registration["retry_cap"] = 1
        self.state.save_installation_registration(
            self.installation, registration, {})
        self.assertTrue(manager.next_profile().allowed)
        exhausted = manager.next_profile()
        self.assertFalse(exhausted.allowed)
        self.assertIn("exhausted", exhausted.reason)

    def test_reconcile_does_not_claim_host_verification_without_root(self):
        manager = RecoveryManager(self.state, self.installation)
        result = manager.reconcile()
        self.assertFalse(result["host_verified"])
        self.assertEqual(result["observed_state"], "proposed")

    def test_resume_pending_is_query_not_replay(self):
        manager = RecoveryManager(self.state, self.installation)
        self.state.enqueue_request(
            self.installation, {"operation": "exec", "argv": ["/bin/true"]},
            operation_id="op_0123456789abcdef")
        result = manager.resume_pending()
        self.assertEqual(result["resume"], "query_original_operation")
        self.assertEqual(len(result["unresolved"]), 1)

    def test_revoked_installation_cannot_reauthenticate(self):
        self.state.revoke_installation(self.installation)
        manager = RecoveryManager(
            self.state, self.installation, connector=lambda reg, profile: {})
        with self.assertRaisesRegex(RecoveryError, "revoked"):
            manager.reauthenticate()


if __name__ == "__main__":
    unittest.main()
