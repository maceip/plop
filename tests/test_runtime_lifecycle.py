"""Work order J/L: durable lifecycle and explicit residual reporting."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_install import validate_install_spec  # noqa: E402
from runtime_recovery import LifecycleManager  # noqa: E402
from runtime_state import RuntimeState  # noqa: E402


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = RuntimeState(self.root / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "lifecycle"},
            engagement_id="eng_0123456789abcdef")
        self.grant = self.state.create_grant(
            self.engagement, addresses=["192.0.2.10:22"],
            actions=["ssh.exec"], persistence_allowed=True,
            transport_profiles=["native_ssh"],
            grant_id="grant_0123456789abcdef")
        self.installation = self.state.create_installation(
            self.engagement, "agent-test", platform_adapter="linux-systemd",
            service_identity="test", manifest_ref="test",
            profiles={"native_ssh": {"host": "192.0.2.10", "port": 22}},
            auto_failover=False, credential="x" * 43,
            installation_id="inst_0123456789abcdef", grant_id=self.grant)
        self.registration = {
            "installation_id": self.installation,
            "generation": 1, "credential": "x" * 43,
            "workspace_root": str(self.root / "workspace"),
            "profiles": {"native_ssh": {"host": "192.0.2.10", "port": 22}},
            "transport_order": ["native_ssh"], "auto_failover": False,
            "platform": "linux", "timeout": 5,
            "request_policy": "direct_only",
        }
        self.state.save_installation_registration(
            self.installation, self.registration, {})
        self.manager = LifecycleManager(self.state, self.installation)

    def tearDown(self):
        self.tmp.cleanup()

    def test_lifecycle_distinguishes_desired_and_observed(self):
        lifecycle = self.manager.lifecycle()
        self.assertEqual(lifecycle["desired_state"], "active")
        self.assertEqual(lifecycle["observed_state"], "proposed")
        self.assertTrue(lifecycle["residual_required"])
        self.assertEqual(lifecycle["residual"][0]["kind"],
                         "state_mismatch")

    def test_quiesce_pauses_and_cancels_only_queued_work(self):
        self.state.enqueue_request(
            self.installation, {"operation": "exec", "argv": ["/bin/true"]},
            operation_id="op_0123456789abcdef")
        result = self.manager.quiesce()
        # request_cancel on queued work records canceled state; the queue
        # row is terminal and is not an unresolved side effect.
        self.assertEqual(result["canceled"], ["op_0123456789abcdef"])
        self.assertEqual(result["lifecycle"]["desired_state"], "paused")
        self.assertTrue(all(item["state"] == "canceled"
                            for item in result["unresolved"]))

    def test_revoke_is_not_remote_uninstall(self):
        result = self.manager.revoke(reason="test")
        self.assertEqual(result["desired_state"], "revoked")
        self.assertEqual(result["observed_state"], "revoked")
        self.assertTrue(any(item["kind"] == "revoked_access"
                            for item in result["residual"]))

    def test_uninstall_requires_explicit_authorization_and_root(self):
        result = self.manager.uninstall()
        self.assertEqual(result["status"], "residual_required")
        with self.assertRaises(Exception):
            self.manager.uninstall(
                install_root=str(self.root / "install"),
                explicit_authorization=True)

    def test_cleanup_report_retains_control_state(self):
        report = self.manager.cleanup_report()
        self.assertEqual(report["control_state"], "retained")
        self.assertIn("residual", report)
        self.assertTrue(self.state.installation_registration(
            self.installation))

    def test_install_spec_platform_validation(self):
        spec = {
            "installation_id": self.installation,
            "generation": 1, "unit_name": "sapper-outpost-test.service",
            "install_root": "/var/lib/sapper-outposts/" + self.installation,
            "service_user": "sapper-outpost",
            "profiles": self.registration["profiles"],
            "transport_order": ["native_ssh"], "auto_failover": False,
            "timeout": 5, "request_policy": "direct_only",
            "python": sys.executable, "module_root": str(ROOT / "lib"),
            "credential": "x" * 43,
        }
        self.assertEqual(validate_install_spec(spec)["generation"], 1)


if __name__ == "__main__":
    unittest.main()
