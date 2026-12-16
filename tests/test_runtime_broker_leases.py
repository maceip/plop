"""Work order G: tmux-independent worker leases and fenced mutation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_broker import CoreBroker, control_request  # noqa: E402


class BrokerLeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.broker = CoreBroker(self.root / "state")
        self.engagement = self.broker.state.create_engagement(
            {"allow_private": True}, {"test": "leases"},
            engagement_id="eng_0123456789abcdef")

    def tearDown(self):
        self.broker.close()
        self.tmp.cleanup()

    def test_replacement_adopts_lease_and_fences_previous_worker(self):
        first = self.broker.acquire_worker_lease({
            "owner_id": "worker-a", "engagement_id": self.engagement,
            "pane": "code-w1"})
        self.assertEqual(first["fence_token"], 1)
        transferred = self.broker.transfer_worker_lease({
            "owner_id": "worker-a", "new_owner_id": "worker-b",
            "engagement_id": self.engagement,
            "fence_token": first["fence_token"], "pane": "code-w2"})
        self.assertEqual(transferred["fence_token"], 2)
        self.broker.worker_fence("worker-b", self.engagement, 2)
        with self.assertRaisesRegex(Exception, "no active engagement lease"):
            self.broker.worker_fence("worker-a", self.engagement, 1)
        with self.assertRaisesRegex(Exception, "stale worker fence"):
            self.broker.worker_fence("worker-b", self.engagement, 1)

    def test_heartbeat_is_monotonic_and_release_is_explicit(self):
        first = self.broker.acquire_worker_lease({
            "owner_id": "worker-a", "engagement_id": self.engagement})
        heartbeat = self.broker.heartbeat_worker_lease({
            "owner_id": "worker-a", "engagement_id": self.engagement,
            "fence_token": first["fence_token"]})
        self.assertGreater(heartbeat["fence_token"], first["fence_token"])
        released = self.broker.release_worker_lease({
            "owner_id": "worker-a", "engagement_id": self.engagement,
            "fence_token": heartbeat["fence_token"]})
        self.assertEqual(released["type"], "WORKER_RELEASED")
        with self.assertRaisesRegex(Exception, "no active engagement lease"):
            self.broker.worker_fence(
                "worker-a", self.engagement, heartbeat["fence_token"])

    def test_control_socket_exposes_leases_without_secrets(self):
        self.broker.acquire_worker_lease({
            "owner_id": "worker-a", "engagement_id": self.engagement})
        status = self.broker.status()
        self.assertEqual(status["worker_leases"][0]["owner_id"], "worker-a")
        self.assertEqual(status["worker_leases"][0]["engagement_id"],
                         self.engagement)
        self.assertNotIn("credential", json.dumps(status["worker_leases"]))


if __name__ == "__main__":
    unittest.main()
