"""The commander worker surface invokes the real runtime, not a mock.

These tests execute docker/commander/worker.sh with an isolated SAPPER_ROOT
and SAPPER_RUNTIME_STATE.  They prove enrollment, protected state, board
reporting, and the absence of credentials in worker-visible output.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "docker" / "commander" / "worker.sh"
PYTHON = ROOT / ".venv" / "bin" / "python"
if not PYTHON.exists():
    PYTHON = Path(sys.executable)


class CommanderOutpostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "runs"
        self.state = self.root / "control"
        self.campaign.mkdir()
        self.state.mkdir()
        self.env = {
            **os.environ,
            "SAPPER_ROOT": str(self.campaign),
            "SAPPER_RUNTIME_STATE": str(self.state),
            "SAPPER_RUNTIME_LIB": str(ROOT / "lib"),
            "SAPPER_RUNTIME_CLI": str(ROOT / "lib" / "runtime_cli.py"),
            "SAPPER_RUNTIME_PYTHON": str(PYTHON),
            "SAPPER_RUNTIME_BROKER": str(ROOT / "lib" / "runtime_broker.py"),
        }
        self.spec = self.root / "enroll.json"
        self.spec.write_text(json.dumps({
            "controller_host": "127.0.0.1",
            "controller_bind_host": "127.0.0.1",
            "transport_order": ["native_ssh"],
            "ssh_port": 2222,
            "platform": "linux",
            "resource": "127.0.0.1:2222",
        }), encoding="utf-8")

    def worker(self, *args):
        return subprocess.run(
            ["bash", str(WORKER), *args], env=self.env, text=True,
            capture_output=True, timeout=120)

    def test_worker_enroll_status_board_share_real_state(self):
        enrolled = self.worker("outpost", "enroll", "--spec", str(self.spec))
        self.assertEqual(enrolled.returncode, 0, enrolled.stderr)
        payload = json.loads(enrolled.stdout)
        installation_id = payload["installation_id"]
        self.assertTrue(installation_id.startswith("inst_"))

        status = self.worker("outpost", "status")
        self.assertEqual(status.returncode, 0, status.stderr)
        rendered = json.loads(status.stdout)
        self.assertEqual(len(rendered["installations"]), 1)
        self.assertEqual(rendered["installations"][0]["installation_id"],
                         installation_id)
        self.assertNotIn("credential", rendered["installations"][0])
        self.assertNotIn("profiles", rendered["installations"][0])
        self.assertNotIn("registration", rendered["installations"][0])

        board = self.worker("board", "--json")
        self.assertEqual(board.returncode, 0, board.stderr)
        self.assertEqual(board.stderr, "", board.stderr)
        board_data = json.loads(board.stdout)
        self.assertEqual(board_data["outposts"][0]["installation_id"],
                         installation_id)
        self.assertEqual(board_data["outposts"][0]["desired_state"], "active")
        # Worker-visible state must not carry the installation credential.
        self.assertNotIn("credential", board.stdout)
        self.assertNotIn("outpost-ssh.key", board.stdout)


    def test_worker_lease_survives_pane_replacement_and_fences_mutation(self):
        """G: worker lease/fence state is broker-owned, not pane-owned."""
        sys.path.insert(0, str(ROOT / "lib"))
        from runtime_broker import CoreBroker

        broker = CoreBroker(self.state)
        engagement = broker.state.create_engagement(
            {"allow_private": True}, {"test": "worker-lease"})
        lease = broker.acquire_worker_lease({
            "owner_id": "worker-a", "engagement_id": engagement,
            "pane": "code-w1"})
        transferred = broker.transfer_worker_lease({
            "owner_id": "worker-a", "new_owner_id": "worker-b",
            "engagement_id": engagement,
            "fence_token": lease["fence_token"], "pane": "code-w2"})
        self.assertGreater(transferred["fence_token"],
                           lease["fence_token"])
        broker.worker_fence(
            "worker-b", engagement, transferred["fence_token"])
        with self.assertRaises(Exception):
            broker.worker_fence(
                "worker-a", engagement, lease["fence_token"])
        broker.close()

    def test_worker_outpost_status_does_not_need_tmux(self):
        """The runtime surface is independent of a live tmux session."""
        result = self.worker("outpost", "status")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIn("installations", payload)

    def test_worker_rejects_unknown_outpost_operation(self):
        result = self.worker("outpost", "self-authorize")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown operation", result.stderr)


if __name__ == "__main__":
    unittest.main()