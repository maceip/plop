"""Operator CLI -> core broker -> durable outpost integration.

Uses real loopback SSH/TLS sockets, the production state store, and the same
CLI/broker code the commander invokes.  Only systemd installation itself is
covered by the disposable VM harness; this test keeps socket and broker paths
honest.
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from runtime_broker import CoreBroker, control_request
from runtime_cli import main
from runtime_requests import OutpostAgent, RefillLedger, Registration
from runtime_state import RuntimeState


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class CliBrokerOutpostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state_root = self.root / "core"
        self.state_root.mkdir()
        self.ports = {
            "ssh_port": free_port(),
            "https_port": free_port(),
            "mtls_port": free_port(),
        }
        self.spec = {
            "controller_host": "127.0.0.1",
            "controller_bind_host": "127.0.0.1",
            "transport_order": [
                "native_ssh", "https_application", "mutual_tls_direct"],
            "auto_failover": True,
            "platform": "linux",
            "timeout": 5,
            "resource": "127.0.0.1:1",
            **self.ports,
        }
        self.spec_path = self.root / "enroll.json"
        self.spec_path.write_text(json.dumps(self.spec), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main([
                "--state-root", str(self.state_root),
                "outpost", "enroll", "--spec", str(self.spec_path)]), 0)
        enrolled = json.loads(output.getvalue())
        self.installation_id = enrolled["installation_id"]
        self.state = RuntimeState(self.state_root).open()
        record = self.state.installation_registration(self.installation_id)
        self.registration = record["registration"]
        self.core = record["core"]
        self.material = self.state_root / "credentials" / self.installation_id
        self.install_root = self.root / "installed"
        (self.install_root / "credentials").mkdir(parents=True)
        for item in self.material.iterdir():
            shutil.copy(item, self.install_root / "credentials" / item.name)
        # Model the installed service: placeholders resolve under its
        # operator-owned install root, not the core's credential directory.
        self.registration = json.loads(json.dumps(self.registration))
        self.registration["workspace_root"] = str(self.install_root / "state")
        self.broker = CoreBroker(self.state_root).start_headends().serve(
            background=True)
        self.addCleanup(self.broker.close)

    def _agent(self, profile, name):
        workspace = self.root / name
        workspace.mkdir(exist_ok=True)
        registration = json.loads(json.dumps(self.registration).replace(
            "{install_root}", str(self.install_root)))
        registration["profiles"] = {profile: registration["profiles"][profile]}
        registration["transport_order"] = [profile]
        registration["workspace_root"] = str(self.install_root / "state")
        registration["retry_cap"] = 64
        ledger = RefillLedger(workspace / "outpost.sqlite3")
        self.addCleanup(ledger.close)
        return OutpostAgent(Registration(registration), ledger)

    def test_cli_broker_all_carriers_durable_exec_refill_and_pause(self):
        status = self.broker.status()
        self.assertEqual(len(status["installations"]), 1)
        self.assertEqual(len(status["headends"]["ssh"]), 1)
        self.assertEqual(len(status["headends"]["tls"]), 2)

        for profile in ("native_ssh", "https_application", "mutual_tls_direct"):
            agent = self._agent(profile, profile)
            answer = agent.run_once(force=True)
            self.assertEqual(answer["status"], "contacted", answer)
            self.assertEqual(answer["profile"], profile)
            self.assertEqual(answer["outcome"], {"status": "no_work"})

        operation_id = self.state.enqueue_request(
            self.installation_id,
            {"operation": "exec", "argv": ["/bin/echo", "hello"],
             "cwd": "/tmp", "timeout_seconds": 5})
        agent = self._agent("native_ssh", "worker")
        first = agent.run_once(force=True)
        self.assertEqual(first["outcome"]["status"], "executed")
        self.assertEqual(first["outcome"]["result"]["operation_id"], operation_id)
        second = agent.run_once(force=True)
        self.assertEqual(second["outcome"], {"status": "no_work"})
        stored = self.state.query_request(self.installation_id, operation_id)
        self.assertTrue(stored["ok"])
        self.assertEqual(stored["operation_id"], operation_id)

        # A pause is durable core state and is delivered on the next contact.
        wake = time.time() + 1
        self.state.set_installation_runtime(
            self.installation_id, pause_until=wake)
        paused = agent.run_once(force=True)
        self.assertEqual(paused["outcome"]["status"], "paused")
        self.assertEqual(paused["next_wake"], wake)
        dormant = agent.run_once()
        self.assertEqual(dormant["status"], "dormant")
        self.assertEqual(dormant["network_contacts"], 0)
        time.sleep(max(0, wake - time.time()) + 0.05)
        self.state.set_installation_runtime(
            self.installation_id, pause_until=time.time() - 1)
        resumed = agent.run_once()
        self.assertEqual(resumed["status"], "contacted")
        self.assertEqual(resumed["reason"], "scheduled")

        # Transport order changes preserve identity, operation, and queue.
        answer = control_request(self.state_root / "broker.sock", {
            "type": "TRANSPORT",
            "installation_id": self.installation_id,
            "transport_order": ["mutual_tls_direct", "native_ssh"],
            "auto_failover": True,
        })
        self.assertEqual(answer["type"], "TRANSPORT_SET")
        updated = self.state.installation_registration(self.installation_id)
        self.assertEqual(updated["registration"]["transport_order"],
                         ["mutual_tls_direct", "native_ssh"])
        self.assertEqual(updated["registration"]["credential"],
                         self.registration["credential"])
        self.assertEqual(updated["registration"]["installation_id"],
                         self.installation_id)
        self.assertEqual(self.state.query_request(
            self.installation_id, operation_id)["operation_id"], operation_id)
        self.assertEqual(
            self.state.installation_runtime(
                self.installation_id)["last_contact_profile"],
            "native_ssh")
        revision = self.state.installation_runtime(
            self.installation_id)["config_revision"]
        self.assertGreaterEqual(revision, 2)
        # The next contact receives the authenticated config revision and
        # acknowledges it without losing the already-delivered result.
        deadline = time.time() + 5
        while time.time() < deadline:
            ack = agent.run_once(force=True)
            self.assertEqual(ack["status"], "contacted")
            runtime = self.state.installation_runtime(self.installation_id)
            if runtime["config_acked"] >= revision:
                break
            time.sleep(0.05)
        self.assertGreaterEqual(
            self.state.installation_runtime(
                self.installation_id)["config_acked"], revision)
        self.assertEqual(agent.ledger.config_revision(), revision)
        self.assertEqual(
            agent.registration.transport_order,
            ["mutual_tls_direct", "native_ssh"])

        # Cancellation is durable and explicit.  Accepted work is terminal
        # without a side effect; dispatched work is terminated and reconciled.
        accepted_op = self.state.enqueue_request(
            self.installation_id,
            {"operation": "exec", "argv": ["/bin/echo", "accepted"],
             "cwd": "/tmp", "timeout_seconds": 5})
        self.state.request_cancel(self.installation_id, accepted_op)
        accepted_agent = self._agent("native_ssh", "cancel-accepted")
        accepted_answer = accepted_agent.run_once(force=True)
        self.assertEqual(accepted_answer["outcome"]["status"], "query")
        self.assertEqual(accepted_answer["outcome"]["result"]["state"],
                         "canceled")
        stored = self.state.query_request(self.installation_id, accepted_op)
        self.assertEqual(stored["state"], "canceled")
        self.assertEqual(stored["disposition"], "canceled_before_dispatch")
        again = accepted_agent.run_once(force=True)
        self.assertEqual(again["outcome"], {"status": "no_work"})

        running_op = self.state.enqueue_request(
            self.installation_id,
            {"operation": "exec", "argv": ["/bin/sleep", "30"],
             "cwd": "/tmp", "timeout_seconds": 40})
        running_agent = self._agent("native_ssh", "cancel-running")
        running_answer = running_agent.run_once(force=True)
        self.assertEqual(running_answer["outcome"]["status"], "executed")
        running_result = running_answer["outcome"]["result"]
        self.assertEqual(running_result["type"], "OPEN_ACK")
        self.assertEqual(running_result["state"], "dispatched")
        self.state.request_cancel(self.installation_id, running_op)
        cancelled = running_agent.run_once(force=True)
        self.assertEqual(cancelled["outcome"]["status"], "query")
        cancelled_result = cancelled["outcome"]["result"]
        self.assertEqual(cancelled_result["type"], "RESULT")
        self.assertEqual(cancelled_result["disposition"],
                         "cancel_requested")
        self.assertEqual(cancelled_result["operation_id"], running_op)
        self.assertIn("exit_code", cancelled_result)
        # The terminal result is durable on the outpost first.  The core sees
        # it only after the next authorized refill contact.
        refilled = running_agent.run_once(force=True)
        self.assertEqual(refilled["outcome"], {"status": "no_work"})
        stored = self.state.query_request(self.installation_id, running_op)
        self.assertEqual(stored["operation_id"], running_op)
        self.assertIn("exit_code", stored)

    def test_registration_is_not_exposed_by_worker_status(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main([
                "--state-root", str(self.state_root), "outpost", "status"]), 0)
        rendered = output.getvalue()
        self.assertIn(self.installation_id, rendered)
        self.assertNotIn(self.registration["credential"], rendered)
        self.assertIn("transport_order", rendered)


if __name__ == "__main__":
    unittest.main()