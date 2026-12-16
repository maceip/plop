"""End-to-end outpost lifecycle across SSH, HTTPS, and direct mTLS.

These tests use real loopback sockets and real TLS certificates.  They verify
durable acceptance, no re-execution after reconnect/restart, cross-carrier
refill, explicit dormancy, and a named downstream relay preserving the
original operation ID and digest.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat,
)
from cryptography.x509.oid import NameOID

from runtime_agent_server import RemoteExecutor
from runtime_channel import PROTOCOL, new_session_secret, request_digest
from runtime_jobs import JobError
from runtime_requests import (
    CoreRequestHandler, OutpostAgent, OutpostRequestHandler, RefillLedger,
    Registration, RequestRefusal, work_request,
)
from runtime_ssh import OutpostSSHClient, SSHGateway
from runtime_state import RuntimeState
from runtime_transports import TlsHeadend


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _ca(directory):
    key = _key()
    name = _name("outpost-test-ca")
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=None, decipher_only=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, name, cert


def _leaf(directory, ca_key, ca_name, common_name, *, server=False):
    key = _key()
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))] if server else None
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name)).issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=None, decipher_only=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    cert = builder.sign(ca_key, hashes.SHA256())
    cert_path = directory / f"{common_name}.crt"
    key_path = directory / f"{common_name}.crt.key"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))
    return cert_path, key_path


class OutpostLifecycleTests(unittest.TestCase):
    ID = "inst_0123456789abcdef"
    DOWNSTREAM_ID = "inst_fedcba9876543210"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state_root = self.root / "core"
        self.state = RuntimeState(self.state_root).open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"policy": "outpost-lifecycle"},
            engagement_id="eng_0123456789abcdef")
        self.state.add_resource(self.engagement, "127.0.0.1:1", platform="linux")
        self.state.create_grant(
            self.engagement, addresses=["127.0.0.1:1"],
            actions=["ssh.exec"], persistence_allowed=True,
            transport_profiles=["native_ssh", "https_application", "mutual_tls_direct"],
            grant_id="grant_0123456789abcdef")
        self.installation_id = self.state.create_installation(
            self.engagement, "agent-test", platform_adapter="memory-only",
            service_identity="test", manifest_ref="test",
            profiles={"native_ssh": {}}, auto_failover=True)
        self.credential = new_session_secret()
        self.downstream_credential = new_session_secret()
        self.host_key = paramiko.RSAKey.generate(2048)
        self.client_key = paramiko.RSAKey.generate(2048)
        self.host_path = self.root / "ssh-host.pub"
        self.host_path.write_text(f"ssh-rsa {self.host_key.get_base64()} controller\n")
        self.client_path = self.root / "ssh-client.key"
        self.client_key.write_private_key_file(str(self.client_path))
        self.client_path.chmod(0o600)
        ca_key, ca_name, ca_cert = _ca(self.root)
        self.ca_path = self.root / "ca.crt"
        self.ca_path.write_bytes(ca_cert.public_bytes(Encoding.PEM))
        self.server_cert, self.server_key = _leaf(
            self.root, ca_key, ca_name, "server", server=True)
        self.client_cert, self.client_key_path = _leaf(
            self.root, ca_key, ca_name, "client")
        self.downstream_client_cert, self.downstream_client_key = _leaf(
            self.root, ca_key, ca_name, "downstream-client")

    def tearDown(self):
        self.state = None

    def _ssh_profile(self, port):
        return {
            "host": "127.0.0.1", "port": port,
            "server_key_path": str(self.host_path),
            "outpost_private_key": str(self.client_path),
            "timeout_seconds": 5,
        }

    def _tls_profile(self, port):
        return {
            "host": "127.0.0.1", "port": port,
            "client_cert": str(self.client_cert),
            "client_key": str(self.client_key_path),
            "ca_cert": str(self.ca_path),
            "server_name": "localhost", "timeout_seconds": 5,
        }

    def _registration(self, profiles, order, workspace, *, auto_failover=False,
                      routes=None, request_policy="direct_only",
                      interval_seconds=0):
        return Registration({
            "installation_id": self.installation_id, "generation": 1,
            "credential": self.credential,
            "workspace_root": str(workspace),
            "profiles": profiles, "transport_order": order,
            "auto_failover": auto_failover, "platform": "linux",
            "timeout": 5, "request_policy": request_policy,
            "routes": routes or {}, "interval_seconds": interval_seconds,
        })

    def _core_handler(self):
        return CoreRequestHandler(
            self.state, self.installation_id, 1, self.credential)

    def _tls_server(self, handler, *, https):
        return TlsHeadend("127.0.0.1", 0, self.server_cert, self.ca_path,
                          handler, https=https).start()

    def test_ssh_https_mtls_share_one_durable_lifecycle(self):
        state = self.state
        operation_id = "op_0123456789abcdef"
        request = {"operation": "exec", "argv": ["/bin/echo", "outpost"],
                   "cwd": "/tmp", "timeout_seconds": 5}
        state.enqueue_request(self.installation_id, request,
                              operation_id=operation_id)
        core = self._core_handler()
        ssh = SSHGateway(
            host_private_key=self.host_key,
            clients={self.installation_id: {"public_key": self.client_key.asbytes(),
                               "generation": 1, "credential": self.credential}},
            handler=core.ssh_handler, timeout=5).start()
        self.addCleanup(ssh.close)
        https = self._tls_server(core.tls_handler, https=True)
        self.addCleanup(https.close)
        mtls = self._tls_server(core.tls_handler, https=False)
        self.addCleanup(mtls.close)
        profiles = {
            "native_ssh": self._ssh_profile(ssh.port),
            "https_application": self._tls_profile(https.port),
            "mutual_tls_direct": self._tls_profile(mtls.port),
        }
        outpost_dir = self.root / "outpost"
        outpost_dir.mkdir()
        ledger = RefillLedger(outpost_dir / "outpost.sqlite3")
        self.addCleanup(ledger.close)
        registration = self._registration(
            profiles, ["native_ssh", "https_application", "mutual_tls_direct"],
            outpost_dir, auto_failover=True)
        agent = OutpostAgent(registration, ledger)

        first = agent.run_once(force=True)
        self.assertEqual(first["profile"], "native_ssh")
        self.assertEqual(first["outcome"]["status"], "executed")
        result = first["outcome"]["result"]
        self.assertEqual(result["operation_id"], operation_id)
        self.assertEqual(base64.b64decode(result["stdout_base64"]), b"outpost\n")
        self.assertEqual(ledger.get(operation_id)["state"], "result")
        self.assertIsNone(ledger.get(operation_id)["result_sent_at"])

        # A fresh contact refills the persisted result; the core now owns it.
        second = agent.run_once(force=True)
        self.assertEqual(second["outcome"], {"status": "no_work"})
        self.assertEqual(
            self.state.query_request(self.installation_id, operation_id)["operation_id"],
            operation_id)
        self.assertEqual(ledger.pending_results(), [])

        # Reopening the durable ledger does not re-execute the accepted work.
        ledger.close()
        reopened = RefillLedger(outpost_dir / "outpost.sqlite3")
        self.addCleanup(reopened.close)
        agent = OutpostAgent(registration, reopened)
        third = agent.run_once(force=True)
        self.assertEqual(third["outcome"], {"status": "no_work"})
        self.assertEqual(reopened.get(operation_id)["state"], "result")

        # The same installation can switch to HTTPS, then direct mTLS, and
        # retrieve the same result without a new execution.
        for profile_name in ("https_application", "mutual_tls_direct"):
            switched = OutpostAgent(
                self._registration({profile_name: profiles[profile_name]},
                                   [profile_name], outpost_dir), reopened)
            answer = switched.run_once(force=True)
            self.assertEqual(answer["profile"], profile_name)
            self.assertEqual(answer["outcome"], {"status": "no_work"})
            self.assertEqual(
                self.state.query_request(self.installation_id, operation_id)["operation_id"],
                operation_id)

    def test_cross_carrier_refill_and_zero_contact_dormancy(self):
        operation_id = "op_1111111111111111"
        request = {"operation": "exec", "argv": ["/bin/echo", "refill"],
                   "cwd": "/tmp", "timeout_seconds": 5}
        self.state.enqueue_request(self.installation_id, request,
                                   operation_id=operation_id)
        core = self._core_handler()
        ssh = SSHGateway(
            host_private_key=self.host_key,
            clients={self.installation_id: {"public_key": self.client_key.asbytes(),
                               "generation": 1, "credential": self.credential}},
            handler=core.ssh_handler, timeout=5).start()
        self.addCleanup(ssh.close)
        https = self._tls_server(core.tls_handler, https=True)
        self.addCleanup(https.close)
        outpost_dir = self.root / "outpost-refill"
        outpost_dir.mkdir()
        ledger = RefillLedger(outpost_dir / "outpost.sqlite3")
        self.addCleanup(ledger.close)
        registration = self._registration(
            {"native_ssh": self._ssh_profile(ssh.port),
             "https_application": self._tls_profile(https.port)},
            ["native_ssh", "https_application"], outpost_dir,
            auto_failover=True)
        agent = OutpostAgent(registration, ledger)
        first = agent.run_once(force=True)
        self.assertEqual(first["outcome"]["status"], "executed")
        self.assertEqual(first["outcome"]["operation_id"], operation_id)
        self.assertEqual(ledger.get(operation_id)["state"], "result")
        self.assertIsNone(ledger.get(operation_id)["result_sent_at"])
        self.assertEqual(ledger.pending_results()[0]["operation_id"], operation_id)

        # Force the next contact over HTTPS.  The result must be refilled
        # using the same installation identity without re-execution.
        https_registration = self._registration(
            {"https_application": self._tls_profile(https.port)},
            ["https_application"], outpost_dir)
        https_agent = OutpostAgent(https_registration, ledger)
        second = https_agent.run_once()
        self.assertEqual(second["reason"], "refill")
        self.assertEqual(second["outcome"], {"status": "no_work"})
        self.assertEqual(second["profile"], "https_application")
        self.assertEqual(ledger.pending_results(), [])
        self.assertTrue(
            self.state.query_request(self.installation_id, operation_id)["ok"])

        # No work and no wake deadline means zero network contacts.
        dormant = OutpostAgent(registration, ledger).run_once()
        self.assertEqual(dormant, {"status": "dormant", "network_contacts": 0,
                                   "next_wake": 0})

        # Explicit pause records a future wake and remains dormant until then.
        agent.pause(30)
        paused = agent.run_once()
        self.assertEqual(paused["status"], "dormant")
        self.assertGreater(paused["next_wake"], time.time())

    def test_named_relay_preserves_operation_identity(self):
        operation_id = "op_2222222222222222"
        nested = {"operation": "exec", "argv": ["/bin/echo", "downstream"],
                  "cwd": "/tmp", "timeout_seconds": 5}
        relay_request = {"operation": "relay", "route": "named-downstream",
                         "request": nested}
        self.state.enqueue_request(self.installation_id, relay_request,
                                   operation_id=operation_id)
        core = self._core_handler()
        downstream_ledger = RefillLedger(self.root / "downstream-relay" / "outpost.sqlite3")
        self.addCleanup(downstream_ledger.close)
        downstream_registration = Registration({
            "installation_id": self.DOWNSTREAM_ID,
            "generation": 1,
            "credential": self.downstream_credential,
            "workspace_root": str(self.root / "downstream-relay"),
            "profiles": {"native_ssh": self._ssh_profile(22)},
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "linux",
            "timeout": 5,
            "request_policy": "direct_only",
        })
        downstream_handler = OutpostRequestHandler(
            downstream_ledger, downstream_registration, lambda route, message: None)
        ssh = SSHGateway(
            host_private_key=self.host_key,
            clients={self.installation_id: {"public_key": self.client_key.asbytes(),
                               "generation": 1, "credential": self.credential}},
            handler=core.ssh_handler, timeout=5).start()
        self.addCleanup(ssh.close)
        https = self._tls_server(downstream_handler.tls_handler, https=True)
        self.addCleanup(https.close)
        downstream_profile = {
            "host": "127.0.0.1", "port": https.port,
            "client_cert": str(self.downstream_client_cert),
            "client_key": str(self.downstream_client_key),
            "ca_cert": str(self.ca_path), "server_name": "localhost",
            "timeout_seconds": 5,
        }
        downstream_route = {
            "installation_id": self.DOWNSTREAM_ID, "generation": 1,
            "credential": self.downstream_credential,
            "profiles": {"https_application": downstream_profile},
            "transport_order": ["https_application"],
            "auto_failover": False, "timeout": 5,
        }
        outpost_dir = self.root / "outpost-relay"
        outpost_dir.mkdir()
        ledger = RefillLedger(outpost_dir / "outpost.sqlite3")
        self.addCleanup(ledger.close)
        registration = self._registration(
            {"native_ssh": self._ssh_profile(ssh.port)},
            ["native_ssh"], outpost_dir, request_policy="relay_allowed",
            routes={"named-downstream": downstream_route})
        agent = OutpostAgent(registration, ledger)
        answer = agent.run_once(force=True)
        self.assertEqual(answer["outcome"]["status"], "executed")
        result = answer["outcome"]["result"]
        self.assertEqual(result["operation_id"], operation_id)
        self.assertEqual(result["request_digest"], request_digest(relay_request))
        self.assertEqual(base64.b64decode(result["stdout_base64"]),
                         b"downstream\n")
        self.assertEqual(ledger.get(operation_id)["state"], "result")

    def test_accept_precedes_side_effect_and_duplicate_id_never_reexecutes(self):
        ledger_dir = self.root / "ledger-unit"
        ledger_dir.mkdir()
        ledger = RefillLedger(ledger_dir / "jobs.sqlite3")
        self.addCleanup(ledger.close)
        request = {"operation": "exec", "argv": ["/bin/sh", "-c",
                   "echo run >> /tmp/sapper-outpost-count"],
                   "cwd": "/tmp", "timeout_seconds": 5}
        marker = Path("/tmp/sapper-outpost-count")
        marker.unlink(missing_ok=True)
        self.addCleanup(marker.unlink, missing_ok=True)
        message = work_request(request, "op_3333333333333333")
        self.assertTrue(ledger.accept(message))
        self.assertEqual(ledger.get(message["operation_id"])["state"], "accepted")
        self.assertFalse(marker.exists())
        first = ledger.offer(message, wait_seconds=5)
        self.assertEqual(marker.read_text(), "run\n")
        self.assertEqual(first["operation_id"], message["operation_id"])
        # Same operation and same digest returns the persisted result; the
        # marker proves the command was not executed a second time.
        again = ledger.offer(message, wait_seconds=5)
        self.assertEqual(again["operation_id"], message["operation_id"])
        self.assertEqual(marker.read_text(), "run\n")
        with self.assertRaises(JobError):
            ledger.accept(work_request({**request, "argv": ["/bin/false"]},
                                       message["operation_id"]))
        # A dispatched operation from an earlier process is unresolved, not
        # silently replayed.  Mark it dispatched on a fresh ledger and query.
        other = RefillLedger(ledger_dir / "other.sqlite3")
        self.addCleanup(other.close)
        other.accept(work_request(request, "op_4444444444444444"))
        other._dispatched("op_4444444444444444")
        other.close()
        reopened = RefillLedger(ledger_dir / "other.sqlite3")
        self.addCleanup(reopened.close)
        record = reopened.get("op_4444444444444444")
        self.assertEqual(record["state"], "dispatched")
        self.assertTrue(record["interrupted"])
        queried = reopened.query("op_4444444444444444")
        self.assertEqual(queried["state"], "dispatched")
        self.assertTrue(queried["unresolved"])

    def test_state_queue_and_installation_round_trip(self):
        operation_id = self.state.enqueue_request(
            self.installation_id,
            {"operation": "exec", "argv": ["/bin/true"], "cwd": "/tmp"})
        claimed = self.state.claim_request(self.installation_id)
        self.assertEqual(claimed["operation_id"], operation_id)
        self.assertIsNone(self.state.claim_request(self.installation_id))
        self.state.record_request_result(self.installation_id, {
            "operation_id": operation_id,
            "request_digest": claimed["request_digest"],
            "ok": True,
        })
        stored = self.state.query_request(self.installation_id, operation_id)
        self.assertTrue(stored["ok"])
        policy = self.state.installation_policy(self.installation_id)
        self.assertEqual(policy["id"], self.installation_id)
        self.assertEqual(policy["transport_order"], ["native_ssh"])
        self.assertEqual(policy["profiles"], {"native_ssh": {}}
                         )
        self.assertTrue(policy["auto_failover"])
        # A reopened store retains the queue and installation state.
        reopened = RuntimeState(self.state_root).open()
        self.assertEqual(
            reopened.query_request(self.installation_id, operation_id)["ok"],
            True)


if __name__ == "__main__":
    unittest.main()