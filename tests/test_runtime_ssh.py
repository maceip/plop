"""Real SSH/TCP tests; ephemeral loopback ports and generated RSA test keys only."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import paramiko
from runtime_channel import (
    AuthenticationError, C2Error, DECLARED_FRAME_BYTES, PROTOCOL, encode_frame,
    hello, new_session_secret, read_frame, signed_message, validate_signed,
)
from runtime_ssh import OutpostSSHClient, SSHGateway, accept_forwarded_frame


class SSHSocketTests(unittest.TestCase):
    ID = "inst_0123456789abcdef"
    OTHER_ID = "inst_fedcba9876543210"

    @classmethod
    def setUpClass(cls):
        cls.host_key = paramiko.RSAKey.generate(2048)
        cls.client_key = paramiko.RSAKey.generate(2048)
        cls.wrong_key = paramiko.RSAKey.generate(2048)

    def setUp(self):
        self.secret = new_session_secret()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.host_path = self.directory / "host.pub"
        self.host_path.write_text(f"ssh-rsa {self.host_key.get_base64()} controller\n")
        self.client_path = self.directory / "client.key"
        self.client_key.write_private_key_file(str(self.client_path))
        self.client_path.chmod(0o600)
        self.calls, self.sessions = [], []
        self.lock = threading.Lock()

    def handler(self, message, binding, session):
        self.assertEqual(binding, session["binding"])
        self.assertEqual(session["ssh_username"], self.ID)
        with self.lock:
            self.calls.append((dict(message), dict(session)))
        if message["type"] in ("HELLO", "RESUME"):
            return {"type": "HELLO_ACK", "installation_id": self.ID, "generation": 1}
        return {"type": "RESULT", "operation_id": message.get("operation_id"), "ok": True}

    def gateway(self, **kwargs):
        options = {"host_private_key": self.host_key,
                   "clients": {self.ID: {"public_key": self.client_key.asbytes(),
                                          "generation": 1, "credential": self.secret}},
                   "handler": self.handler, "on_session": self.sessions.append,
                   "timeout": 2}
        options.update(kwargs)
        gateway = SSHGateway(**options).start()
        self.addCleanup(gateway.close)
        return gateway

    def client(self, gateway, **overrides):
        profile = {"host": "127.0.0.1", "port": gateway.port,
                   "server_key_path": self.host_path,
                   "outpost_private_key": self.client_path, "timeout_seconds": 2}
        profile.update(overrides)
        client = OutpostSSHClient(profile)
        self.addCleanup(client.close)
        return client

    def connect(self, gateway, *, serve=None, **kwargs):
        client = self.client(gateway, **kwargs)
        client.connect(self.ID, 1, self.secret, serve=serve)
        return client

    def raw_transport(self, gateway):
        sock = socket.create_connection(("127.0.0.1", gateway.port), timeout=2)
        self.addCleanup(sock.close)
        transport = paramiko.Transport(sock)
        self.addCleanup(transport.close)
        transport.start_client(timeout=2)
        self.assertEqual(transport.get_remote_server_key().asbytes(), self.host_key.asbytes())
        return transport

    def test_pinned_real_handshake_requests_and_unique_session_audit(self):
        gateway = self.gateway()
        client = self.connect(gateway)
        for operation in ("op_first", "op_second"):
            result = client.request({"type": "QUERY", "operation_id": operation})
            self.assertEqual(result["type"], "RESULT")
            self.assertEqual(result["operation_id"], operation)
        self.assertEqual([call[0]["type"] for call in self.calls], ["HELLO", "QUERY", "HELLO", "QUERY"])
        self.assertEqual(len(self.sessions), 2)
        self.assertNotEqual(self.sessions[0]["binding"], self.sessions[1]["binding"])
        self.assertEqual(self.sessions[0]["ssh_session_id"], self.sessions[1]["ssh_session_id"])
        self.assertNotEqual(self.sessions[0]["ssh_channel_id"], self.sessions[1]["ssh_channel_id"])
        for session in self.sessions:
            self.assertEqual(session["installation_id"], self.ID)
            self.assertEqual(session["ssh_username"], self.ID)
            self.assertTrue(session["host_key_sha256"].startswith("SHA256:"))
            self.assertTrue(session["client_key_sha256"].startswith("SHA256:"))

    def test_wrong_host_pin_denied_before_callbacks_and_forward_registration(self):
        gateway = self.gateway()
        callbacks = []
        client = self.client(gateway, server_key_path=self.wrong_key)
        with self.assertRaisesRegex(AuthenticationError, "host key"):
            client.connect(self.ID, 1, self.secret, serve=callbacks.append)
        self.assertFalse(self.calls)
        self.assertFalse(self.sessions)
        self.assertFalse(callbacks)
        with self.assertRaises(C2Error):
            gateway.forward_address(self.ID)

    def test_wrong_client_pin_or_username_denied_before_callbacks(self):
        gateway = self.gateway()
        callbacks = []
        for key, identity in ((self.wrong_key, self.ID), (self.client_key, self.OTHER_ID)):
            with self.subTest(identity=identity, right_key=key is self.client_key):
                client = self.client(gateway, outpost_private_key=key)
                with self.assertRaises(AuthenticationError):
                    client.connect(identity, 1, self.secret, serve=callbacks.append)
        self.assertFalse(self.calls)
        self.assertFalse(self.sessions)
        self.assertFalse(callbacks)

    def test_publickey_only_and_no_shell_or_arbitrary_forward(self):
        gateway = self.gateway()
        transport = self.raw_transport(gateway)
        with self.assertRaises(paramiko.BadAuthenticationType) as denied:
            transport.auth_none(self.ID)
        self.assertEqual(denied.exception.allowed_types, ["publickey"])
        with self.assertRaises(paramiko.AuthenticationException):
            transport.auth_password(self.ID, "not-a-credential", fallback=False)
        transport.auth_publickey(self.ID, self.client_key)
        for open_channel in (
            lambda: transport.open_session(timeout=1),
            lambda: transport.open_channel("direct-tcpip", ("127.0.0.1", 22), ("127.0.0.1", 0), timeout=1),
        ):
            with self.assertRaises(paramiko.ChannelException):
                open_channel()
        for address in ("0.0.0.0", "localhost", "::1"):
            with self.assertRaises(paramiko.SSHException):
                transport.request_port_forward(address, 0)
        self.assertFalse(self.calls)
        self.assertFalse(self.sessions)

    def test_wrong_hello_identity_generation_secret_rejected_before_handler(self):
        gateway = self.gateway()
        client = self.connect(gateway)
        for identity, generation, credential in (
            (self.OTHER_ID, 1, self.secret), (self.ID, 2, self.secret),
            (self.ID, 1, new_session_secret()),
        ):
            with self.subTest(identity=identity, generation=generation):
                with client.open_channel() as stream:
                    stream.sendall(encode_frame(hello(identity, generation, credential, stream.binding)))
                    self.assertEqual(read_frame(stream)["type"], "ERROR")
        self.assertFalse(self.calls)
        self.assertFalse(self.sessions)

    def test_direct_captured_hello_and_request_cannot_replay_on_new_channel(self):
        gateway = self.gateway()
        client = self.connect(gateway)
        with client.open_request() as stream:
            captured_hello = hello(self.ID, 1, self.secret, stream.binding)
            captured_request = signed_message({"type": "QUERY", "operation_id": "op_exactly_once"}, stream.session)
            self.assertEqual(stream.request(captured_request)["type"], "RESULT")
        with client.open_channel() as stream:
            stream.sendall(encode_frame(captured_hello))
            self.assertEqual(read_frame(stream)["type"], "ERROR")
        with client.open_request() as stream:
            stream.sendall(encode_frame(captured_request))
            self.assertEqual(read_frame(stream)["type"], "ERROR")
        self.assertEqual(sum(message["type"] == "QUERY" for message, _ in self.calls), 1)
        self.assertEqual(len(self.sessions), 2)  # The fresh legitimate HELLO is a new audit event.

    def test_forward_callback_declared_stream_cap_and_channel_slot_reuse(self):
        gateway = self.gateway(max_streams=2)
        client = self.connect(gateway, max_streams=2)
        streams = [client.open_request(), client.open_request()]
        try:
            with self.assertRaisesRegex(C2Error, "max_streams"):
                client.open_channel()
            with self.assertRaises(paramiko.ChannelException):
                client.transport.open_channel("direct-tcpip", ("127.0.0.1", gateway.port),
                                              ("127.0.0.1", 0), timeout=1)
            for index, stream in enumerate(streams):
                result = stream.request(signed_message({"type": "QUERY", "operation_id": f"op_{index}"}, stream.session))
                self.assertEqual(result["type"], "RESULT")
        finally:
            for stream in streams:
                stream.close()
        # A response closes its channel and returns the capacity for subsequent work.
        self.assertEqual(client.request({"type": "QUERY", "operation_id": "op_reused"})["type"], "RESULT")

    def test_raw_on_connection_adapter_can_validate_and_sign_without_hello(self):
        accepted = []

        def on_connection(stream):
            def handle(message):
                validate_signed(message, stream.session)
                accepted.append(message["operation_id"])
                return signed_message({"type": "RESULT"}, stream.session)
            accept_forwarded_frame(stream, handle)

        gateway = self.gateway(handler=None, on_connection=on_connection)
        client = self.connect(gateway)
        with client.open_channel() as stream:
            result = stream.request(signed_message({"type": "QUERY", "operation_id": "op_raw"}, stream.session))
            validate_signed(result, stream.session)
        self.assertEqual(accepted, ["op_raw"])
        self.assertFalse(self.sessions)  # Raw adapters must own their application audit.

    def test_reverse_forwarded_signed_frame_replay_dispatches_exactly_once(self):
        accepted, bindings = [], []

        def serve(stream):
            bindings.append(stream.binding)

            def handle(message):
                validate_signed(message, stream.session)
                accepted.append(message["operation_id"])
                return signed_message({"type": "RESULT", "operation_id": message["operation_id"]}, stream.session)
            accept_forwarded_frame(stream, handle)

        gateway = self.gateway(handler=None)
        client = self.connect(gateway, serve=serve)
        self.assertEqual(gateway.forward_address(self.ID), client.forward_address)
        with gateway.open_forward(self.ID) as stream:
            first_binding = stream.binding
            captured = signed_message({"type": "QUERY", "operation_id": "op_reverse_once"}, stream.session)
            result = stream.request(captured)
            validate_signed(result, stream.session)
            self.assertEqual(result["type"], "RESULT")
        with gateway.open_forward(self.ID) as stream:
            self.assertNotEqual(stream.binding, first_binding)
            with self.assertRaisesRegex(C2Error, "authenticated"):
                stream.request(captured)
        self.assertEqual(accepted, ["op_reverse_once"])
        self.assertEqual(bindings[0], first_binding)
        self.assertNotEqual(bindings[0], bindings[1])
        with self.assertRaisesRegex(C2Error, "fall back"):
            client.request({"type": "QUERY"})

    def test_real_loopback_forward_adapter_receives_dict_once(self):
        accepted = []

        def serve(stream):
            def handle(message):
                self.assertIsInstance(message, dict)
                accepted.append(message["operation_id"])
                return {"type": "RESULT", "operation_id": message["operation_id"]}
            accept_forwarded_frame(stream, handle)

        gateway = self.gateway(handler=None)
        client = self.connect(gateway, serve=serve)
        with socket.create_connection(client.forward_address, timeout=2) as sock:
            sock.settimeout(2)
            first = {"protocol": PROTOCOL, "type": "QUERY", "operation_id": "op_one"}
            second = {"protocol": PROTOCOL, "type": "QUERY", "operation_id": "op_two"}
            sock.sendall(encode_frame(first) + encode_frame(second))
            self.assertEqual(read_frame(sock)["operation_id"], "op_one")
            try:
                self.assertEqual(sock.recv(1), b"")
            except ConnectionResetError:
                pass  # Closing a one-frame socket with unread pipelined data may reset TCP.
        self.assertEqual(accepted, ["op_one"])
        self.assertFalse(self.calls)
        self.assertFalse(self.sessions)

    def test_two_concurrent_forwarded_streams_and_hard_third_stream_limit(self):
        two_entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        active, peak, served = 0, 0, []
        lock = threading.Lock()

        def serve(stream):
            def handle(message):
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                    if active == 2:
                        two_entered.set()
                try:
                    if not release.wait(1.5):
                        raise TimeoutError("test did not release the two live streams")
                    served.append(message["operation_id"])
                    return {"type": "RESULT", "operation_id": message["operation_id"]}
                finally:
                    with lock:
                        active -= 1
            accept_forwarded_frame(stream, handle)

        gateway = self.gateway(handler=None, max_streams=2)
        client = self.connect(gateway, serve=serve, max_streams=2)

        def request(operation):
            with socket.create_connection(client.forward_address, timeout=2) as sock:
                sock.settimeout(2)
                sock.sendall(encode_frame({"protocol": PROTOCOL, "type": "QUERY", "operation_id": operation}))
                return read_frame(sock)

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(request, operation) for operation in ("op_a", "op_b")]
            try:
                self.assertTrue(two_entered.wait(1.5), "callbacks must run concurrently, outside Paramiko's packet thread")
                with self.assertRaisesRegex(C2Error, "max_streams"):
                    gateway.open_forward(self.ID)
            finally:
                release.set()
            results = [future.result(timeout=3) for future in futures]
        self.assertEqual(peak, 2)
        self.assertEqual(set(served), {"op_a", "op_b"})
        self.assertEqual({result["operation_id"] for result in results}, {"op_a", "op_b"})

    def test_oversize_and_partial_frames_close_without_callback(self):
        accepted = []
        gateway = self.gateway(handler=None, on_connection=lambda stream: accept_forwarded_frame(stream, accepted.append), timeout=0.5)
        client = self.connect(gateway)
        with client.open_channel() as stream:
            stream.sendall(struct.pack("!I", DECLARED_FRAME_BYTES + 1))
            self.assertEqual(read_frame(stream)["type"], "ERROR")
        with client.open_channel() as stream:
            stream.sendall(b"\x00")
            started = time.monotonic()
            self.assertEqual(stream.recv(1), b"")
            self.assertLess(time.monotonic() - started, 1.5)
        self.assertFalse(accepted)

    def test_callback_exception_is_reported_and_one_frame_adapter_closes(self):
        def fail(_):
            raise RuntimeError("private application detail")

        gateway = self.gateway(handler=None)
        client = self.connect(gateway, serve=lambda stream: accept_forwarded_frame(stream, fail))
        with gateway.open_forward(self.ID) as stream:
            with self.assertRaisesRegex(C2Error, "authorized exchange failed"):
                stream.request({"type": "QUERY"})
            self.assertTrue(stream.channel.closed)
        self.assertTrue(client.transport.is_active())

    def test_close_removes_real_forward_listener(self):
        gateway = self.gateway(handler=None)
        client = self.connect(gateway, serve=lambda stream: accept_forwarded_frame(stream, lambda _: {"type": "RESULT"}))
        address = client.forward_address
        gateway.close()
        client.close()
        with self.assertRaises(OSError):
            socket.create_connection(address, timeout=0.5)
        with self.assertRaises(C2Error):
            gateway.forward_address(self.ID)

    def test_duplicate_key_identity_alias_and_unsafe_profile_are_rejected(self):
        record = {"public_key": self.client_key.asbytes(), "generation": 1, "credential": self.secret}
        with self.assertRaisesRegex(AuthenticationError, "alias"):
            SSHGateway(host_private_key=self.host_key, clients={self.ID: record, self.OTHER_ID: record})
        gateway = self.gateway()
        for override in ({"max_streams": 17}, {"forward_address": "localhost"},
                         {"allow_agent": True}, {"timeout_seconds": float("nan")},
                         {"server_key_path": self.directory / "missing.pub"}):
            with self.subTest(override=override), self.assertRaises(C2Error):
                self.client(gateway, **override)


if __name__ == "__main__":
    unittest.main()
