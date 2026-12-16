#!/usr/bin/env python3
"""Protected local broker and authenticated outbound head-ends.

The broker owns one RuntimeState database.  It starts the operator-declared
controller endpoints, binds each installation to its own credential and
handler, and exposes a bounded same-UID Unix-socket API for the commander.
It never listens on a public interface for local control and never logs
credentials or command output.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

from runtime_channel import (
    C2Error, PROTOCOL, channel_binding, decode_json, encode_json,
    error_message,
)
from runtime_requests import CoreRequestHandler
from runtime_ssh import SSHGateway
from runtime_state import LeaseError, RuntimeState, StateError
from runtime_transports import TlsHeadend

MAX_CONTROL_BYTES = 128 * 1024


class BrokerError(C2Error):
    pass


def _target_alias(registration):
    """Non-secret target label for operator boards."""
    order = registration.get("transport_order") or []
    profiles = registration.get("profiles") or {}
    for name in order:
        profile = profiles.get(name) or {}
        if profile.get("host"):
            return f"{name}://{profile['host']}:{profile.get('port', 0)}"
    return "unknown"


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, handler, broker):
        self.broker = broker
        super().__init__(str(path), handler)


def _carries_discovery(message):
    """True when this protocol message delivered a discovery result.

    Discovery outcomes are the only ones that can grow the foothold, so this is
    the exact trigger for expansion — not every contact.
    """
    if not isinstance(message, dict):
        return False
    candidates = []
    result = message.get("result")
    if isinstance(result, dict):
        candidates.append(result)
    candidates.append(message)
    for candidate in candidates:
        if candidate.get("request_kind") == "DISCOVER" and "hosts" in candidate:
            return True
        request = candidate.get("request")
        if isinstance(request, dict) and request.get("operation") == "discover":
            return True
    return False


class CoreBroker:
    """One operator-owned core: state, head-ends, and local control socket."""

    def __init__(self, state_root, socket_path=None):
        self.state = RuntimeState(state_root).open()
        self.root = Path(state_root)
        self.socket_path = Path(socket_path or self.root / "broker.sock")
        self.ssh_gateways = {}
        self.tls_headends = {}
        self.handlers = {}
        self.counters = {}
        self._lock = threading.RLock()
        self._server = None
        self._thread = None
        self._running = False
        # Work-order G: tmux pane lifetime is not authority.  Workers hold a
        # durable lease/fence for an engagement; every mutation must present
        # the current fence.  Pane death leaves the lease to be adopted by a
        # replacement, so remote work is not duplicated.
        self.worker_leases = {}
        self.worker_ttl = 900
        # Autonomous expansion: the broker is the always-on component, so the
        # discover -> enrol -> install loop belongs here rather than in a
        # command an operator must remember to type.  It stays bounded by an
        # explicit cap and acts only on results an outpost already produced
        # from its own authorized scope.
        self.expand_enabled = os.environ.get("SAPPER_AUTO_EXPAND", "1") != "0"
        self.expand_key = os.environ.get("SAPPER_EXPAND_SSH_KEY")
        self.expand_user = os.environ.get("SAPPER_EXPAND_SSH_USER", "root")
        self.expand_cap = int(os.environ.get("SAPPER_EXPAND_MAX_HOSTS", "4"))

    def expand_after_contact(self, installation_id):
        """Grow the foothold from work this outpost already finished.

        Called after a contact that may have produced a discovery result.  The
        loop is: read the outpost's persisted discovery, enrol reachable SSH
        hosts still inside that outpost's declared scope, and install the
        runtime on each when an expansion key is configured.  It never scans,
        never widens scope, and does nothing twice.
        """
        if not self.expand_enabled:
            return {"status": "disabled"}
        if not self.state.installation_registration(installation_id):
            return {"status": "unknown_installation"}
        # Local import: runtime_cli imports the broker for its control client.
        from runtime_cli import expand_from_installation

        try:
            result = expand_from_installation(
                self.state, installation_id,
                max_hosts=self.expand_cap,
                ssh_key=self.expand_key, ssh_user=self.expand_user,
                module_root=Path(__file__).resolve().parent)
        except Exception as exc:  # expansion must never break an outpost contact
            return {"status": "failed", "error": str(exc)[:300]}
        if result.get("enrolled"):
            self.counters["expanded_hosts"] = (
                self.counters.get("expanded_hosts", 0) + len(result["enrolled"]))
        return result

    # -- installation registry --------------------------------------------
    def _registration(self, installation_id):
        record = self.state.installation_registration(installation_id)
        if record is None:
            raise BrokerError(f"installation has no protected registration: {installation_id}")
        return record

    def _credential(self, registration):
        credential = registration.get("credential")
        if not isinstance(credential, str) or len(credential) < 43:
            raise BrokerError("registration lacks protected installation credential")
        return credential

    def _handler(self, installation_id):
        with self._lock:
            if installation_id in self.handlers:
                return self.handlers[installation_id]
        record = self._registration(installation_id)
        registration = record["registration"]
        core = record["core"]
        credential = self._credential(registration)
        generation = int(registration["generation"])
        handler = CoreRequestHandler(
            self.state, installation_id, generation, credential)

        def allowed(message, binding, session, *, tls=False, profile=None):
            policy = self.state.installation_policy(installation_id)
            if policy.get("revoked_at") is not None:
                raise C2Error("installation credential has been revoked")
            if int(policy.get("generation", 0)) != generation:
                raise C2Error("installation generation has been superseded")
            key = f"{installation_id}:{message.get('type')}"
            with self._lock:
                self.counters[key] = self.counters.get(key, 0) + 1
            if tls:
                answer = handler.tls_handler(message, binding)
            else:
                if session is None:
                    raise BrokerError("SSH handler requires an authenticated session")
                answer = handler.ssh_handler(message, binding, session)
            if message.get("type") in ("HELLO", "RESUME"):
                self.state.touch_installation_contact(
                    installation_id, profile or ("https" if tls else "native_ssh"))
            # A contact that carried a discovery result is the trigger for the
            # autonomous cycle: the outpost found hosts inside its own
            # authorized scope, so the core enrols and installs them without an
            # operator typing `expand`.  Off-thread so a slow install never
            # delays the outpost's next contact.
            if _carries_discovery(message):
                threading.Thread(
                    target=self.expand_after_contact, args=(installation_id,),
                    daemon=True).start()
            return answer

        with self._lock:
            self.handlers[installation_id] = allowed
        return allowed

    def _tls_profiles(self):
        seen = {}
        for record in self.state.installation_registrations():
            registration = record["registration"]
            core = record["core"]
            for name in registration.get("transport_order", []):
                if name not in ("https_application", "mutual_tls_direct"):
                    continue
                declaration = core.get(name)
                if not isinstance(declaration, dict):
                    raise BrokerError(f"core has no {name} endpoint declaration")
                key = (name, declaration["host"], int(declaration["port"]))
                if key in seen and seen[key] != declaration:
                    raise BrokerError("one TLS endpoint cannot serve different declarations")
                seen[key] = declaration
        return seen

    def start_headends(self):
        """Start only explicitly declared endpoints from protected registrations."""
        with self._lock:
            ssh_clients = {}
            ssh_servers = {}
            for record in self.state.installation_registrations():
                registration = record["registration"]
                core = record["core"]
                if core.get("relay_via"):
                    continue
                installation_id = registration["installation_id"]
                handler = self._handler(installation_id)
                for name in registration.get("transport_order", []):
                    if name != "native_ssh":
                        continue
                    declaration = core.get("native_ssh")
                    if not isinstance(declaration, dict):
                        raise BrokerError("core has no native_ssh endpoint declaration")
                    server_key = (declaration["host"], int(declaration["port"]),
                                  declaration["host_private_key"])
                    ssh_servers.setdefault(server_key, {})[installation_id] = {
                        "public_key": declaration["client_public_key"],
                        "generation": int(registration["generation"]),
                        "credential": self._credential(registration),
                        "relay_ids": {key: {"generation": int(value.get("generation", 1)),
                                             "credential": value.get("credential")}
                                      for key, value in registration.get("relay_clients", {}).items()},
                    }
            for (host, port, key), clients in ssh_servers.items():
                gateway = SSHGateway(
                    host=host, port=port, host_private_key=key,
                    clients=clients, timeout=10,
                    handler=lambda message, binding, session: self._ssh_dispatch(
                        message, binding, session))
                gateway.start()
                ssh_clients[(host, port)] = gateway
            for (name, host, port), declaration in self._tls_profiles().items():
                # A TLS endpoint may serve multiple installations when they
                # share the same server declaration; the handler resolves the
                # installation from the authenticated per-install credential.
                def dispatch(message, binding, *, profile=name):
                    return self._tls_dispatch(profile, message, binding)
                headend = TlsHeadend(
                    host, port, declaration["certificate"],
                    declaration["ca_file"], dispatch,
                    https=name == "https_application").start()
                self.tls_headends[(name, host, port)] = headend
            self.ssh_gateways = ssh_clients
            self._running = True
        return self

    def _ssh_dispatch(self, message, binding, session):
        target = message.get("installation_id", session["installation_id"])
        if target == session["installation_id"]:
            return self._handler(target)(message, binding, session)
        relay = self._registration(session["installation_id"])["registration"].get(
            "relay_clients", {}).get(target)
        if relay is None:
            raise C2Error("SSH channel is not authorized for this relay identity")
        target_session = {
            **session,
            "installation_id": target,
            "generation": int(relay["generation"]),
            "credential": relay["credential"],
        }
        return self._handler(target)(message, binding, target_session)

    def _tls_dispatch(self, profile, message, binding):
        installation_id = message.get("installation_id")
        if not isinstance(installation_id, str):
            raise C2Error("TLS exchange must name its installation")
        for record in self.state.installation_registrations():
            registration = record["registration"]
            core = record["core"]
            if core.get("relay_via"):
                continue
            if (registration["installation_id"] == installation_id
                    and profile in registration.get("transport_order", [])):
                return self._handler(installation_id)(
                    message, binding, None, tls=True, profile=profile)
        # The installation may be a relay client of an authorized outpost.
        for parent in self.state.installation_registrations():
            registration = parent["registration"]
            gateway = registration.get("relay_gateway", {})
            if not isinstance(gateway, dict) or gateway.get("transport") != profile:
                continue
            client = registration.get("relay_clients", {}).get(installation_id)
            if not client:
                continue
            handler = self._handler(parent["registration"]["installation_id"])
            session = {
                "installation_id": installation_id,
                "generation": int(client["generation"]),
                "credential": client["credential"],
                "binding_bytes": channel_binding(binding, int(client["generation"])),
            }
            answer = handler(message, binding, session)
            return answer
        raise C2Error("TLS installation is not declared for this carrier")

    # -- local control -----------------------------------------------------
    def worker_scope(self, owner_id):
        """Return the engagement a worker currently holds, if any."""
        entry = self.worker_leases.get(owner_id)
        if entry is None:
            return None
        return entry["engagement_id"]

    def worker_fence(self, owner_id, engagement_id, fence_token):
        """Validate that ``owner_id`` holds the current worker lease."""
        entry = self.worker_leases.get(owner_id)
        if entry is None or entry["engagement_id"] != engagement_id:
            raise BrokerError("worker has no active engagement lease")
        if entry["fence_token"] != fence_token:
            raise LeaseError("stale worker fence")
        self.state.check_lease(owner_id, engagement_id, fence_token)
        return entry

    def acquire_worker_lease(self, message):
        owner = message.get("owner_id")
        engagement_id = message.get("engagement_id")
        if not isinstance(owner, str) or not owner:
            raise BrokerError("worker lease requires owner_id")
        if not isinstance(engagement_id, str) or not engagement_id:
            raise BrokerError("worker lease requires engagement_id")
        # A replacement worker must prove the prior owner is gone before it
        # can adopt the same engagement; the state fence makes the old owner
        # stale, so a zombie pane cannot mutate access.
        previous = self.worker_leases.get(owner)
        if previous and previous["engagement_id"] != engagement_id:
            raise BrokerError("worker already holds a different engagement")
        fence = self.state.acquire_lease(
            owner, engagement_id,
            ttl_seconds=int(message.get("ttl_seconds", self.worker_ttl)))
        self.worker_leases[owner] = {
            "engagement_id": engagement_id,
            "fence_token": fence,
            "pane": message.get("pane"),
            "acquired_at": time.time(),
        }
        self.journal_record("worker.lease.acquire", {
            "owner_id": owner, "engagement_id": engagement_id,
            "fence_token": fence, "pane": message.get("pane"),
        })
        return {"type": "WORKER_LEASE", "owner_id": owner,
                "engagement_id": engagement_id, "fence_token": fence,
                "ttl_seconds": int(message.get("ttl_seconds", self.worker_ttl))}

    def heartbeat_worker_lease(self, message):
        owner = message.get("owner_id")
        engagement_id = message.get("engagement_id")
        fence_token = message.get("fence_token")
        self.worker_fence(owner, engagement_id, fence_token)
        entry = self.worker_leases[owner]
        new_fence = self.state.acquire_lease(
            owner, engagement_id,
            ttl_seconds=int(message.get("ttl_seconds", self.worker_ttl)))
        entry["fence_token"] = new_fence
        entry["heartbeat_at"] = time.time()
        return {"type": "WORKER_HEARTBEAT", "owner_id": owner,
                "engagement_id": engagement_id, "fence_token": new_fence}

    def release_worker_lease(self, message):
        owner = message.get("owner_id")
        engagement_id = message.get("engagement_id")
        fence_token = message.get("fence_token")
        self.worker_fence(owner, engagement_id, fence_token)
        self.state.release_lease(owner, engagement_id, fence_token)
        self.worker_leases.pop(owner, None)
        self.journal_record("worker.lease.release", {
            "owner_id": owner, "engagement_id": engagement_id,
            "fence_token": fence_token,
        })
        return {"type": "WORKER_RELEASED", "owner_id": owner,
                "engagement_id": engagement_id}

    def transfer_worker_lease(self, message):
        """Replacement worker adopts the prior worker's engagement lease."""
        old_owner = message.get("owner_id")
        new_owner = message.get("new_owner_id")
        engagement_id = message.get("engagement_id")
        old_fence = message.get("fence_token")
        if not isinstance(new_owner, str) or not new_owner:
            raise BrokerError("replacement owner_id required")
        self.worker_fence(old_owner, engagement_id, old_fence)
        # Acquiring under the new owner increments the same engagement fence,
        # which makes the old pane stale even if it is still alive.
        fence = self.state.acquire_lease(
            new_owner, engagement_id,
            ttl_seconds=int(message.get("ttl_seconds", self.worker_ttl)))
        self.worker_leases[new_owner] = {
            "engagement_id": engagement_id, "fence_token": fence,
            "pane": message.get("pane"),
            "adopted_from": old_owner, "acquired_at": time.time(),
        }
        self.worker_leases.pop(old_owner, None)
        self.journal_record("worker.lease.transfer", {
            "owner_id": new_owner, "previous_owner": old_owner,
            "engagement_id": engagement_id, "fence_token": fence,
        })
        return {"type": "WORKER_TRANSFERRED", "owner_id": new_owner,
                "previous_owner": old_owner,
                "engagement_id": engagement_id, "fence_token": fence}

    def journal_record(self, event, payload):
        # Keep lease transitions in the same bounded journal as the broker.
        self.state.record_observation(
            source="runtime_broker",
            structured={"event": event, **payload},
            safety_label="redacted")

    def status(self):
        installations = []
        for record in self.state.installation_registrations():
            registration = record["registration"]
            installation_id = registration["installation_id"]
            policy = self.state.installation_policy(installation_id)
            installations.append({
                "installation_id": installation_id,
                "generation": registration["generation"],
                "platform": registration.get("platform"),
                "desired_state": policy.get("desired_state"),
                "observed_state": policy.get("observed_state"),
                "revoked": policy.get("revoked_at") is not None,
                "transport_order": registration.get("transport_order"),
                "auto_failover": registration.get("auto_failover"),
                "grant_id": policy.get("grant_id"),
                "budget": self.state.budget_summary(policy["grant_id"]),
                "jobs": self.state.pending_requests(installation_id),
                "counters": {k: v for k, v in self.counters.items()
                             if k.startswith(installation_id + ":")},
            })
        return {"protocol": "sapper-broker/1", "installations": installations,
                "worker_leases": [
                    {"owner_id": owner, **entry}
                    for owner, entry in sorted(self.worker_leases.items())
                ],
                "headends": {
                    "ssh": [list(key) for key in self.ssh_gateways],
                    "tls": [list(key) for key in self.tls_headends],
                }}

    def _request(self, message):
        if not isinstance(message, dict):
            raise BrokerError("control request must be an object")
        kind = message.get("type")
        if kind == "STATUS":
            return {"type": "STATUS", **self.status()}
        if kind == "WORKER_LEASE":
            return self.acquire_worker_lease(message)
        if kind == "WORKER_HEARTBEAT":
            return self.heartbeat_worker_lease(message)
        if kind == "WORKER_RELEASE":
            return self.release_worker_lease(message)
        if kind == "WORKER_TRANSFER":
            return self.transfer_worker_lease(message)
        if kind == "WORKER_FENCE":
            return {"type": "WORKER_FENCE", **self.worker_fence(
                message.get("owner_id"), message.get("engagement_id"),
                message.get("fence_token"))}
        if kind == "CONFIG":
            installation_id = message.get("installation_id")
            record = self._registration(installation_id)
            runtime = self.state.installation_runtime(installation_id)
            # The outpost's own authenticated control channel may fetch this
            # over a future config push.  The operator CLI redacts it; this
            # response is only returned to the local, owner-only socket.
            return {"type": "CONFIG", "installation_id": installation_id,
                    "registration": record["registration"],
                    "runtime": runtime}
        if kind == "ENQUEUE":
            installation_id = message.get("installation_id")
            request = message.get("request")
            if message.get("owner_id") is not None:
                self.worker_fence(
                    message.get("owner_id"),
                    message.get("engagement_id"),
                    message.get("fence_token"))
            operation_id = self.state.enqueue_request(
                installation_id, request,
                operation_id=message.get("operation_id"))
            return {"type": "ENQUEUED", "operation_id": operation_id}
        if kind == "QUERY":
            result = self.state.query_request(
                message.get("installation_id"), message.get("operation_id"),
                message.get("request_digest"))
            return {"type": "QUERY_RESULT", "result": result}
        if kind == "LIST_JOBS":
            return {"type": "JOB_RECORDS",
                    "jobs": self.state.pending_requests(message.get("installation_id"))}
        if kind == "PAUSE":
            self.state.set_installation_runtime(
                message.get("installation_id"),
                pause_until=message.get("next_wake", 0))
            return {"type": "PAUSE_ACK", "next_wake": message.get("next_wake", 0)}
        if kind == "RESUME":
            self.state.set_installation_runtime(
                message.get("installation_id"), pause_until=0)
            return {"type": "RESUME_ACK"}
        if kind == "REVOKE":
            self.state.revoke_installation(message.get("installation_id"))
            return {"type": "REVOKED",
                    "installation_id": message.get("installation_id")}
        if kind == "TRANSPORT":
            return self._set_transport(message)
        if kind == "RELOAD":
            return self.reload_headends()
        raise BrokerError("unsupported broker request")

    def _set_transport(self, message):
        installation_id = message.get("installation_id")
        order = message.get("transport_order")
        record = self._registration(installation_id)
        registration = record["registration"]
        if (not isinstance(order, list) or not order
                or any(name not in registration["profiles"] for name in order)
                or len(set(order)) != len(order)):
            raise BrokerError("transport_order must list declared profiles once")
        registration["transport_order"] = list(order)
        if "auto_failover" in message:
            registration["auto_failover"] = bool(message["auto_failover"])
        self.state.save_installation_registration(
            installation_id, registration, record["core"])
        with self._lock:
            self.handlers.pop(installation_id, None)
        # Push the new ordering to the outpost on its next contact.  The
        # registration was just updated, so clear the cached handler.
        with self._lock:
            self.handlers.pop(installation_id, None)
        return {"type": "TRANSPORT_SET", "transport_order": order,
                "auto_failover": registration["auto_failover"]}

    def serve(self, *, background=False):
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        self._server = _UnixServer(self.socket_path, _ControlHandler, self)
        os.chmod(self.socket_path, 0o600)
        self._running = True
        if background:
            self._thread = threading.Thread(target=self._server.serve_forever,
                                            daemon=True)
            self._thread.start()
            return self
        try:
            self._server.serve_forever()
        finally:
            self.close()
        return self

    def stop_headends(self):
        for gateway in self.ssh_gateways.values():
            gateway.close()
        for headend in self.tls_headends.values():
            headend.close()
        self.ssh_gateways = {}
        self.tls_headends = {}
        with self._lock:
            self._running = False

    def reload_headends(self):
        """Re-read protected registrations and restart only declared endpoints."""
        self.stop_headends()
        self.start_headends()
        return {"type": "HEADENDS_RELOADED",
                "ssh": [list(key) for key in self.ssh_gateways],
                "tls": [list(key) for key in self.tls_headends]}

    def close(self):
        self.stop_headends()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass


class _ControlHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        data = bytearray()
        while len(data) <= MAX_CONTROL_BYTES:
            block = self.request.recv(65536)
            if not block:
                break
            data.extend(block)
            if b"\n" in block:
                break
        if len(data) > MAX_CONTROL_BYTES:
            raise BrokerError("control request exceeds bound")
        try:
            message = json.loads(bytes(data).split(b"\n", 1)[0])
            answer = self.server.broker._request(message)
        except Exception as exc:
            answer = {"type": "ERROR", "error": str(exc)[:1024]}
        self.request.sendall(encode_json(answer) + b"\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args(argv)
    broker = CoreBroker(args.state_root, args.socket)
    lock_path = broker.root / "broker.pid"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("runtime_broker: another broker owns this state", file=sys.stderr)
        return 1
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()) + "\n")
    handle.flush()
    stopping = threading.Event()

    def stop(*_):
        stopping.set()
        if broker._server is not None:
            threading.Thread(target=broker._server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGHUP, lambda *_: threading.Thread(
        target=broker.reload_headends, daemon=True).start())
    try:
        broker.start_headends()
        broker.serve(background=not args.serve)
        if args.serve:
            while not stopping.wait(1):
                pass
    except KeyboardInterrupt:
        pass
    finally:
        broker.close()
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass
    return 0


def control_request(socket_path, message, *, timeout=30):
    """Send one bounded request to the protected local broker."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(socket_path))
        client.sendall(encode_json(message) + b"\n")
        data = bytearray()
        while len(data) <= MAX_CONTROL_BYTES:
            block = client.recv(65536)
            if not block:
                break
            data.extend(block)
            if b"\n" in block:
                break
        if len(data) > MAX_CONTROL_BYTES:
            raise BrokerError("broker response exceeds bound")
        return json.loads(bytes(data).split(b"\n", 1)[0])
    finally:
        client.close()


__all__ = ["BrokerError", "CoreBroker", "control_request"]