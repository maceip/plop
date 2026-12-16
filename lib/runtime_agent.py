#!/usr/bin/env python3
"""Authorized outbound Sapper outpost with durable jobs and silent scheduling."""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

try:  # POSIX advisory locking; Windows keeps a lock file and a PID check.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from runtime_channel import (
    PROTOCOL, new_session_secret, signed_message, validate_hello, validate_signed,
)
from runtime_requests import (
    OutpostAgent, OutpostRequestHandler, RefillLedger, RequestRefusal,
    load_registration,
)
from runtime_ssh import OutpostSSHClient, RelayGateway, ssh_host_key

LOG = logging.getLogger("sapper.outpost")


def _pid_alive(pid: int) -> bool:
    """Windows has no portable kill-0; OpenProcess via ctypes is the check."""
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False
    except (AttributeError, ValueError):  # pragma: no cover
        return False


def log_event(event, **fields):
    """Structured journal output. Never pass credentials or command output."""
    LOG.info(json.dumps({"event": event, **fields}, sort_keys=True))


class OutpostError(RuntimeError):
    pass


class Outpost:
    """Compatibility facade over the one-shot, transport-independent agent."""

    def __init__(self, config: dict | Path):
        if isinstance(config, Path):
            self.registration = load_registration(config)
            self.config_path = config
        else:
            self.registration = load_registration_dict(config)
            self.config_path = None
        self.config = self.registration.data
        self.installation_id = self.registration.installation_id
        self.generation = self.registration.generation
        self.credential = self.registration.credential
        self.platform = self.registration.platform
        self.pause_seconds = self.registration.pause_seconds
        self.profiles = self.registration.profiles
        self.transport_order = self.registration.transport_order
        self.auto_failover = self.registration.auto_failover
        self.routes = self.registration.routes
        self.ledger = RefillLedger(
            self.registration.workspace_root / "outpost.sqlite3")
        stored = self.ledger.stored_config()
        if stored is not None:
            if (stored.get("installation_id") != self.registration.installation_id
                    or stored.get("generation") != self.registration.generation):
                raise OutpostError("stored configuration changed installation identity")
            if stored.get("credential") != self.registration.credential:
                raise OutpostError("stored configuration changed installation credential")
            self.registration = load_registration_dict(stored)
            self.config = self.registration.data
            self.profiles = self.registration.profiles
            self.transport_order = self.registration.transport_order
            self.auto_failover = self.registration.auto_failover
            self.routes = self.registration.routes
            self.pause_seconds = self.registration.pause_seconds
        self.service = OutpostAgent(
            self.registration, self.ledger, config_path=self.config_path)
        self.next_wake = self.ledger.schedule()["next_wake"]
        self.stop_event = False
        self.relay = None
        self.relay_gateway = None
        self.downstream = {}
        self.discovery_report = {}
        self.relay_client = None
        self._start_relay_gateway()
        self._ensure_relay_client()

    def start(self, *, once: bool):
        if self.registration.discovery:
            result = self.service.run_once(force=bool(once))
            self._run_discovery()
            self._install_relay(True)
            self.next_wake = self.ledger.schedule()["next_wake"]
            return {**result, "relay": self.relay}
        result = self.service.run_once(force=bool(once))
        self.next_wake = self.ledger.schedule()["next_wake"]
        return result

    def _run_discovery(self):
        spec = self.registration.discovery
        targets = spec.get("targets", [])
        ports = spec.get("ports", [])
        timeout = spec.get("timeout_seconds", 2)
        max_probes = spec.get("max_probes", 64)
        if not isinstance(targets, list) or not targets or len(targets) > 64:
            raise OutpostError("discovery targets must be bounded and explicit")
        if not isinstance(ports, list) or not ports or len(ports) > 32:
            raise OutpostError("discovery ports must be bounded and explicit")
        probes = [(target, port) for target in targets for port in ports]
        if len(probes) > max_probes:
            raise OutpostError("discovery exceeds max_probes authorization")
        hosts = []
        for target, port in probes:
            entry = {"host": target, "port": port, "reachable": False}
            try:
                with socket.create_connection((target, port), timeout=timeout):
                    entry["reachable"] = True
            except OSError as exc:
                entry["error"] = str(exc)[:160]
            if entry["reachable"] and port == 22:
                try:
                    entry["ssh"] = ssh_host_key(target, port, timeout)
                except Exception as exc:
                    entry["ssh_error"] = str(exc)[:160]
            hosts.append(entry)
        self.discovery_report = {
            "targets": targets, "ports": ports, "probed": len(probes),
            "hosts": hosts, "observed_at": time.time(),
        }
        return self.discovery_report

    def _relay_clients(self):
        clients = self.registration.relay_clients
        if not isinstance(clients, dict):
            raise OutpostError("relay clients must be an object")
        return clients

    def _start_relay_gateway(self):
        gateway = self.registration.relay_gateway
        if not gateway:
            return
        # The gateway's SSH allowlist is transport material; relay_clients is
        # protocol-level route metadata.  They are intentionally separate.
        clients = gateway["clients"]
        self.relay_gateway = RelayGateway({
            "host": gateway["host"],
            "port": gateway["port"],
            "host_private_key": gateway["host_private_key"],
            "clients": clients,
            "timeout_seconds": gateway.get("timeout_seconds", 10),
            "max_streams": gateway.get("max_streams", 16),
            "max_frame_bytes": gateway.get("max_frame_bytes", 65536),
        })
        self.service.relay_gateway = self.relay_gateway

    def _serve_downstream(self, stream):
        """Serve the downstream outpost protocol on one forwarded channel.

        The channel is already authenticated by the relay SSH transport and
        carries this outpost's identity.  Requests are signed with the
        per-channel session; responses are signed the same way.
        """
        try:
            from runtime_channel import read_frame, encode_frame
            session = stream.session
            handler = OutpostRequestHandler(
                self.ledger, self.registration, self._send_route)
            while True:
                message = read_frame(stream)
                validate_signed(message, session)
                answer = handler.dispatch(message)
                stream.sendall(encode_frame(signed_message(answer, session)))
        except (EOFError, OSError, ValueError):
            pass
        finally:
            stream.close()

    def _send_route(self, route, message):
        return self.service._send_route(route, message)

    def _ensure_relay_client(self, force=False):
        if not self.registration.relay_client:
            return
        if self.relay_client is not None and not force:
            return
        if self.relay_client is not None:
            try:
                self.relay_client.close()
            except Exception:
                pass
        client = OutpostSSHClient(self.registration.relay_client["profile"])
        try:
            client.connect(
                self.installation_id, self.generation, self.credential)
            client.serve(self._serve_downstream, persistent=True)
        except Exception:
            client.close()
            raise
        self.relay_client = client

    def _stop_relay_gateway(self):
        if self.relay_gateway is not None:
            self.relay_gateway.close()
            self.relay_gateway = None

    def _install_relay(self, enabled):
        self.relay = bool(enabled)
        return {"enabled": self.relay,
                "targets": self.registration.discovery.get("targets", []),
                "ports": self.registration.discovery.get("ports", [])}

    def _relay_profile(self, target, port, host_key_path, private_key_path):
        return {
            "host": target, "port": port,
            "server_key_path": str(host_key_path),
            "outpost_private_key": str(private_key_path),
            "timeout_seconds": 10,
        }

    def reload(self):
        """Re-read registration from disk without losing the durable ledger."""
        if self.config_path is None:
            raise OutpostError("a file-backed registration is required for reload")
        registration = load_registration(self.config_path)
        if registration.workspace_root != self.registration.workspace_root:
            raise OutpostError("registration workspace cannot change during reload")
        stored = self.ledger.stored_config()
        if stored is not None:
            if (stored.get("installation_id") != registration.installation_id
                    or stored.get("generation") != registration.generation
                    or stored.get("credential") != registration.credential):
                raise OutpostError("stored configuration conflicts with protected registration")
            registration = load_registration_dict(stored)
        self.registration = registration
        self.config = registration.data
        self.profiles = registration.profiles
        self.transport_order = registration.transport_order
        self.auto_failover = registration.auto_failover
        self.routes = registration.routes
        self.pause_seconds = registration.pause_seconds
        self.service = OutpostAgent(
            self.registration, self.ledger, config_path=self.config_path)
        self.next_wake = self.ledger.schedule()["next_wake"]
        self.discovery_report = {}
        if self.relay is not None:
            self._install_relay(self.relay)
        self._stop_relay_gateway()
        self._start_relay_gateway()
        self._ensure_relay_client(force=True)
        return {"status": "reloaded", "generation": self.generation,
                "transport_order": self.transport_order,
                "auto_failover": self.auto_failover}

    def request_contact(self, reason="operator"):
        return self.service.request_contact(reason)

    def pause(self, seconds):
        result = self.service.pause(seconds)
        self.next_wake = result["next_wake"]
        return result

    def resume(self):
        result = self.service.resume()
        self.next_wake = result["next_wake"]
        return result

    def _reachable_ssh(self):
        if not self.discovery_report:
            self._run_discovery()
        return [host for host in self.discovery_report.get("hosts", [])
                if host.get("reachable") and host.get("ssh")]

    def relay_request(self, message):
        if not self.relay:
            raise OutpostError("relay is not enabled for this outpost")
        if not isinstance(message, dict):
            raise OutpostError("relay request must be an object")
        target = message.get("target")
        port = message.get("port", 22)
        if target not in self.registration.discovery.get("targets", []):
            raise OutpostError("relay target is outside authorized discovery scope")
        host = next((item for item in self._reachable_ssh()
                     if item["host"] == target and item["port"] == port),
                    None)
        if host is None:
            raise OutpostError("relay target is not a discovered reachable SSH host")
        key_path = self.relay_path("relay-client.key")
        host_key_path = self.relay_path("relay-host.pub")
        if not key_path.is_file():
            from runtime_ssh import generate_keypair
            private, public = generate_keypair()
            key_path.write_text(private)
            host_key_path.write_text(public)
        host_key = host["ssh"]
        # Use the discovered host key as the pin.
        host_key_path.write_text(host_key["public_key"])
        return {
            "host": target, "port": port,
            "server_key_path": str(host_key_path),
            "outpost_private_key": str(key_path),
            "timeout_seconds": 10,
        }

    def relay_path(self, name):
        return self.registration.workspace_root / name

    def relay_client_registration(self):
        return self.registration.relay_client

    def start_downstream(self, target, port=22, installation_id=None,
                         credential=None):
        profile = self.relay_request({"target": target, "port": port})
        installation_id = installation_id or f"inst_{os.urandom(8).hex()}"
        credential = credential or new_session_secret()
        # Use a separate downstream identity key; the relay host key is
        # written by relay_request and is not reused for authentication.
        from runtime_ssh import generate_keypair
        private, _public = generate_keypair()
        downstream_key = self.relay_path(
            f"downstream-{installation_id}.key")
        downstream_key.write_text(private)
        profile["outpost_private_key"] = str(downstream_key)
        registration = {
            "installation_id": installation_id,
            "generation": 1,
            "credential": credential,
            "workspace_root": str(self.registration.workspace_root /
                                  f"downstream-{installation_id}"),
            "profiles": {"native_ssh": profile},
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "linux",
            "timeout": 10,
            "request_policy": "direct_only",
            "routes": {},
            "interval_seconds": 0,
            "pause_seconds": 0,
            "retry_window_seconds": 3600,
            "retry_cap": 8,
        }
        client = OutpostSSHClient(profile)
        client.connect(installation_id, 1, credential)
        self.downstream[installation_id] = {
            "client": client, "registration": registration,
            "credential": credential,
        }
        return {"installation_id": installation_id,
                "credential": credential,
                "profile": profile}

    def relay_work(self, installation_id, request):
        if installation_id not in self.downstream:
            raise OutpostError("unknown downstream installation")
        return self.downstream[installation_id]["client"].request(request)

    def shutdown(self):
        self.stop_event = True
        self._stop_relay_gateway()
        if self.relay_client is not None:
            try:
                self.relay_client.close()
            except Exception:
                pass
            self.relay_client = None
        for item in self.downstream.values():
            try:
                item["client"].close()
            except Exception:
                pass
        self.downstream.clear()
        self.ledger.close()


class OutpostDaemon:
    """Signal-driven service loop with zero idle network contact.

    The loop sleeps until the durable next-wake time, a refill is due, or an
    explicit signal arrives.  It never polls the network to discover work.
    """

    def __init__(self, config: Path):
        self.config_path = Path(config)
        self.outpost = Outpost(self.config_path)
        self.stop_requested = threading.Event()
        self.wake_requested = threading.Event()
        self.force_next = False
        self.reload_requested = False
        self.pid_handle = None
        self.failures = 0

    def _signal(self, signum, _frame):
        if signum in (signal.SIGTERM, signal.SIGINT):
            self.stop_requested.set()
            self.wake_requested.set()
        elif signum == signal.SIGUSR1:
            self.force_next = True
            self.wake_requested.set()
        elif signum == signal.SIGHUP:
            self.reload_requested = True
            self.wake_requested.set()

    def _install_signals(self):
        for name in ("SIGTERM", "SIGINT", "SIGUSR1", "SIGHUP"):
            signum = getattr(signal, name, None)
            if signum is not None:
                signal.signal(signum, self._signal)

    def _lock_instance(self):
        root = self.outpost.registration.workspace_root
        root.mkdir(parents=True, exist_ok=True)
        path = root / "outpost.pid"
        handle = open(path, "a+")
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:  # Windows: another live PID in this file owns the ledger.
                prior = handle.read().strip()
                if prior.isdigit() and int(prior) != os.getpid() and _pid_alive(int(prior)):
                    handle.close()
                    raise OutpostError("an outpost daemon already owns this ledger")
                handle.seek(0)
                handle.truncate()
        except BlockingIOError as exc:
            handle.close()
            raise OutpostError("an outpost daemon already owns this ledger") from exc
        handle.seek(0)
        handle.truncate()
        handle.write(str(os.getpid()) + "\n")
        handle.flush()
        self.pid_handle = handle
        return path

    def _unlock_instance(self):
        if self.pid_handle is None:
            return
        try:
            self.pid_handle.close()
        finally:
            self.pid_handle = None

    def _wait_for_contact(self):
        schedule = self.outpost.ledger.schedule()
        wake = schedule.get("next_wake") or 0
        if self.force_next:
            return 0
        if not wake:
            return None
        return max(0, wake - time.time())

    def _sleep(self, timeout):
        # A signal can arrive between run_once() and this wait.  Clearing the
        # event first loses that wakeup and leaves the daemon asleep until the
        # next deadline (up to the 30s failure backoff observed in the lab).
        if timeout == 0:
            self.wake_requested.clear()
            return
        self.wake_requested.wait(timeout)
        self.wake_requested.clear()

    def _request_contact(self, reason):
        self.force_next = True
        self.wake_requested.set()
        return {"status": "contact_requested", "reason": reason}

    def run(self):
        self._install_signals()
        self._lock_instance()
        try:
            schedule = self.outpost.ledger.schedule()
            first_contact = not self.outpost.ledger.has_contacted()
            wake = schedule.get("next_wake") or 0
            if first_contact and self.outpost.pause_seconds:
                wake = time.time() + self.outpost.pause_seconds
                self.outpost.ledger.set_schedule(next_wake=wake)
            elif not wake or wake <= time.time():
                # A service start is an authorized reconciliation contact,
                # including after a real reboot. It is not an idle beacon.
                self.force_next = True
            log_event(
                "daemon_start",
                installation_id=self.outpost.installation_id,
                generation=self.outpost.generation,
                transport_order=self.outpost.transport_order,
                auto_failover=self.outpost.auto_failover,
            )
            while not self.stop_requested.is_set():
                try:
                    if self.reload_requested:
                        self.reload_requested = False
                        log_event("reload", **self.outpost.reload())
                    force = self.force_next
                    self.force_next = False
                    if self.outpost.registration.relay_client:
                        # A relay client's upstream connection is a persistent
                        # forward for core-initiated work, not a core head-end
                        # to poll.  Reconcile the forward only on an explicit
                        # wake request.
                        if force:
                            self.outpost._ensure_relay_client(force=True)
                        result = {"status": "relay_client_ready",
                                  "network_contacts": 0}
                    else:
                        result = self.outpost.service.run_once(force=force)
                    self.failures = 0
                    if result.get("status") == "contacted":
                        log_event(
                            "contact",
                            profile=result.get("profile"),
                            reason=result.get("reason"),
                            outcome=result.get("outcome", {}).get("status"),
                            next_wake=result.get("next_wake", 0),
                        )
                    else:
                        log_event(
                            "dormant",
                            next_wake=result.get("next_wake", 0),
                            network_contacts=result.get("network_contacts", 0),
                        )
                except Exception as exc:
                    self.failures += 1
                    delay = min(60, 2 ** min(self.failures, 6))
                    log_event("contact_error", error=str(exc)[:256],
                              retry_seconds=delay)
                    # Preserve the authorized reconciliation intent across the
                    # failure.  Sleeping alone would strand a start-up contact
                    # until an unrelated signal arrived.
                    self.outpost.ledger.set_schedule(
                        next_wake=time.time() + delay)
                    self._sleep(delay)
                    continue
                # Sleep until the durable wake deadline or a signal. A
                # contacted result with next_wake=0 is dormant until the
                # next explicit signal, not an idle polling loop.
                timeout = self._wait_for_contact()
                if self.force_next:
                    timeout = 0
                self._sleep(timeout)
            log_event("daemon_stop",
                      installation_id=self.outpost.installation_id)
        finally:
            self._unlock_instance()
            self.outpost.shutdown()


def load_registration_dict(config):
    if not isinstance(config, dict):
        raise OutpostError("outpost config must be an object")
    try:
        from runtime_requests import Registration
        return Registration(config)
    except RequestRefusal as exc:
        raise OutpostError(str(exc)) from exc


def _signal_daemon(config_path, signum):
    """Wake a running daemon; a no-op where the signal does not exist.

    On Windows there is no SIGUSR1/SIGHUP, and the durable wake deadline is
    the only scheduling input.  Returning False here is not an error.
    """
    if signum is None:
        return False
    registration = load_registration(config_path)
    pid_path = registration.workspace_root / "outpost.pid"
    try:
        pid = int(pid_path.read_text().strip())
        os.kill(pid, signum)
        return True
    except (OSError, ValueError):
        return False


def build_parser():
    parser = argparse.ArgumentParser(
        description="Sapper outbound authorized managed outpost")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument(
        "--transport",
        choices=["native_ssh", "https_application", "mutual_tls_direct"])
    parser.add_argument("--pause", type=int, metavar="SECONDS")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--force-contact", action="store_true")
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(message)s",
        stream=sys.stdout,
    )
    agent = None
    try:
        if args.daemon:
            OutpostDaemon(args.config).run()
            return
        agent = Outpost(args.config)
        if args.transport:
            agent.registration.transport_order = [args.transport]
            agent.registration.auto_failover = False
            agent.transport_order = [args.transport]
            agent.auto_failover = False
            agent.service = OutpostAgent(
                agent.registration, agent.ledger, config_path=agent.config_path)
        if args.pause is not None:
            if not 0 <= args.pause <= 7 * 86400:
                raise OutpostError("pause seconds outside safety bounds")
            result = agent.pause(args.pause)
            # SIGHUP reloads registration and re-evaluates the wake deadline
            # without forcing an out-of-band contact.
            _signal_daemon(args.config, getattr(signal, "SIGHUP", None))
        elif args.resume:
            result = agent.resume()
            _signal_daemon(args.config, getattr(signal, "SIGUSR1", None))
        else:
            result = agent.start(once=args.force_contact)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, RequestRefusal, OutpostError) as exc:
        raise SystemExit(f"outpost: {exc}")
    finally:
        if agent is not None:
            try:
                agent.shutdown()
            except (AttributeError, ValueError):
                pass


if __name__ == "__main__":
    main()