"""Durable request/refill protocol shared by the core and its outposts.

An outpost initiates every exchange with REQUEST_WORK. The core answers with
one durable assignment, QUERY for a known operation, or NO_WORK. Accepted work
is committed before execution and results are refilled on a later contact.
There is no idle beacon loop.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

from runtime_channel import (
    C2Error, PROTOCOL, channel_binding, encode_frame, read_frame,
    request_digest, signed_message, validate_hello, validate_signed,
)
from runtime_jobs import JobError, RemoteJobs
from runtime_state import AuthorizationError


class RequestRefusal(C2Error):
    pass


class OperationRefusal(RequestRefusal):
    pass


class ExecutionRefusal(RequestRefusal):
    pass


def operation_kind(request):
    if not isinstance(request, dict):
        raise RequestRefusal("operation request must be an object")
    return {"exec": "EXEC", "transfer-in": "TRANSFER", "relay": "RELAY",
            "discover": "DISCOVER"}.get(request.get("operation"), "EXEC")


def work_request(request, operation_id):
    if not isinstance(request, dict) or request.get("operation") not in (
            "exec", "transfer-in", "relay", "discover"):
        raise RequestRefusal("unknown operation method")
    return {
        "protocol": PROTOCOL, "type": "REQUEST_WORK", "request": request,
        "operation_id": operation_id,
        "request_ref": operation_id, "request_operation_ref": operation_id,
        "request_digest": request_digest(request),
        "request_kind": operation_kind(request),
    }


def validate_profile(name, profile):
    if not isinstance(profile, dict):
        raise RequestRefusal("transport profile must be an object")
    if name == "native_ssh":
        required = {"host", "port", "server_key_path", "outpost_private_key"}
        allowed = required | {"private_key_password", "timeout_seconds",
                              "max_streams", "max_frame_bytes",
                              "forward_address", "forward_port"}
    elif name in ("https_application", "mutual_tls_direct"):
        required = {"host", "port", "client_cert", "client_key", "ca_cert"}
        allowed = required | {"server_name", "path", "timeout_seconds"}
    else:
        raise RequestRefusal(f"unsupported transport profile {name!r}")
    if not required <= set(profile) or set(profile) - allowed:
        raise RequestRefusal(f"{name} profile fields are incomplete or unauthorized")
    if not isinstance(profile.get("host"), str) or not profile["host"]:
        raise RequestRefusal("transport host must be explicit")
    if type(profile.get("port")) is not int or not 1 <= profile["port"] <= 65535:
        raise RequestRefusal("transport port must be an integer in [1, 65535]")
    return profile


def _bounded(value, label, low, high):
    if type(value) is not int or not low <= value <= high:
        raise RequestRefusal(f"{label} must be an integer in [{low}, {high}]")
    return value


def _route_registration(route):
    if not isinstance(route, dict):
        raise RequestRefusal("downstream route must be an object")
    required = {"installation_id", "generation", "credential"}
    if not required <= set(route):
        raise RequestRefusal("downstream route is missing identity")
    if "via_relay" in route and type(route["via_relay"]) is not bool:
        raise RequestRefusal("via_relay must be boolean")
    if route.get("via_relay"):
        # A relayed downstream is reached through this outpost's authenticated
        # relay gateway; it needs no independent network profile.
        return route
    required |= {"profiles", "transport_order", "auto_failover", "timeout"}
    if not required <= set(route):
        raise RequestRefusal("direct downstream route is missing transport policy")
    return route


class Registration:
    """Validated installation identity, transport profiles, and wake policy."""

    REQUIRED = {
        "installation_id", "generation", "credential", "workspace_root",
        "profiles", "transport_order", "auto_failover", "platform",
        "timeout", "request_policy",
    }
    OPTIONAL = {
        "routes", "interval_seconds", "pause_seconds", "retry_window_seconds",
        "retry_cap", "endpoint", "certificate_material", "agent_instance_id",
        "discovery", "relay_gateway", "relay_clients", "relay_client",
    }

    def __init__(self, entry):
        if not isinstance(entry, dict):
            raise RequestRefusal("registration must be an object")
        missing = self.REQUIRED - set(entry)
        unknown = set(entry) - self.REQUIRED - self.OPTIONAL
        if missing or unknown:
            raise RequestRefusal(
                f"registration fields invalid: missing={sorted(missing)} "
                f"unknown={sorted(unknown)}")
        if (not isinstance(entry["installation_id"], str)
                or not entry["installation_id"].startswith("inst_")
                or len(entry["installation_id"]) < 12):
            raise RequestRefusal("invalid installation ref")
        if type(entry["generation"]) is not int or entry["generation"] < 1:
            raise RequestRefusal("positive installation generation required")
        if not isinstance(entry["credential"], str) or len(entry["credential"]) < 43:
            raise RequestRefusal("invalid session credential ref")
        root = Path(entry["workspace_root"])
        if not root.is_absolute():
            raise RequestRefusal("protected workspace absolute path required")
        if entry["platform"] not in ("linux", "windows"):
            raise RequestRefusal("platform must be linux or windows")
        if entry["request_policy"] not in ("relay_allowed", "direct_only"):
            raise RequestRefusal("outbound request must declare route authorization")
        _bounded(entry["timeout"], "timeout", 1, 3600)
        if type(entry["auto_failover"]) is not bool:
            raise RequestRefusal("auto_failover must be boolean")
        profiles = entry["profiles"]
        if not isinstance(profiles, dict) or not profiles:
            raise RequestRefusal("at least one transport profile is required")
        self.profiles = {}
        for name, profile in profiles.items():
            if name not in ("native_ssh", "https_application", "mutual_tls_direct"):
                raise RequestRefusal(f"unsupported transport profile {name!r}")
            self.profiles[name] = validate_profile(name, profile)
        order = entry["transport_order"]
        if (not isinstance(order, list) or not order
                or any(name not in self.profiles for name in order)
                or len(set(order)) != len(order)):
            raise RequestRefusal("transport_order must list declared profiles once")
        self.transport_order = list(order)
        self.auto_failover = entry["auto_failover"]
        self.installation_id = entry["installation_id"]
        self.generation = entry["generation"]
        self.credential = entry["credential"]
        self.workspace_root = root
        self.platform = entry["platform"]
        self.timeout = entry["timeout"]
        self.request_policy = entry["request_policy"]
        self.agent_instance_id = entry.get("agent_instance_id")
        self.routes = entry.get("routes", {})
        if not isinstance(self.routes, dict):
            raise RequestRefusal("routes must be an object")
        self.pause_seconds = _bounded(
            entry.get("pause_seconds", 0), "pause_seconds", 0, 7 * 86400)
        self.interval_seconds = _bounded(
            entry.get("interval_seconds", 0), "interval_seconds", 0, 7 * 86400)
        self.retry_window_seconds = _bounded(
            entry.get("retry_window_seconds", 3600),
            "retry_window_seconds", 1, 7 * 86400)
        self.retry_cap = _bounded(entry.get("retry_cap", 8), "retry_cap", 1, 1024)
        self.discovery = entry.get("discovery", {})
        if not isinstance(self.discovery, dict):
            raise RequestRefusal("discovery authorization must be an object")
        if self.discovery:
            targets = self.discovery.get("targets")
            ports = self.discovery.get("ports")
            if not isinstance(targets, list) or not targets:
                raise RequestRefusal("discovery targets must be explicit")
            if not isinstance(ports, list) or not ports:
                raise RequestRefusal("discovery ports must be explicit")
        self.relay_gateway = entry.get("relay_gateway")
        if self.relay_gateway is not None:
            self._validate_relay_gateway(self.relay_gateway)
        self.relay_client = entry.get("relay_client")
        if self.relay_client is not None:
            if not isinstance(self.relay_client, dict):
                raise RequestRefusal("relay client must be an object")
            if not isinstance(self.relay_client.get("profile"), dict):
                raise RequestRefusal("relay client requires an upstream profile")
            if not isinstance(
                    self.relay_client.get("gateway_installation_id"), str):
                raise RequestRefusal("relay client requires its gateway identity")
        self.relay_clients = entry.get("relay_clients", {})
        if not isinstance(self.relay_clients, dict):
            raise RequestRefusal("relay clients must be an object")
        for identity, client in self.relay_clients.items():
            if not isinstance(identity, str) or not identity.startswith("inst_"):
                raise RequestRefusal("relay client identity must be an inst_ identifier")
            if not isinstance(client, dict) or not isinstance(client.get("generation"), int):
                raise RequestRefusal("relay client generation must be explicit")
            if not isinstance(client.get("credential"), str) or len(client["credential"]) < 43:
                raise RequestRefusal("relay client credential must be explicit")
        self.data = dict(entry)

    @staticmethod
    def _validate_relay_gateway(gateway):
        if not isinstance(gateway, dict):
            raise RequestRefusal("relay gateway must be an object")
        required = {"host", "port", "host_private_key", "clients"}
        if not required <= set(gateway):
            raise RequestRefusal("relay gateway requires host, port, host_private_key and clients")
        if not isinstance(gateway["host"], str) or not gateway["host"]:
            raise RequestRefusal("relay gateway host must be explicit")
        if type(gateway["port"]) is not int or not 1 <= gateway["port"] <= 65535:
            raise RequestRefusal("relay gateway port must be an integer in [1, 65535]")
        if not isinstance(gateway["host_private_key"], str):
            raise RequestRefusal("relay gateway host key must be explicit")
        if not isinstance(gateway["clients"], dict) or not gateway["clients"]:
            raise RequestRefusal("relay gateway requires at least one client")

    @classmethod
    def from_file(cls, path):
        root = Path(path).resolve()
        if not root.is_file():
            raise RequestRefusal("registration must be a regular file")
        # Windows has no meaningful group/other bits; the ACL is the protection
        # mechanism there, so the mode check applies only to POSIX systems.
        if os.name == "posix" and root.stat().st_mode & 0o022:
            raise RequestRefusal(
                "registration must be protected and never group/world-writable")
        try:
            return cls(json.loads(root.read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise RequestRefusal("registration must be readable JSON") from exc


def load_registration(path):
    return Registration.from_file(path)


def load_registration_dict(entry):
    return Registration(entry)


class RefillLedger(RemoteJobs):
    """Outpost-side durable ledger with refill delivery bookkeeping."""

    def __init__(self, path):
        super().__init__(path)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(jobs)")}
        if "result_sent_at" not in columns:
            self.db.execute("ALTER TABLE jobs ADD COLUMN result_sent_at REAL")
        if "result_acked_at" not in columns:
            self.db.execute("ALTER TABLE jobs ADD COLUMN result_acked_at REAL")
        self.db.commit()

    def pending_results(self, limit=8):
        with self.mutex:
            rows = self.db.execute(
                "SELECT operation_id FROM jobs WHERE state='result' "
                "AND result_sent_at IS NULL ORDER BY completed_at LIMIT ?",
                (limit,)).fetchall()
        return [self.result_message(row["operation_id"]) for row in rows]

    def pending_result_acknowledgements(self, limit=8):
        """Results delivered but not yet acknowledged by the core."""
        with self.mutex:
            rows = self.db.execute(
                "SELECT operation_id,request_digest FROM jobs "
                "WHERE state='result' AND result_sent_at IS NOT NULL "
                "AND result_acked_at IS NULL ORDER BY completed_at LIMIT ?",
                (limit,)).fetchall()
        return [{"operation_id": row["operation_id"],
                 "request_digest": row["request_digest"]} for row in rows]

    def refill_messages(self, limit=8):
        """Results needing delivery or acknowledgement, without duplicates."""
        messages = {item["operation_id"]: item for item in self.pending_results(limit)}
        for item in self.pending_result_acknowledgements(limit):
            messages.setdefault(item["operation_id"],
                                self.result_message(item["operation_id"]))
        return list(messages.values())[:limit]

    def acknowledge_result(self, operation_id, request_digest_value):
        with self.mutex:
            cursor = self.db.execute(
                "UPDATE jobs SET result_acked_at=? WHERE operation_id=? "
                "AND request_digest=? AND state='result'",
                (time.time(), operation_id, request_digest_value))
            self.db.commit()
            if cursor.rowcount != 1:
                raise JobError("core acknowledged an unknown result")

    def result_message(self, operation_id):
        record = self.get(operation_id)
        if record is None or record["state"] != "result":
            raise JobError("operation has no terminal result")
        result = json.loads(record["result_json"])
        result["request_digest"] = record["request_digest"]
        result["operation_id"] = operation_id
        return result

    def mark_result_sent(self, operation_id, when=None):
        with self.mutex:
            self.db.execute(
                "UPDATE jobs SET result_sent_at=? WHERE operation_id=? AND state='result'",
                (time.time() if when is None else when, operation_id))
            self.db.commit()

    def resume_accepted(self):
        """Return accepted, not-yet-started work. Never rerun dispatched work."""
        with self.mutex:
            rows = self.db.execute(
                "SELECT operation_id,request_digest,request_json FROM jobs "
                "WHERE state='accepted' ORDER BY created_at LIMIT 256").fetchall()
        return [{
            "protocol": PROTOCOL, "type": "REQUEST_WORK",
            "operation_id": row["operation_id"],
            "request": json.loads(row["request_json"]),
            "request_digest": row["request_digest"],
        } for row in rows]

    def has_contacted(self):
        return self.schedule().get("last_authenticated_at") is not None


def _session(installation_id, generation, credential, binding):
    return {
        "installation_id": installation_id,
        "generation": generation,
        "credential": credential,
        "binding_bytes": channel_binding(binding, generation),
    }


class CoreRequestHandler:
    """Core-side protocol handler for one registered installation."""

    def __init__(self, state, installation_id, generation, credential):
        self.state = state
        self.installation_id = installation_id
        self.generation = generation
        self.credential = credential

    def _config_offer(self):
        """Current authenticated registration, excluding its session secret."""
        try:
            record = self.state.installation_registration(self.installation_id)
        except Exception:
            return None
        if record is None:
            return None
        runtime = self.state.installation_runtime(self.installation_id)
        revision = runtime.get("config_revision") or 0
        if revision < 1:
            return None
        registration = {key: value for key, value in record["registration"].items()
                        if key != "credential"}
        return {"revision": revision, "registration": registration}

    def _hello_ack(self):
        answer = {"protocol": PROTOCOL, "type": "HELLO_ACK",
                  "installation_id": self.installation_id,
                  "generation": self.generation}
        offer = self._config_offer()
        if offer is not None:
            answer["config_revision"] = offer["revision"]
            answer["config"] = offer
        return answer

    def ssh_handler(self, message, binding, session):
        if message.get("type") in ("HELLO", "RESUME"):
            validate_hello(message, self.installation_id, self.generation,
                           self.credential, binding)
            return self._hello_ack()
        validate_signed(message, session)
        return self.dispatch(message)

    def tls_handler(self, message, binding):
        session = _session(self.installation_id, self.generation,
                           self.credential, binding)
        if message.get("type") in ("HELLO", "RESUME"):
            validate_hello(message, self.installation_id, self.generation,
                           self.credential, binding)
            return signed_message(self._hello_ack(), session)
        validate_signed(message, session)
        return signed_message(self.dispatch(message), session)

    @staticmethod
    def _ack(results):
        return [{"operation_id": result["operation_id"],
                 "request_digest": result["request_digest"]}
                for result in results]

    def _with_ack(self, response, results):
        if results:
            response = {**response, "result_ack": self._ack(results)}
        return response

    def dispatch(self, message):
        kind = message.get("type")
        if kind == "REQUEST_WORK":
            refill = message.get("refill", [])
            self._record_refill(refill)
            acknowledged = message.get("config_revision", 0)
            if type(acknowledged) is int and acknowledged >= 0:
                self.state.acknowledge_installation_config(
                    self.installation_id, acknowledged)
            claimed = self.state.claim_request(self.installation_id)
            if claimed is not None:
                return self._with_ack(claimed, refill)
            pending = [row for row in self.state.pending_requests(self.installation_id)
                       if row["state"] in ("assigned", "dispatched")]
            runtime = self.state.installation_runtime(self.installation_id)
            pause_until = runtime.get("pause_until") or 0
            if not pending and pause_until > time.time():
                return self._with_ack(
                    {"protocol": PROTOCOL, "type": "PAUSE",
                     "next_wake": pause_until}, refill)
            if pending:
                row = pending[0]
                # The assignment was already claimed by this core. Ask for
                # the durable result; do not re-dispatch the operation.
                result = self.state.query_request(
                    self.installation_id, row["operation_id"],
                    row["request_digest"])
                if (row["state"] == "dispatched"
                        and isinstance(result, dict)
                        and result.get("type") == "OPEN_ACK"):
                    result["unresolved"] = True
                query = {"protocol": PROTOCOL, "type": "QUERY",
                         "operation_id": row["operation_id"],
                         "request_digest": row["request_digest"],
                         "query": result}
                if row.get("cancel_requested_at") is not None:
                    query["cancel_requested"] = True
                return self._with_ack(query, refill)
            canceled = [row for row in self.state.pending_requests(self.installation_id)
                        if row["state"] == "canceled"
                        and row.get("canceled_acked_at") is None]
            if canceled:
                row = canceled[0]
                self.state.acknowledge_cancellation(
                    self.installation_id, row["operation_id"],
                    row["request_digest"])
                return self._with_ack(
                    {"protocol": PROTOCOL, "type": "QUERY",
                     "operation_id": row["operation_id"],
                     "request_digest": row["request_digest"],
                     "query": {"protocol": PROTOCOL, "type": "OPEN_ACK",
                               "operation_id": row["operation_id"],
                               "request_digest": row["request_digest"],
                               "state": "canceled",
                               "disposition": "canceled_before_dispatch"}},
                    refill)
            return self._with_ack(
                {"protocol": PROTOCOL, "type": "NO_WORK"}, refill)
        if kind == "RESULT":
            self._record_refill([message])
            return self._with_ack(
                {"protocol": PROTOCOL, "type": "NO_WORK"}, [message])
        if kind == "QUERY":
            operation_id = message.get("operation_id")
            result = self.state.query_request(
                self.installation_id, operation_id, message.get("request_digest"))
            if result is None:
                raise RequestRefusal("unknown original operation")
            return result
        if kind == "LIST_JOBS":
            return {"protocol": PROTOCOL, "type": "JOB_RECORDS",
                    "jobs": self.state.pending_requests(self.installation_id)}
        if kind == "CANCEL":
            return {"protocol": PROTOCOL, "type": "ACK_CANCEL",
                    **self.state.request_cancel(
                        self.installation_id, message.get("operation_id"))}
        raise RequestRefusal("unsupported core request")

    def _record_refill(self, refill):
        if not isinstance(refill, list) or len(refill) > 8:
            raise RequestRefusal("refill must be a bounded list")
        for result in refill:
            if not isinstance(result, dict):
                raise RequestRefusal("refill entries must be result objects")
            self.state.record_request_result(self.installation_id, result)


class OutpostRequestHandler:
    """Outpost-side protocol handler, including authorized relay routes."""

    def __init__(self, ledger, registration, sender):
        self.ledger = ledger
        self.registration = registration
        self.sender = sender

    def _hello_ack(self):
        return {"protocol": PROTOCOL, "type": "HELLO_ACK",
                "installation_id": self.registration.installation_id,
                "generation": self.registration.generation}

    def ssh_handler(self, message, binding, session):
        if message.get("type") in ("HELLO", "RESUME"):
            validate_hello(message, self.registration.installation_id,
                           self.registration.generation,
                           self.registration.credential, binding)
            return self._hello_ack()
        validate_signed(message, session)
        return self.dispatch(message)

    def tls_handler(self, message, binding):
        session = _session(self.registration.installation_id,
                           self.registration.generation,
                           self.registration.credential, binding)
        if message.get("type") in ("HELLO", "RESUME"):
            validate_hello(message, self.registration.installation_id,
                           self.registration.generation,
                           self.registration.credential, binding)
            return signed_message(self._hello_ack(), session)
        validate_signed(message, session)
        return signed_message(self.dispatch(message), session)

    def dispatch(self, message):
        kind = message.get("type")
        if kind == "REQUEST_WORK":
            return self._execute(message)
        if kind == "QUERY":
            return self.ledger.query(message.get("operation_id"),
                                    message.get("request_digest"))
        if kind == "LIST_JOBS":
            return {"protocol": PROTOCOL, "type": "JOB_RECORDS",
                    "jobs": self.ledger.pending()}
        if kind == "CANCEL":
            return {"protocol": PROTOCOL, "type": "ACK_CANCEL",
                    "operation_id": message.get("operation_id"),
                    **self.ledger.cancel(message.get("operation_id"))}
        if kind == "PAUSE":
            wake = message.get("next_wake")
            if type(wake) not in (int, float):
                raise RequestRefusal("PAUSE requires an explicit wake time")
            self.ledger.set_schedule(next_wake=wake)
            return {"protocol": PROTOCOL, "type": "PAUSE_ACK", "next_wake": wake}
        raise RequestRefusal("unsupported outpost request")

    def _execute(self, message):
        request = message.get("request")
        if not isinstance(request, dict):
            raise RequestRefusal("REQUEST_WORK requires an operation request")
        if message.get("cancel_requested"):
            self.ledger.accept(message)
            return self.ledger.cancel(
                message["operation_id"],
                wait_seconds=self.registration.timeout)
        if request.get("operation") == "relay":
            if self.registration.request_policy != "relay_allowed":
                raise RequestRefusal("relay is not authorized for this installation")
            route_name = request.get("route")
            nested = request.get("request")
            route = self._resolve_route(route_name)
            if route is None:
                raise RequestRefusal("named downstream route is not provisioned")
            # Per-hop scope is a durable route row, not a caller-supplied
            # dictionary: an outpost may only relay into a destination the
            # engagement actually authorized on a still-live channel.
            self._enforce_route_scope(route)
            digest = message.get("request_digest")
            nested_digest = request_digest(nested)
            downstream = {
                "protocol": PROTOCOL, "type": "REQUEST_WORK",
                "operation_id": message["operation_id"], "request": nested,
                "request_digest": nested_digest,
                "request_ref": message.get("request_ref", message["operation_id"]),
                "request_kind": operation_kind(nested),
            }
            self.ledger.accept(message)
            result = self.sender(route, downstream)
            if not isinstance(result, dict) or result.get("type") != "RESULT":
                raise ExecutionRefusal("downstream did not return a terminal result")
            if result.get("request_digest") != nested_digest:
                raise ExecutionRefusal("downstream changed the nested request digest")
            result = {
                **result,
                "request_digest": digest,
                "downstream_request_digest": nested_digest,
                "downstream_installation_id": route["installation_id"],
                "downstream_generation": route["generation"],
            }
            self.ledger.record_result(message["operation_id"], digest, result)
            return result
        return self.ledger.offer(
            message, wait_seconds=self.registration.timeout)

    def _enforce_route_scope(self, route):
        """Reject a relay whose destination has no active authorized route.

        The route record is authoritative; a route dictionary the registration
        carries is only a declaration.  When the engagement has route rows,
        they decide.  When it has none yet (a relay configured before routes
        were provisioned) the declared destination inside the grant's address
        set is the operator's authorization, and it is still checked.
        """
        destination = route.get("destination")
        grant_id = route.get("grant_id")
        if not destination or not grant_id:
            return  # nothing declared to check; the grant scope already applied
        try:
            self.state.enforce_route(grant_id, destination,
                                     protocol=route.get("protocol"))
        except AuthorizationError:
            rows = self._active_routes(grant_id)
            if rows:
                raise
            # No route rows provisioned for this grant: the declared
            # destination must at least be an exact authorized address.
            from runtime_schemas import canonical_authority, format_authority
            host, port = canonical_authority(destination)
            canonical = format_authority(host, port)
            if canonical not in self.state.engagement_addresses(
                    self.state.installation_engagement(self.installation_id)):
                raise RequestRefusal(
                    f"relay destination {canonical} is outside authorized scope")

    def _active_routes(self, grant_id):
        with self.state._connect() as conn:
            return conn.execute(
                "SELECT 1 FROM routes WHERE grant_id=? AND state='active'",
                (grant_id,)).fetchall()

    def _resolve_route(self, route_name):
        route = self.registration.routes.get(route_name)
        if route is None:
            client = self.registration.relay_clients.get(route_name)
            if client is not None:
                route = {**client, "installation_id": route_name}
        if route is None:
            return None
        return _route_registration(route)


class OutpostAgent:
    """One-shot outbound agent. It never polls without an authorized reason."""

    def __init__(self, registration, ledger, *, config_path=None):
        self.registration = registration
        self.ledger = ledger
        self.config_path = Path(config_path) if config_path else None
        self.handler = OutpostRequestHandler(ledger, registration, self._send_route)
        self.relay_gateway = None
        self.next_wake = self.ledger.schedule()["next_wake"]

    def _profiles(self):
        names = list(self.registration.transport_order)
        return names if self.registration.auto_failover else names[:1]

    def _send_with_profiles(self, profiles, order, auto_failover, message,
                           identity=None):
        installation_id, generation, credential = identity or (
            self.registration.installation_id,
            self.registration.generation,
            self.registration.credential,
        )
        last_error = None
        names = list(order) if auto_failover else list(order)[:1]
        for name in names:
            profile = profiles[name]
            try:
                if name == "native_ssh":
                    from runtime_ssh import OutpostSSHClient
                    client = OutpostSSHClient(profile)
                    try:
                        client.connect(
                            installation_id, generation, credential,
                            resume=self.ledger.has_contacted())
                        return client.request(message)
                    finally:
                        client.close()
                from runtime_transports import OutpostApplicationClient
                client = OutpostApplicationClient(profile, carrier=name)
                client.connect(
                    installation_id, generation, credential,
                    resume=self.ledger.has_contacted())
                return client.request(message)
            except Exception as exc:
                last_error = exc
                if not auto_failover:
                    break
        raise RequestRefusal(f"authorized transport failed: {last_error}")

    def _send_via_relay(self, route, message):
        if self.relay_gateway is None:
            raise RequestRefusal("relay gateway is not running")
        stream = self.relay_gateway.open_forward(route["installation_id"])
        try:
            outbound = signed_message(message, stream.session)
            stream.sendall(encode_frame(outbound))
            answer = read_frame(stream)
            validate_signed(answer, stream.session)
            return answer
        finally:
            stream.close()

    def _send_route(self, route, message):
        if route.get("via_relay"):
            return self._send_via_relay(route, message)
        return self._send_with_profiles(
            route["profiles"], route["transport_order"],
            route.get("auto_failover", False), message,
            identity=(route["installation_id"], route["generation"],
                      route["credential"]))

    def _contact_reason(self, force, now):
        if force:
            return "forced"
        if (self.ledger.pending_results()
                or self.ledger.pending_result_acknowledgements()):
            return "refill"
        if self.ledger.resume_accepted():
            return "recovery"
        wake = self.ledger.schedule()["next_wake"]
        if wake and wake <= now:
            return "scheduled"
        return None

    def request_contact(self, reason="operator"):
        self.ledger.set_schedule(next_wake=time.time())
        self.next_wake = self.ledger.schedule()["next_wake"]
        return {"status": "contact_requested", "reason": reason,
                "next_wake": self.next_wake}

    def pause(self, seconds):
        if type(seconds) is not int or not 0 <= seconds <= 7 * 86400:
            raise RequestRefusal("pause seconds outside safety bounds")
        self.next_wake = time.time() + seconds
        self.ledger.set_schedule(next_wake=self.next_wake)
        return self.ledger.schedule()

    def resume(self):
        self.next_wake = time.time()
        self.ledger.set_schedule(next_wake=self.next_wake)
        return self.ledger.schedule()

    def run_once(self, force=False):
        now = time.time()
        reason = self._contact_reason(force, now)
        if reason is None:
            return {"status": "dormant", "network_contacts": 0,
                    "next_wake": self.ledger.schedule()["next_wake"]}
        for accepted in self.ledger.resume_accepted():
            self.handler.dispatch({**accepted, "type": "REQUEST_WORK"})
        message = {"protocol": PROTOCOL, "type": "REQUEST_WORK",
                   "config_revision": self.ledger.config_revision()}
        refill = self.ledger.refill_messages()
        if refill:
            message["refill"] = refill
        last_error = None
        attempted = []
        # Explicit operator/forced contacts are authorized control actions;
        # the reconnect retry budget constrains autonomous recovery only.
        count_retry = reason != "forced"
        for name in self._profiles():
            if name in attempted:
                continue
            attempted.append(name)
            try:
                if count_retry:
                    self.ledger.claim_attempt(
                        time.time(), self.registration.retry_window_seconds,
                        self.registration.retry_cap)
                answer = self._send_with_profiles(
                    self.registration.profiles, [name],
                    self.registration.auto_failover, message)
                if not isinstance(answer, dict):
                    raise RequestRefusal("core answer must be an object")
                self.ledger.set_schedule(
                    last_contact_profile=name,
                    last_authenticated_at=time.time())
                # A successful authenticated contact completes any reconnect
                # sequence; subsequent failures start a fresh bounded window.
                self.ledger.reset_attempts()
                outcome = self._handle_answer(answer)
                self.next_wake = self._schedule_next(outcome)
                return {"status": "contacted", "profile": name,
                        "reason": reason, "outcome": outcome,
                        "next_wake": self.next_wake}
            except Exception as exc:
                last_error = exc
                if not self.registration.auto_failover:
                    break
        raise RequestRefusal(f"authorized transport failed: {last_error}")

    def _apply_config(self, answer):
        revision = answer.get("config_revision")
        config = answer.get("config")
        if revision is None and config is None:
            return
        if type(revision) is not int or revision < 0 or not isinstance(config, dict):
            raise RequestRefusal("invalid authenticated configuration")
        if revision <= self.ledger.config_revision():
            return
        if config.get("revision") != revision:
            raise RequestRefusal("configuration revision does not match its envelope")
        supplied = config.get("registration")
        if not isinstance(supplied, dict):
            raise RequestRefusal("configuration must carry registration")
        if (supplied.get("installation_id") != self.registration.installation_id
                or supplied.get("generation") != self.registration.generation):
            raise RequestRefusal("configuration cannot change installation identity")
        install_root = self.registration.workspace_root.parent

        def expand(value):
            if isinstance(value, str):
                return value.replace("{install_root}", str(install_root))
            if isinstance(value, list):
                return [expand(item) for item in value]
            if isinstance(value, dict):
                return {key: expand(item) for key, item in value.items()}
            return value

        merged = expand({**supplied, "credential": self.registration.credential})
        merged["workspace_root"] = str(self.registration.workspace_root)
        registration = Registration(merged)
        if registration.credential != self.registration.credential:
            raise RequestRefusal("configuration cannot change installation credential")
        self._write_config(registration)
        self.registration = registration
        self.handler.registration = registration
        self.ledger.store_config(revision, registration.data)
        if registration.transport_order:
            self.next_wake = self.ledger.schedule()["next_wake"]

    @staticmethod
    def _write_config(registration):
        path = registration.workspace_root / "applied-registration.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        # Applied config lives in the writable state directory; the protected
        # bootstrap registration in the install root remains immutable.
        descriptor, temporary = tempfile.mkstemp(
            prefix=".applied-registration.", dir=str(path.parent))
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(registration.data, stream, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o640)
            os.replace(temporary, path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def _handle_answer(self, answer):
        self._apply_config(answer)
        acknowledgements = answer.get("result_ack", [])
        if not isinstance(acknowledgements, list) or len(acknowledgements) > 8:
            raise RequestRefusal("result_ack must be a bounded list")
        for acknowledgement in acknowledgements:
            if (not isinstance(acknowledgement, dict)
                    or set(acknowledgement) != {"operation_id", "request_digest"}
                    or not isinstance(acknowledgement["operation_id"], str)
                    or not isinstance(acknowledgement["request_digest"], str)):
                raise RequestRefusal("invalid result acknowledgement")
            self.ledger.acknowledge_result(
                acknowledgement["operation_id"],
                acknowledgement["request_digest"])
            self.ledger.mark_result_sent(acknowledgement["operation_id"])
        kind = answer.get("type")
        if kind == "REQUEST_WORK":
            result = self.handler.dispatch(answer)
            return {"status": "executed", "operation_id": answer.get("operation_id"),
                    "result": result}
        if kind == "QUERY":
            operation_id = answer.get("operation_id")
            if answer.get("cancel_requested"):
                self.ledger.cancel(operation_id)
            nested = answer.get("query")
            if (isinstance(nested, dict)
                    and nested.get("state") == "canceled"
                    and nested.get("disposition") == "canceled_before_dispatch"):
                # The core canceled queued work before assignment.  The
                # outpost has no ledger record and must not execute it.
                return {"status": "query", "operation_id": operation_id,
                        "result": nested}
            result = self.ledger.query(operation_id, answer.get("request_digest"))
            return {"status": "query", "operation_id": operation_id,
                    "result": result}
        if kind == "NO_WORK":
            return {"status": "no_work"}
        if kind == "PAUSE":
            self.ledger.set_schedule(next_wake=answer["next_wake"])
            return {"status": "paused", "next_wake": answer["next_wake"]}
        raise RequestRefusal("unsupported core answer")

    def _schedule_next(self, outcome):
        if (self.ledger.pending_results()
                or self.ledger.pending_result_acknowledgements()):
            wake = time.time()
        elif outcome.get("status") == "paused":
            wake = outcome["next_wake"]
        elif outcome.get("status") in ("query", "no_work"):
            # Core state is authoritative for pause/wake.  Re-read it after
            # the exchange so an operator-set wake deadline is not lost.
            wake = None
        elif self.registration.interval_seconds:
            wake = time.time() + self.registration.interval_seconds
        else:
            wake = 0
        if wake is None:
            # The core delivers pause windows as PAUSE responses.  Once no
            # pause is active, a zero interval means no autonomous contact.
            wake = 0
        self.ledger.set_schedule(next_wake=wake)
        return wake


__all__ = [
    "CoreRequestHandler", "ExecutionRefusal", "OperationRefusal",
    "OutpostAgent", "OutpostRequestHandler", "RefillLedger",
    "Registration", "RequestRefusal", "load_registration",
    "load_registration_dict", "operation_kind", "validate_profile",
    "work_request",
]
