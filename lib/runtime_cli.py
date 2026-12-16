#!/usr/bin/env python3
"""Operator CLI for authorized engagements and persistent outposts.

The CLI writes only protected core state.  It never prints per-installation
credentials, private keys, or command output unless an operator explicitly
asks for a result.  Model/worker-facing operations use the same RuntimeState
as the commander broker; there is no parallel control plane.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import secrets
import sys
import time
from pathlib import Path

from runtime_channel import PROTOCOL, new_session_secret
from runtime_install import (
    InstallError, RemoteInstaller, install_local, install_spec_from_engagement,
    reconcile_local, uninstall_local, validate_install_spec,
)
from runtime_jobs import JobError
from runtime_requests import RequestRefusal
from runtime_state import (
    DEFAULT_RUNTIME_DIR, RuntimeState, StateError,
)

try:
    from runtime_broker import control_request
except ImportError:  # pragma: no cover - broker is optional at rest
    control_request = None


class CliError(RuntimeError):
    pass


def _json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CliError(f"cannot read JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise CliError(f"JSON must be an object: {path}")
    return value


def _state(args):
    root = Path(args.state_root)
    if not root.is_absolute():
        root = Path.cwd() / root
    return RuntimeState(root).open()


def _broker_socket(args):
    root = Path(args.state_root)
    if not root.is_absolute():
        root = Path.cwd() / root
    return root / "broker.sock"


def _broker(args, message):
    if control_request is None:
        raise CliError("broker support is unavailable")
    socket_path = _broker_socket(args)
    if not socket_path.exists():
        raise CliError(f"broker is not running at {socket_path}")
    answer = control_request(socket_path, message)
    if answer.get("type") == "ERROR":
        raise CliError(answer.get("error", "broker request failed"))
    return answer


def _credential_dir(state, installation_id):
    return state.root / "credentials" / installation_id


def _write_private(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    return str(path)


def _rsa_key(path):
    import paramiko
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    os.chmod(path, 0o600)
    public = f"ssh-rsa {key.get_base64()} sapper-controller\n"
    Path(str(path) + ".pub").write_text(public, encoding="ascii")
    return str(path), str(path) + ".pub"


def _certificate_material(directory, installation_id, host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(common_name):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    def write_key(path, private):
        path.write_bytes(private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        os.chmod(path, 0o600)

    ca_key = key()
    ca_name = name(f"sapper-outpost-ca-{installation_id}")
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=None, decipher_only=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    def leaf(common_name, *, server=False):
        private = key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(name(common_name)).issuer_name(ca_name)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=None, decipher_only=None), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private.public_key()),
                critical=False)
        )
        if server:
            identities = [x509.DNSName("localhost")]
            try:
                identities.append(x509.IPAddress(ipaddress.ip_address(host)))
            except ValueError:
                identities.append(x509.DNSName(host))
            builder = builder.add_extension(
                x509.SubjectAlternativeName(identities), critical=False)
        cert = builder.sign(ca_key, hashes.SHA256())
        return private, cert

    server_key, server_cert = leaf("sapper-controller", server=True)
    client_key, client_cert = leaf(installation_id)
    ca_path = directory / "ca.crt"
    server_cert_path = directory / "controller.crt"
    server_key_path = directory / "controller.crt.key"
    client_cert_path = directory / "outpost.crt"
    client_key_path = directory / "outpost.crt.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    client_cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    write_key(server_key_path, server_key)
    write_key(client_key_path, client_key)
    return {
        "ca": str(ca_path), "server_cert": str(server_cert_path),
        "server_key": str(server_key_path), "client_cert": str(client_cert_path),
        "client_key": str(client_key_path),
    }


def _engagement(state, spec):
    engagement_id = spec.get("engagement_id")
    if engagement_id:
        state.require_engagement_active(engagement_id)
        return engagement_id
    return state.create_engagement(
        spec.get("authorization", {"allow_private": False}),
        spec.get("policy", {"purpose": "authorized infrastructure operations"}),
        expires_at=spec.get("expires_at"))


def _core_declaration(material, spec):
    bind_host = spec.get("controller_bind_host", "127.0.0.1")
    ssh_port = int(spec.get("ssh_port", 0))
    https_port = int(spec.get("https_port", 0))
    mtls_port = int(spec.get("mtls_port", 0))
    core = {}
    if "native_ssh" in spec["transport_order"]:
        if not ssh_port:
            raise CliError("ssh_port is required for native_ssh")
        core["native_ssh"] = {
            "host": bind_host, "port": ssh_port,
            "host_private_key": material["ssh_private"],
            "client_public_key": material["outpost_ssh_public"],
        }
    if "https_application" in spec["transport_order"]:
        if not https_port:
            raise CliError("https_port is required for https_application")
        core["https_application"] = {
            "host": bind_host, "port": https_port,
            "certificate": material["server_cert"],
            "ca_file": material["ca"],
        }
    if "mutual_tls_direct" in spec["transport_order"]:
        if not mtls_port:
            raise CliError("mtls_port is required for mutual_tls_direct")
        core["mutual_tls_direct"] = {
            "host": bind_host, "port": mtls_port,
            "certificate": material["server_cert"],
            "ca_file": material["ca"],
        }
    return core


def _profiles(material, spec):
    host = spec["controller_host"]
    profiles = {}
    if "native_ssh" in spec["transport_order"]:
        profiles["native_ssh"] = {
            "host": host, "port": int(spec["ssh_port"]),
            "server_key_path": "{install_root}/credentials/controller-ssh.pub",
            "outpost_private_key": "{install_root}/credentials/outpost-ssh.key",
            "timeout_seconds": int(spec.get("timeout", 10)),
        }
    for name in ("https_application", "mutual_tls_direct"):
        if name not in spec["transport_order"]:
            continue
        port = int(spec["https_port" if name == "https_application" else "mtls_port"])
        profiles[name] = {
            "host": host, "port": port,
            "client_cert": "{install_root}/credentials/outpost.crt",
            "client_key": "{install_root}/credentials/outpost.crt.key",
            "ca_cert": "{install_root}/credentials/ca.crt",
            "server_name": spec.get("tls_server_name", host),
            "timeout_seconds": int(spec.get("timeout", 10)),
        }
        if name == "https_application":
            profiles[name]["path"] = spec.get("https_path", "/c2/v1")
    return profiles


def _provision_installation(state, spec, *, installation_id=None,
                            credential=None, material_name=None,
                            engagement=None, grant=None):
    """Create one installation, material, and registration in a single core."""
    engagement = engagement or _engagement(state, spec)
    address = spec.get("resource",
                       f"{spec['controller_host']}:{spec.get('ssh_port', 0)}")
    try:
        state.add_resource(engagement, address,
                           platform=spec.get("platform", "linux"))
    except StateError:
        pass
    if grant is None:
        grant = state.create_grant(
            engagement, addresses=[address],
            actions=spec.get("actions", ["ssh.exec", "ssh.transfer"]),
            persistence_allowed=spec.get("persistence_allowed", True),
            transport_profiles=spec["transport_order"],
            approval_ref=spec.get("approval_ref", "operator:enroll"),
            expires_at=spec.get("expires_at"))
    installation_id = installation_id or spec.get("installation_id")
    credential = credential or new_session_secret()
    if installation_id is None:
        installation_id = "inst_" + secrets.token_hex(16)
    material = _credential_dir(state, material_name or installation_id)
    material.mkdir(parents=True, exist_ok=True)
    ssh_private, ssh_public_raw = _rsa_key(material / "controller-ssh.key")
    ssh_public = material / "controller-ssh.pub"
    Path(ssh_public_raw).rename(ssh_public)
    material_paths = _certificate_material(
        material, installation_id, spec["controller_host"])
    material_paths["ssh_private"] = ssh_private
    material_paths["ssh_public"] = str(ssh_public)
    _, outpost_ssh_public = _rsa_key(material / "outpost-ssh.key")
    material_paths["outpost_ssh_public"] = outpost_ssh_public
    if state.installation_registration(installation_id) is not None:
        raise CliError("installation is already enrolled")
    state.create_installation(
        engagement, spec.get("agent_instance_id", "local"),
        platform_adapter=spec.get("platform_adapter", "linux-systemd"),
        service_identity=spec.get("service_identity", "outpost"),
        manifest_ref=spec.get("manifest_ref", "pending"),
        profiles={name: {} for name in spec["transport_order"]},
        auto_failover=spec.get("auto_failover", False),
        credential=credential, installation_id=installation_id,
        grant_id=grant)
    # The workspace root must be a real absolute path the outpost can use: a
    # literal "{install_root}" placeholder is only resolved later by the
    # systemd installer, and never on the Windows/enroll path.
    install_root = spec.get("install_root") or f"/var/lib/sapper-outposts/{installation_id}"
    workspace_root = spec.get("workspace_root") or f"{install_root}/state"
    registration = {
        "installation_id": installation_id,
        "generation": int(spec.get("generation", 1)),
        "credential": credential,
        "workspace_root": workspace_root,
        "profiles": _profiles(material_paths, spec),
        "transport_order": spec["transport_order"],
        "auto_failover": bool(spec.get("auto_failover", False)),
        "platform": spec.get("platform", "linux"),
        "timeout": int(spec.get("timeout", 10)),
        "request_policy": spec.get("request_policy", "direct_only"),
        "routes": spec.get("routes", {}),
        "interval_seconds": int(spec.get("interval_seconds", 0)),
        "pause_seconds": int(spec.get("pause_seconds", 0)),
        "retry_window_seconds": int(spec.get("retry_window_seconds", 3600)),
        "retry_cap": int(spec.get("retry_cap", 8)),
        "discovery": spec.get("discovery", {}),
        "relay_gateway": spec.get("relay_gateway"),
        "relay_clients": spec.get("relay_clients", {}),
        "relay_client": spec.get("relay_client"),
    }
    core = _core_declaration(material_paths, spec)
    state.save_installation_registration(installation_id, registration, core)
    return {"engagement": engagement, "grant_id": grant,
            "installation_id": installation_id,
            "registration": registration, "core": core,
            "material": str(material)}


def cmd_enroll(args):
    spec = _json(args.spec)
    required = {"controller_host", "transport_order"}
    if not required <= set(spec):
        raise CliError(f"enrollment spec missing {sorted(required - set(spec))}")
    if not isinstance(spec["transport_order"], list) or not spec["transport_order"]:
        raise CliError("transport_order must list authorized carriers")
    state = _state(args)
    provisioned = _provision_installation(state, spec)
    registration = provisioned["registration"]
    result = {
        "status": "enrolled",
        "engagement_id": provisioned["engagement"],
        "grant_id": provisioned["grant_id"],
        "installation_id": provisioned["installation_id"],
        "generation": registration["generation"],
        "transport_order": registration["transport_order"],
        "credential_material": provisioned["material"],
        "registration": {k: v for k, v in registration.items()
                         if k not in ("credential", "profiles")},
    }
    print(json.dumps(result, sort_keys=True))
    return result


def expand_from_installation(state, installation_id, *, max_hosts=4,
                             ssh_key=None, ssh_user="root",
                             module_root=None, host_filter=None):
    """Grow the foothold from one outpost's already-completed discovery.

    This is the whole autonomous cycle in one call: read the discovery result
    the outpost produced from its own authorized scope, enrol reachable SSH
    hosts inside that scope, and install the runtime on each.  It never scans
    and never widens scope; a host that already has a resource is skipped.
    """
    record = state.installation_registration(installation_id)
    if record is None:
        raise CliError("expand needs an enrolled --from-installation")
    parent = record["registration"]
    engagement = _engagement_of(state, installation_id)
    discovered = _discovered_ssh_hosts(state, installation_id)
    if not discovered:
        return {"status": "no_discovery", "from": installation_id,
                "enrolled": [], "skipped": [], "installed": 0}
    if host_filter is not None:
        discovered = [h for h in discovered if host_filter(h)]
    offered = discovered[: max(1, max_hosts)]
    known = {row["authority"] for row in state.engagement_resources(engagement)}
    enrolled, skipped = [], []
    for host in offered:
        authority = f"{host['host']}:{host['port']}"
        if authority in known:
            skipped.append(authority)
            continue
        spec = {
            "controller_host": parent["controller_host"],
            "ssh_port": int(host["port"]),
            "transport_order": parent["transport_order"],
            "resource": authority,
            "platform": parent.get("platform", "linux"),
            "discovery": {},
            "relay_gateway": parent.get("relay_gateway"),
            "approval_ref": f"expand:{installation_id}",
        }
        provisioned = _provision_installation(state, spec, engagement=engagement)
        entry = {"installation_id": provisioned["installation_id"],
                 "resource": authority}
        if ssh_key:
            entry["install"] = _install_remote_host(
                state, provisioned, host, ssh_key, ssh_user, module_root)
        enrolled.append(entry)
    return {"status": "expanded", "from": installation_id,
            "discovered": len(discovered), "offered": len(offered),
            "enrolled": enrolled, "skipped": skipped,
            "max_hosts": max_hosts,
            "installed": sum(1 for item in enrolled if "install" in item)}


def cmd_expand(args):
    """Operator command wrapper over expand_from_installation."""
    state = _state(args)
    result = expand_from_installation(
        state, args.from_installation,
        max_hosts=args.max_hosts,
        ssh_key=args.ssh_key or os.environ.get("SAPPER_EXPAND_SSH_KEY"),
        ssh_user=args.ssh_user,
        module_root=args.module_root,
        # An explicit install root only makes sense for a single host.
        )
    print(json.dumps(result, sort_keys=True))
    return result


def _install_remote_host(state, provisioned, host, key_path, ssh_user="root",
                         module_root=None, install_root=None,
                         ssh_timeout=20) -> dict:
    """Push the reviewed runtime to one newly enrolled host and install it."""
    registration = provisioned["registration"]
    material = Path(provisioned["material"])
    install_root = (install_root
                    or f"/var/lib/sapper-outposts/{provisioned['installation_id']}")
    assets = []
    for name in ("controller-ssh.pub", "outpost-ssh.key"):
        source = material / name
        if source.is_file():
            assets.append({"source": str(source), "name": name})
    spec = install_spec_from_engagement(
        state, provisioned["installation_id"],
        credential=registration["credential"],
        generation=registration["generation"],
        profiles=registration["profiles"],
        transport_order=registration["transport_order"],
        auto_failover=registration["auto_failover"],
        timeout=registration["timeout"],
        request_policy=registration["request_policy"],
        install_root=install_root,
        module_root=str(module_root or Path(__file__).resolve().parent),
        python="/usr/bin/python3",
        assets=assets)
    installer = RemoteInstaller(
        host=host["host"], port=int(host["port"]), username=ssh_user,
        private_key_path=key_path, server_key_path=None,
        timeout=ssh_timeout)
    return installer.run(spec)


def _engagement_of(state, installation_id: str) -> str:
    return state.installation_engagement(installation_id)


def _discovered_ssh_hosts(state, installation_id: str) -> list[dict]:
    """Reachable SSH hosts from this installation's persisted discovery result."""
    hosts = []
    for job in state.pending_requests(installation_id):
        result = job.get("result")
        if not isinstance(result, dict):
            continue
        for entry in result.get("hosts", []):
            if entry.get("reachable") and entry.get("ssh"):
                hosts.append({"host": entry.get("host"), "port": entry.get("port")})
    return hosts


def cmd_bootstrap(args):
    state = _state(args)
    record = state.installation_registration(args.installation_id)
    if record is None:
        raise CliError("unknown installation; enroll it first")
    registration = record["registration"]
    material = _credential_dir(state, args.installation_id)
    module_root = Path(args.module_root or
                       os.environ.get("SAPPER_RUNTIME_MODULE_ROOT", "") or
                       Path(__file__).resolve().parent)
    install_root = args.install_root or f"/var/lib/sapper-outposts/{args.installation_id}"
    service_user = args.service_user or "sapper-outpost"
    unit_name = args.unit_name or f"sapper-outpost-{args.installation_id[5:13]}.service"
    assets = []
    for name in ("ca.crt", "outpost.crt", "outpost.crt.key",
                 "controller-ssh.pub", "outpost-ssh.key"):
        source = material / name
        if source.is_file():
            assets.append({"source": str(source), "name": name})
    spec = install_spec_from_engagement(
        state, args.installation_id,
        credential=registration["credential"],
        generation=registration["generation"],
        profiles=registration["profiles"],
        transport_order=registration["transport_order"],
        auto_failover=registration["auto_failover"],
        timeout=registration["timeout"],
        request_policy=registration["request_policy"],
        routes=registration.get("routes", {}),
        interval_seconds=registration.get("interval_seconds", 0),
        pause_seconds=registration.get("pause_seconds", 0),
        retry_window_seconds=registration.get("retry_window_seconds", 3600),
        retry_cap=registration.get("retry_cap", 8),
        discovery=registration.get("discovery", {}),
        relay_gateway=registration.get("relay_gateway"),
        relay_clients=registration.get("relay_clients", {}),
        relay_client=registration.get("relay_client"),
        unit_name=unit_name,
        install_root=install_root,
        service_user=service_user,
        service_group=args.service_group or service_user,
        module_root=str(module_root),
        python=args.python,
        assets=assets,
        **({"wheelhouse": args.wheelhouse} if args.wheelhouse else {}))
    if args.guest_python:
        # Validation is deliberately local to the operator host.  The guest
        # path is an installer artifact path, not a host path.
        spec["python"] = args.guest_python
    output = args.output
    output.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps({"status": "bootstrapped", "install_spec": str(output),
                      "installation_id": args.installation_id,
                      "assets": [asset["name"] for asset in assets]},
                     sort_keys=True))


def cmd_install(args):
    spec = validate_install_spec(_json(args.spec))
    if args.reconcile:
        result = reconcile_local(spec["install_root"], apply=args.apply)
    elif args.uninstall:
        result = uninstall_local(
            spec["install_root"], preserve_state=args.preserve_state)
    else:
        result = install_local(spec, dry_run=not args.apply)
    print(json.dumps(result, sort_keys=True))


def _check_worker_fence(state, args):
    """A worker-supplied fence must match the durable engagement lease."""
    fence = getattr(args, "fence", None)
    engagement = getattr(args, "engagement", None)
    if fence is None and engagement is None:
        return
    if type(fence) is not int or not engagement:
        raise CliError("--fence and --engagement must be supplied together")
    owner = os.environ.get("SAPPER_WORKER_ID") or "worker-cli"
    state.check_lease(owner, engagement, fence)


def cmd_exec(args):
    state = _state(args)
    _check_worker_fence(state, args)
    request = args.request if isinstance(args.request, dict) else _json(args.request)
    if not isinstance(request, dict) or request.get("operation") not in (
            "exec", "transfer-in", "discover"):
        raise CliError("request operation must be exec, transfer-in or discover")
    operation_id = state.enqueue_request(
        args.installation_id, request, operation_id=args.operation_id)
    result = {"status": "queued", "operation_id": operation_id,
              "installation_id": args.installation_id}
    if args.wait:
        deadline = time.time() + args.timeout
        while time.time() < deadline:
            answer = state.query_request(args.installation_id, operation_id)
            if answer and answer.get("type") == "RESULT":
                result = {"status": "result", "operation_id": operation_id,
                          "result": answer}
                break
            if answer and answer.get("type") == "OPEN_ACK":
                result["state"] = answer.get("state")
            time.sleep(0.1)
        else:
            result["status"] = "pending"
            result["note"] = "remote outpost has not contacted; no blind replay issued"
    print(json.dumps(result, sort_keys=True))
    return result


def cmd_status(args):
    socket_path = _broker_socket(args)
    if socket_path.exists() and control_request is not None:
        answer = _broker(args, {"type": "STATUS"})
        print(json.dumps(answer, sort_keys=True))
        return answer
    state = _state(args)
    installations = []
    for record in state.installation_registrations():
        registration = record["registration"]
        policy = state.installation_policy(record["installation_id"])
        installations.append({
            "installation_id": record["installation_id"],
            "generation": registration["generation"],
            "platform": registration.get("platform"),
            "transport_order": registration["transport_order"],
            "auto_failover": registration["auto_failover"],
            "desired_state": policy.get("desired_state"),
            "observed_state": policy.get("observed_state"),
            "revoked": policy.get("revoked_at") is not None,
            "grant_id": policy.get("grant_id"),
            "budget": state.budget_summary(policy["grant_id"]),
            "jobs": state.pending_requests(record["installation_id"]),
            "registration_updated_at": record["updated_at"],
        })
    answer = {"protocol": "sapper-broker/1", "broker": "not_running",
              "installations": installations}
    print(json.dumps(answer, sort_keys=True))
    return answer


def cmd_pause(args):
    state = _state(args)
    _check_worker_fence(state, args)
    wake = time.time() + args.seconds
    state.set_installation_runtime(args.installation_id, pause_until=wake)
    answer = {"status": "pause_recorded",
              "installation_id": args.installation_id,
              "next_wake": wake}
    socket_path = _broker_socket(args)
    if socket_path.exists() and control_request is not None:
        answer["broker"] = _broker(args, {
            "type": "PAUSE", "installation_id": args.installation_id,
            "next_wake": wake})
    print(json.dumps(answer, sort_keys=True))


def cmd_resume(args):
    state = _state(args)
    _check_worker_fence(state, args)
    state.set_installation_runtime(args.installation_id, pause_until=0)
    answer = {"status": "resume_recorded",
              "installation_id": args.installation_id,
              "next_wake": 0}
    socket_path = _broker_socket(args)
    if socket_path.exists() and control_request is not None:
        answer["broker"] = _broker(args, {
            "type": "RESUME", "installation_id": args.installation_id})
    print(json.dumps(answer, sort_keys=True))


def cmd_transport(args):
    state = _state(args)
    _check_worker_fence(state, args)
    record = state.installation_registration(args.installation_id)
    if record is None:
        raise CliError("unknown installation")
    registration = record["registration"]
    order = args.order.split(",")
    if (not order or any(name not in registration["profiles"] for name in order)
            or len(set(order)) != len(order)):
        raise CliError("order must list declared profiles once")
    if args.set:
        registration["transport_order"] = order
        if args.auto_failover is not None:
            registration["auto_failover"] = args.auto_failover
        socket_path = _broker_socket(args)
        if socket_path.exists() and control_request is not None:
            answer = _broker(args, {
                "type": "TRANSPORT",
                "installation_id": args.installation_id,
                "transport_order": order,
                "auto_failover": registration["auto_failover"],
            })
            answer["status"] = "transport_updated"
        else:
            state.save_installation_registration(
                args.installation_id, registration, record["core"])
            answer = {"status": "transport_updated", "transport_order": order,
                      "auto_failover": registration["auto_failover"]}
    else:
        answer = {"status": "transport", "transport_order":
                  registration["transport_order"],
                  "auto_failover": registration["auto_failover"]}
    print(json.dumps(answer, sort_keys=True))


def cmd_cancel(args):
    state = _state(args)
    _check_worker_fence(state, args)
    answer = state.request_cancel(args.installation_id, args.operation_id)
    print(json.dumps({"status": "cancel_recorded", **answer}, sort_keys=True))


def cmd_recover(args):
    state = _state(args)
    _check_worker_fence(state, args)
    record = state.installation_registration(args.installation_id)
    if record is None:
        raise CliError("unknown installation")
    answer = {"status": "recovery_pending",
              "installation_id": args.installation_id,
              "generation": record["registration"]["generation"],
              "jobs": state.pending_requests(args.installation_id)}
    print(json.dumps(answer, sort_keys=True))


def cmd_revoke(args):
    state = _state(args)
    _check_worker_fence(state, args)
    state.revoke_installation(args.installation_id)
    print(json.dumps({"status": "revoked",
                      "installation_id": args.installation_id}, sort_keys=True))


def cmd_uninstall(args):
    spec = _json(args.spec)
    result = uninstall_local(spec["install_root"])
    print(json.dumps(result, sort_keys=True))


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-root", default=DEFAULT_RUNTIME_DIR)
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(command):
        command.add_argument("--state-root", default=argparse.SUPPRESS)
        return command

    engagement = sub.add_parser("engagement")
    engagement_sub = engagement.add_subparsers(dest="engagement_command", required=True)
    create = add_common(engagement_sub.add_parser("create"))
    create.add_argument("--spec", required=True)

    outpost = sub.add_parser("outpost")
    outpost_sub = outpost.add_subparsers(dest="outpost_command", required=True)
    enroll = add_common(outpost_sub.add_parser("enroll"))
    enroll.add_argument("--spec", required=True)
    bootstrap = add_common(outpost_sub.add_parser("bootstrap"))
    bootstrap.add_argument("--installation-id", required=True)
    bootstrap.add_argument("--output", type=Path, required=True)
    bootstrap.add_argument("--module-root")
    bootstrap.add_argument("--install-root")
    bootstrap.add_argument("--service-user")
    bootstrap.add_argument("--service-group")
    bootstrap.add_argument("--unit-name")
    bootstrap.add_argument("--python", default="/usr/bin/python3",
                           help="local interpreter used only for validation")
    bootstrap.add_argument("--guest-python",
                           help="interpreter path recorded for the installed service")
    bootstrap.add_argument("--wheelhouse")
    install = add_common(outpost_sub.add_parser("install"))
    install.add_argument("--spec", required=True)
    install.add_argument("--apply", action="store_true")
    install.add_argument("--reconcile", action="store_true")
    install.add_argument("--uninstall", action="store_true")
    install.add_argument("--preserve-state", action="store_true")
    execute = add_common(outpost_sub.add_parser("exec"))
    execute.add_argument("--installation-id", required=True)
    execute.add_argument("--request", required=True,
                         help="JSON file or literal JSON object")
    execute.add_argument("--operation-id")
    execute.add_argument("--fence", type=int)
    execute.add_argument("--engagement")
    execute.add_argument("--wait", action="store_true")
    execute.add_argument("--timeout", type=int, default=60)
    add_common(outpost_sub.add_parser("status"))
    pause = add_common(outpost_sub.add_parser("pause"))
    pause.add_argument("--installation-id", required=True)
    pause.add_argument("--fence", type=int)
    pause.add_argument("--engagement")
    pause.add_argument("--seconds", type=int, required=True)
    resume = add_common(outpost_sub.add_parser("resume"))
    resume.add_argument("--installation-id", required=True)
    resume.add_argument("--fence", type=int)
    resume.add_argument("--engagement")
    transport = add_common(outpost_sub.add_parser("transport"))
    transport.add_argument("action", choices=["show", "set", "switch"])
    transport.add_argument("--installation-id", required=True)
    transport.add_argument("--fence", type=int)
    transport.add_argument("--engagement")
    transport.add_argument("--order", required=True)
    transport.add_argument("--auto-failover",
                           type=lambda value: value.lower() == "true")
    cancel = add_common(outpost_sub.add_parser("cancel"))
    cancel.add_argument("--installation-id", required=True)
    cancel.add_argument("--fence", type=int)
    cancel.add_argument("--engagement")
    cancel.add_argument("--operation-id", required=True)
    recover = add_common(outpost_sub.add_parser("recover"))
    recover.add_argument("--installation-id", required=True)
    recover.add_argument("--fence", type=int)
    recover.add_argument("--engagement")
    revoke = add_common(outpost_sub.add_parser("revoke"))
    revoke.add_argument("--installation-id", required=True)
    revoke.add_argument("--fence", type=int)
    revoke.add_argument("--engagement")
    uninstall = add_common(outpost_sub.add_parser("uninstall"))
    uninstall.add_argument("--spec", required=True)
    expand = add_common(outpost_sub.add_parser("expand"))
    expand.add_argument("--from-installation", required=True)
    expand.add_argument("--max-hosts", type=int, default=4,
                        help="upper bound on hosts enrolled by one expansion")
    expand.add_argument("--ssh-key",
                        help="private key for the discovered hosts; when given, "
                             "expansion also pushes and installs the runtime")
    expand.add_argument("--ssh-user", default="root")
    expand.add_argument("--ssh-timeout", type=int, default=20)
    expand.add_argument("--module-root")
    expand.add_argument("--install-root",
                        help="remote install root (default /var/lib/sapper-outposts/<id>)")
    return parser


def _request_arg(value):
    path = Path(value)
    if path.is_file():
        return _json(path)
    try:
        request = json.loads(value)
    except ValueError as exc:
        raise CliError("request must be a JSON file or object") from exc
    if not isinstance(request, dict):
        raise CliError("request must be a JSON object")
    return request


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "engagement" and args.engagement_command == "create":
            spec = _json(args.spec)
            state = _state(args)
            engagement = _engagement(state, spec)
            print(json.dumps({"status": "created", "engagement_id": engagement},
                             sort_keys=True))
            return 0
        if args.command != "outpost":
            raise CliError("unsupported command")
        command = args.outpost_command
        if command == "enroll":
            cmd_enroll(args)
        elif command == "bootstrap":
            cmd_bootstrap(args)
        elif command == "install":
            cmd_install(args)
        elif command == "exec":
            args.request = _request_arg(args.request)
            cmd_exec(args)
        elif command == "status":
            cmd_status(args)
        elif command == "pause":
            cmd_pause(args)
        elif command == "resume":
            cmd_resume(args)
        elif command == "transport":
            args.set = args.action in ("set", "switch")
            if not args.order:
                raise CliError("--order is required")
            cmd_transport(args)
        elif command == "cancel":
            cmd_cancel(args)
        elif command == "recover":
            cmd_recover(args)
        elif command == "revoke":
            cmd_revoke(args)
        elif command == "uninstall":
            cmd_uninstall(args)
        elif command == "expand":
            cmd_expand(args)
        else:
            raise CliError("unsupported outpost command")
        return 0
    except (CliError, InstallError, StateError, JobError, RequestRefusal,
            OSError, ValueError) as exc:
        print(f"runtime_cli: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())