#!/usr/bin/env python3
"""Real 2°/3° infrastructure proof on disposable Lima VMs.

Topology:
  core ──hop1 relay gateway (VM1) ──hop2 outpost service (VM2)
  Core work is relayed through hop1 to hop2's own outpost.  The hop2 result
  returns to the core with hop2's installation ID and operation ID, and the
  hop1 relay preserves the hop2 identity through the relay channel.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

from runtime_broker import CoreBroker
from runtime_channel import new_session_secret
from runtime_cli import main as cli_main
from runtime_state import RuntimeState


class TwoHopLab:
    def __init__(self, args):
        self.args = args
        self.tmp = tempfile.TemporaryDirectory(prefix="sapper-2hop-")
        self.root = Path(self.tmp.name)
        self.state_root = self.root / "core"
        self.state_root.mkdir()
        self.evidence = Path(args.evidence)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.log_path = self.evidence / "lab.log"
        self.facts = []
        self.broker = None

    def log(self, event, **fields):
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "event": event, **fields}
        self.facts.append(record)
        line = json.dumps(record, sort_keys=True)
        print(line, flush=True)
        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["--state-root", str(self.state_root), *args])
        if rc:
            raise RuntimeError(f"CLI {args} failed: {out.getvalue()}")
        text = out.getvalue().strip()
        result = json.loads(text) if text else {}
        self.log("cli", argv=list(args), result=result)
        return result

    def ssh(self, vm, command, *, check=True, timeout=120):
        result = subprocess.run(
            ["limactl", "shell", vm, "--", "bash", "-lc", command],
            text=True, capture_output=True, timeout=timeout)
        self.log("ssh", vm=vm, command=command, rc=result.returncode,
                 stdout=result.stdout[-2000:], stderr=result.stderr[-2000:])
        if check and result.returncode:
            raise RuntimeError(f"{vm}: {command}: {result.stderr}")
        return result

    def copy(self, vm, source, destination):
        subprocess.run(["limactl", "copy", "-r", str(source),
                        f"{vm}:{destination}"], check=True,
                       text=True, capture_output=True, timeout=120)
        self.log("copy", vm=vm, source=str(source), destination=destination)

    def stage_guest(self, vm):
        source = self.root / f"module-{vm}"
        source.mkdir(exist_ok=True)
        for name in (
            "runtime_agent.py", "runtime_agent_server.py", "runtime_channel.py",
            "runtime_jobs.py", "runtime_requests.py", "runtime_ssh.py",
            "runtime_state.py", "runtime_schemas.py", "runtime_transports.py",
            "runtime_install.py", "runtime_recovery.py",
        ):
            shutil.copy(ROOT / "lib" / name, source / name)
        self.ssh(vm, "sudo systemctl stop sapper-outpost-*.service 2>/dev/null || true")
        self.ssh(vm, "sudo rm -rf /tmp/sapper-src /tmp/sapper-wheelhouse "
                     "/tmp/sapper-install.json /tmp/sapper-assets "
                     "/var/lib/sapper-outposts")
        self.ssh(vm, "sudo rm -f /etc/systemd/system/sapper-outpost-*.service; "
                     "sudo systemctl daemon-reload")
        self.ssh(vm, "mkdir -p /tmp/sapper-src")
        for item in source.iterdir():
            self.copy(vm, item, f"/tmp/sapper-src/{item.name}")
        self.ssh(vm, "mkdir -p /var/tmp/sapper-wheelhouse")
        for item in Path(self.args.wheelhouse).glob("*.whl"):
            self.copy(vm, item, f"/var/tmp/sapper-wheelhouse/{item.name}")
        self.ssh(vm, "sudo install -d -m 0777 /var/tmp/sapper-assets")
        return source

    def make_install_spec(self, vm, installation_id, registration, core,
                          *, install_root, service_user="sapper-outpost",
                          module_root="/tmp/sapper-src",
                          wheelhouse="/var/tmp/sapper-wheelhouse",
                          assets=None):
        spec = {
            "installation_id": installation_id,
            "generation": registration["generation"],
            "unit_name": f"sapper-outpost-{installation_id[5:13]}.service",
            "install_root": install_root,
            "service_user": service_user,
            "create_service_user": True,
            "python": "/usr/bin/python3",
            "module_root": module_root,
            "profiles": registration["profiles"],
            "transport_order": registration["transport_order"],
            "auto_failover": registration["auto_failover"],
            "timeout": registration["timeout"],
            "request_policy": registration["request_policy"],
            "routes": registration.get("routes", {}),
            "interval_seconds": registration.get("interval_seconds", 0),
            "pause_seconds": registration.get("pause_seconds", 0),
            "retry_window_seconds": registration.get("retry_window_seconds", 3600),
            "retry_cap": registration.get("retry_cap", 8),
            "credential": registration["credential"],
            "persistence_level": "reboot_persistent",
            "assets": assets or [],
            "wheelhouse": wheelhouse,
            "relay_gateway": registration.get("relay_gateway"),
            "relay_clients": registration.get("relay_clients", {}),
            "relay_client": registration.get("relay_client"),
            "discovery": registration.get("discovery", {}),
        }
        return spec

    def install_outpost(self, vm, spec):
        # Guest-side asset paths: the install spec is executed in the VM, not
        # on the controller.  The wheelhouse is staged to /var/tmp.
        spec = {**spec, "wheelhouse": "/var/tmp/sapper-wheelhouse"}
        assets = []
        self.ssh(vm, "mkdir -p /var/tmp/sapper-assets")
        for asset in spec.get("assets", []):
            destination = f"/var/tmp/sapper-assets/{asset['name']}"
            self.copy(vm, asset["source"], destination)
            assets.append({"source": destination, "name": asset["name"]})
        spec["assets"] = assets
        path = self.root / f"install-{spec['installation_id']}.json"
        path.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n")
        self.copy(vm, path, "/tmp/sapper-install.json")
        result = self.ssh(
            vm, "sudo /usr/bin/python3 /tmp/sapper-src/runtime_install.py "
                "--install-spec /tmp/sapper-install.json --apply")
        payload = json.loads(result.stdout)
        self.log("installed", vm=vm, installation_id=spec["installation_id"],
                 unit=payload.get("unit_name"), service=payload.get("service"))
        return payload

    def wait_service(self, vm, unit, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            active = self.ssh(vm, f"systemctl is-active {unit}",
                              check=False).stdout.strip()
            if active == "active":
                enabled = self.ssh(vm, f"systemctl is-enabled {unit}",
                                   check=False).stdout.strip()
                return {"active": active, "enabled": enabled}
            time.sleep(1)
        raise RuntimeError(f"{vm} {unit} did not become active")

    def run(self):
        self.log("lab_start", hop1=self.args.hop1, hop2=self.args.hop2,
                 host_address=self.args.host_address)
        # Enroll hop1 with a relay gateway for hop2 and a discovery scope.
        self.stage_guest(self.args.hop1)
        self.stage_guest(self.args.hop2)
        hop2_id = "inst_0123456789abcdef"
        hop1_id = "inst_1000000000000001"
        hop1_cred = new_session_secret()
        hop2_cred = new_session_secret()
        state = self.state_root_obj()
        relay_host_key = self.root / "relay-host.key"
        relay_host_pub = self.root / "relay-host.pub"
        relay_client_key = self.root / "relay-client.key"
        relay_client_pub = self.root / "relay-client.pub"
        import paramiko
        host_key = paramiko.RSAKey.generate(2048)
        host_key.write_private_key_file(str(relay_host_key))
        relay_host_pub.write_text(
            f"ssh-rsa {host_key.get_base64()} relay-host\n")
        client_key = paramiko.RSAKey.generate(2048)
        client_key.write_private_key_file(str(relay_client_key))
        relay_client_pub.write_text(
            f"ssh-rsa {client_key.get_base64()} relay-client\n")
        # Copy relay material to hop1/hop2 staging before installs.  Clear any
        # prior root-owned staging from an earlier lab run.
        for vm in (self.args.hop1, self.args.hop2):
            self.ssh(vm, "sudo rm -rf /var/tmp/sapper-relay && mkdir -p /var/tmp/sapper-relay")
        self.copy(self.args.hop1, relay_host_key, "/var/tmp/sapper-relay/host.key")
        self.copy(self.args.hop1, relay_client_pub,
                  "/var/tmp/sapper-relay/client.pub")
        self.copy(self.args.hop2, relay_client_key,
                  "/var/tmp/sapper-relay/client.key")
        self.copy(self.args.hop2, relay_host_pub,
                  "/var/tmp/sapper-relay/host.pub")
        spec = {
            "installation_id": hop1_id,
            "controller_host": self.args.host_address,
            "controller_bind_host": "0.0.0.0",
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "linux",
            "timeout": 10,
            "resource": f"{self.args.host_address}:{self.args.ssh_port}",
            "ssh_port": self.args.ssh_port,
            "approval_ref": "operator:2hop-lab",
            "discovery": {
                "targets": [self.args.hop2_ip],
                "ports": [22],
                "max_probes": 1,
                "timeout_seconds": 2,
            },
            "relay_gateway": {
                "host": "0.0.0.0",
                "port": self.args.relay_port,
                "host_private_key": "{install_root}/credentials/relay-host.key",
                "clients": {
                    hop2_id: {
                        "public_key": "{install_root}/credentials/relay-client.pub",
                        "generation": 1,
                        "credential": hop2_cred,
                    },
                },
            },
            "relay_clients": {
                hop2_id: {
                    "generation": 1,
                    "credential": hop2_cred,
                    "via_relay": True,
                },
            },
        }
        # Build the install spec directly to include relay assets and client
        # keys without relying on a public CLI that would expose material.
        host_registration = {
            "installation_id": hop1_id,
            "generation": 1,
            "credential": hop1_cred,
            "workspace_root": "{install_root}/state",
            "profiles": {
                "native_ssh": {
                    "host": self.args.host_address,
                    "port": self.args.ssh_port,
                    "server_key_path": "{install_root}/credentials/controller-ssh.pub",
                    "outpost_private_key": "{install_root}/credentials/outpost-ssh.key",
                    "timeout_seconds": 10,
                },
            },
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "linux",
            "timeout": 10,
            "request_policy": "relay_allowed",
            "routes": {},
            "discovery": spec["discovery"],
            "relay_gateway": {
                "host": "0.0.0.0",
                "port": self.args.relay_port,
                "host_private_key": "{install_root}/credentials/relay-host.key",
                "clients": {
                    hop2_id: {
                        "public_key": "{install_root}/credentials/relay-client.pub",
                        "generation": 1,
                        "credential": hop2_cred,
                    },
                },
            },
            "relay_clients": {
                hop2_id: {
                    "generation": 1,
                    "credential": hop2_cred,
                    "via_relay": True,
                },
            },
            "interval_seconds": 0,
            "pause_seconds": 0,
            "retry_window_seconds": 3600,
            "retry_cap": 8,
        }
        # The core's hop1 profile must be created before the relay registration
        # so it has the same credential the core expects.
        from runtime_cli import _provision_installation
        provisioned = _provision_installation(
            self.state_root_obj(), spec,
            installation_id=hop1_id, credential=hop1_cred)
        # Merge relay configuration into the stored registration.
        stored = self.state_root_obj().installation_registration(hop1_id)
        stored_reg = stored["registration"]
        stored_reg["request_policy"] = "relay_allowed"
        stored_reg["discovery"] = spec["discovery"]
        stored_reg["relay_gateway"] = host_registration["relay_gateway"]
        stored_reg["relay_clients"] = host_registration["relay_clients"]
        stored_reg["routes"] = {
            hop2_id: {
                "installation_id": hop2_id,
                "generation": 1,
                "credential": hop2_cred,
                "profiles": {
                    "native_ssh": {
                        "host": self.args.hop1_ip,
                        "port": self.args.relay_port,
                        "server_key_path": "{install_root}/credentials/relay-host.pub",
                        "outpost_private_key": "{install_root}/credentials/relay-client.key",
                        "timeout_seconds": 10,
                    },
                },
                "transport_order": ["native_ssh"],
                "auto_failover": False,
                "timeout": 10,
                "via_relay": True,
            },
        }
        # Include relay assets and the provisioned core/outpost SSH keys.
        stored_core = stored["core"]
        material = Path(provisioned["material"])
        install_spec = self.make_install_spec(
            self.args.hop1, hop1_id, stored_reg, stored_core,
            install_root=f"/var/lib/sapper-outposts/{hop1_id}",
            assets=[
                {"source": str(relay_host_key), "name": "relay-host.key"},
                {"source": str(relay_client_pub), "name": "relay-client.pub"},
                {"source": str(relay_client_key), "name": "relay-client.key"},
                {"source": str(material / "controller-ssh.pub"),
                 "name": "controller-ssh.pub"},
                {"source": str(material / "outpost-ssh.key"),
                 "name": "outpost-ssh.key"},
            ])
        # Replace placeholder path in relay_gateway with the install-root path.
        install_spec["relay_gateway"]["host_private_key"] = "{install_root}/credentials/relay-host.key"
        install_spec["relay_gateway"]["clients"] = {
            hop2_id: {
                "public_key": "{install_root}/credentials/relay-client.pub",
                "generation": 1,
                "credential": hop2_cred,
            },
        }
        install_spec["relay_clients"] = {
            hop2_id: {
                "generation": 1,
                "credential": hop2_cred,
                "via_relay": True,
            },
        }
        # Save the core registration with the same relay configuration before
        # installing hop1, so config push matches the rendered registration.
        stored_reg["relay_gateway"] = install_spec["relay_gateway"]
        stored_reg["relay_clients"] = install_spec["relay_clients"]
        self.state_root_obj().save_installation_registration(
            hop1_id, stored_reg, stored_core)
        self.install_outpost(self.args.hop1, install_spec)
        self.log("hop1_ready", installation_id=hop1_id,
                 relay_port=self.args.relay_port)
        # The head-end must be listening before either guest can contact it.
        self.broker = CoreBroker(self.state_root).start_headends().serve(
            background=True)
        self.log("broker_started", headends=self.broker.status()["headends"])

        # Wait for hop1's relay gateway to listen.
        deadline = time.time() + 30
        while time.time() < deadline:
            result = self.ssh(
                self.args.hop1,
                f"ss -ltn | grep -q ':{self.args.relay_port} ' && echo LISTEN",
                check=False)
            if "LISTEN" in result.stdout:
                break
            time.sleep(1)
        else:
            raise RuntimeError("hop1 relay gateway did not start")
        self.log("hop1_relay_listening", port=self.args.relay_port)

        # Install hop2 as a relay client of hop1.  Hop2's gateway profile
        # points at hop1's relay endpoint; its registration is stored in the
        # core with relay_via so the broker knows where to dispatch work.
        hop2_registration = {
            "installation_id": hop2_id,
            "generation": 1,
            "credential": hop2_cred,
            "workspace_root": "{install_root}/state",
            "profiles": {
                "native_ssh": {
                    "host": self.args.hop1_ip,
                    "port": self.args.relay_port,
                    "server_key_path": "{install_root}/credentials/relay-host.pub",
                    "outpost_private_key": "{install_root}/credentials/relay-client.key",
                    "timeout_seconds": 10,
                },
            },
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "linux",
            "timeout": 10,
            "request_policy": "relay_allowed",
            "routes": {
                hop2_id: {
                    "installation_id": hop2_id,
                    "generation": 1,
                    "credential": hop2_cred,
                    "via_relay": True,
                },
            },
            "interval_seconds": 0,
            "pause_seconds": 0,
            "retry_window_seconds": 3600,
            "retry_cap": 8,
            "relay_client": {
                "gateway_installation_id": hop1_id,
                "gateway_host": self.args.hop1_ip,
                "gateway_port": self.args.relay_port,
                "profile": {
                    "host": self.args.hop1_ip,
                    "port": self.args.relay_port,
                    "server_key_path": "{install_root}/credentials/relay-host.pub",
                    "outpost_private_key": "{install_root}/credentials/relay-client.key",
                    "timeout_seconds": 10,
                },
            },
        }
        hop2_install_spec = self.make_install_spec(
            self.args.hop2, hop2_id, hop2_registration, {},
            install_root=f"/var/lib/sapper-outposts/{hop2_id}",
            assets=[
                {"source": str(relay_host_pub), "name": "relay-host.pub"},
                {"source": str(relay_client_key), "name": "relay-client.key"},
            ])
        hop2_install_spec["routes"] = hop2_registration["routes"]
        hop2_install_spec["relay_client"] = hop2_registration["relay_client"]
        # Core registration uses relay_via so the broker dispatches hop2 work
        # through hop1's relay gateway.
        hop2_stored_core = {
            "relay_via": hop1_id,
            "relay_gateway": {
                "transport": "native_ssh",
                "host": self.args.hop1_ip,
                "port": self.args.relay_port,
            },
            "native_ssh": {
                "host": self.args.hop1_ip,
                "port": self.args.relay_port,
            },
        }
        state = self.state_root_obj()
        engagement = state.create_engagement(
            {"allow_private": True}, {"purpose": "2hop"})
        grant = state.create_grant(
            engagement,
            addresses=[f"{self.args.hop1_ip}:{self.args.relay_port}"],
            actions=["ssh.exec", "ssh.transfer"],
            discovery_allowed=True, forwarding_allowed=True,
            persistence_allowed=True,
            transport_profiles=["native_ssh"],
            approval_ref="operator:2hop-lab")
        state.create_installation(
            engagement, "hop2", platform_adapter="linux-systemd",
            service_identity="outpost", manifest_ref="pending",
            profiles={"native_ssh": {}},
            credential=hop2_cred, installation_id=hop2_id,
            grant_id=grant)
        self.state_root_obj().save_installation_registration(
            hop2_id, hop2_registration, hop2_stored_core)
        self.install_outpost(self.args.hop2, hop2_install_spec)
        self.log("hop2_installed", installation_id=hop2_id)

        # Wait for hop2 to register its reverse forward through hop1.  This
        # is a relayed contact, not a direct core contact.
        deadline = time.time() + 60
        connected = False
        while time.time() < deadline:
            probe = self.ssh(
                self.args.hop1,
                f"ss -tnp | grep ':{self.args.relay_port}' | grep -q ESTAB",
                check=False)
            if probe.returncode == 0:
                connected = True
                break
            time.sleep(1)
        if not connected:
            raise RuntimeError("hop2 did not establish its relay forward")
        self.log("hop2_relay_connected", gateway=hop1_id)

        # Enqueue a relay operation to hop1.  The nested exec is delivered
        # through hop1's relay gateway to hop2, and the terminal result returns
        # over the same path with the original operation ID intact.
        operation_id = "op_2hop_exec"
        relay_request = {
            "operation": "relay",
            "route": hop2_id,
            "request": {
                "operation": "exec",
                "argv": ["/bin/echo", "two-hop-ok"],
                "cwd": "/tmp",
                "timeout_seconds": 10,
            },
        }
        self.state_root_obj().enqueue_request(
            hop1_id, relay_request, operation_id=operation_id)
        # Force hop1 contact so it relays to hop2.
        self.ssh(self.args.hop1,
                 f"sudo systemctl kill --signal=SIGUSR1 sapper-outpost-{hop1_id[5:13]}.service")
        deadline = time.time() + 90
        result = None
        while time.time() < deadline:
            result = self.state_root_obj().query_request(hop1_id, operation_id)
            if result and result.get("type") == "RESULT":
                break
            time.sleep(0.5)
        if not result or result.get("type") != "RESULT":
            raise RuntimeError(f"2-hop result did not arrive: {result}")
        stdout = __import__("base64").b64decode(
            result.get("stdout_base64", "")).decode()
        if stdout.strip() != "two-hop-ok":
            raise RuntimeError(f"unexpected hop2 stdout: {stdout!r}")
        downstream_id = result.get("downstream_installation_id")
        if downstream_id != hop2_id:
            raise RuntimeError(
                f"result did not preserve downstream identity: {result}")
        self.log("two_hop_result", operation_id=operation_id,
                 stdout=stdout.strip(), installation_id=hop2_id,
                 downstream_installation_id=downstream_id)
        summary = {
            "status": "passed",
            "topology": f"core -> {self.args.hop1} (relay) -> {self.args.hop2} (outpost)",
            "hop1": hop1_id,
            "hop2": hop2_id,
            "operation_id": operation_id,
            "downstream_installation_id": downstream_id,
            "stdout": stdout.strip(),
            "observations": self.facts,
        }
        (self.evidence / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n")
        self.log("lab_complete", summary=str(self.evidence / "summary.json"))
        return summary

    def state_root_obj(self):
        if not hasattr(self, "_state"):
            self._state = RuntimeState(self.state_root).open()
        return self._state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hop1", required=True)
    parser.add_argument("--hop2", required=True)
    parser.add_argument("--hop1-ip", required=True)
    parser.add_argument("--hop2-ip", required=True)
    parser.add_argument("--host-address", required=True)
    parser.add_argument("--ssh-port", type=int, required=True)
    parser.add_argument("--relay-port", type=int, required=True)
    parser.add_argument("--wheelhouse", required=True)
    parser.add_argument("--evidence", default=str(ROOT / "evaluation" / "linux-vm-2hop"))
    args = parser.parse_args(argv)
    lab = TwoHopLab(args)
    try:
        result = lab.run()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    finally:
        if lab.broker is not None:
            lab.broker.close()
        lab.tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
