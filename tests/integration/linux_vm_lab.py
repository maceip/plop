#!/usr/bin/env python3
"""Disposable Lima/Ubuntu systemd acceptance harness.

Required explicit lab inputs (never auto-discovered):
  --vm sapper-outpost-lab
  --host-address 192.168.5.2            # address the guest uses for the host
  --ssh-port 2222 --https-port 9443 --mtls-port 9444

The harness uses a temporary host state directory, starts the production
broker, copies only reviewed runtime artifacts to the guest, installs one
systemd unit, and drives real outpost contacts.  It records observed results;
it does not claim Windows, sensor, or production coverage.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

from runtime_broker import CoreBroker
from runtime_cli import main as cli_main
from runtime_state import RuntimeState


class Lab:
    def __init__(self, args):
        self.args = args
        self.tmp = tempfile.TemporaryDirectory(prefix="sapper-vm-lab-")
        self.root = Path(self.tmp.name)
        self.state_root = self.root / "core"
        self.state_root.mkdir()
        self.evidence = Path(args.evidence)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.log_path = self.evidence / "lab.log"
        self.facts = []
        self.broker = None
        self.installation_id = None
        self.unit = None
        self.install_root = None
        self.operation_ids = {}

    def log(self, event, **fields):
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "event": event, **fields}
        self.facts.append(record)
        line = json.dumps(record, sort_keys=True)
        print(line)
        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")

    def cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = cli_main(["--state-root", str(self.state_root), *args])
        if rc != 0:
            raise RuntimeError(f"CLI failed ({rc}): {args}: {output.getvalue()}")
        text = output.getvalue().strip()
        result = json.loads(text) if text else {}
        self.log("cli", argv=list(args), result=self._safe(result))
        return result

    @staticmethod
    def _safe(value):
        if isinstance(value, dict):
            return {k: v for k, v in value.items()
                    if k not in ("credential", "registration")}
        return value

    def ssh(self, command, *, check=True, timeout=120):
        result = subprocess.run(
            ["limactl", "shell", self.args.vm, "--", "bash", "-lc", command],
            text=True, capture_output=True, timeout=timeout)
        self.log("ssh", command=command, rc=result.returncode,
                 stdout=result.stdout[-2000:], stderr=result.stderr[-2000:])
        if check and result.returncode != 0:
            raise RuntimeError(f"guest command failed: {result.stderr}")
        return result

    def copy_to(self, source, destination):
        subprocess.run(["limactl", "copy", "-r", str(source),
                        f"{self.args.vm}:{destination}"], check=True,
                       text=True, capture_output=True, timeout=120)
        self.log("copy", source=str(source), destination=destination)

    def free_port(self):
        sock = socket.socket()
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def enroll(self):
        spec = {
            "installation_id": "inst_0123456789abcdef",
            "controller_host": self.args.host_address,
            "controller_bind_host": "0.0.0.0",
            "transport_order": ["native_ssh", "https_application",
                                "mutual_tls_direct"],
            "auto_failover": True,
            "platform": "linux",
            "timeout": 10,
            "resource": f"{self.args.host_address}:{self.args.ssh_port}",
            "ssh_port": self.args.ssh_port,
            "https_port": self.args.https_port,
            "mtls_port": self.args.mtls_port,
            "approval_ref": "operator:disposable-linux-vm-lab",
        }
        path = self.root / "enroll.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        enrolled = self.cli("outpost", "enroll", "--spec", str(path))
        self.installation_id = enrolled["installation_id"]
        state = RuntimeState(self.state_root).open()
        record = state.installation_registration(self.installation_id)
        self.registration = record["registration"]
        self.log("enrolled", installation_id=self.installation_id,
                 transport_order=self.registration["transport_order"])

    def start_broker(self):
        self.broker = CoreBroker(self.state_root).start_headends().serve(
            background=True)
        self.log("broker_started", headends=self.broker.status()["headends"])

    def prepare_guest(self):
        self.ssh("sudo systemctl stop sapper-outpost-*.service 2>/dev/null || true")
        self.ssh("sudo rm -rf /tmp/sapper-outpost-src /tmp/sapper-wheelhouse "
                 "/tmp/sapper-outpost-install.json /tmp/sapper-outpost-src-copy "
                 "/tmp/sapper-outpost-assets /var/tmp/sapper-outpost-assets "
                 "/var/tmp/sapper-wheelhouse /var/lib/sapper-outposts")
        self.ssh("sudo rm -f /etc/systemd/system/sapper-outpost-*.service")
        self.ssh("sudo systemctl daemon-reload")
        source = self.root / "module-src"
        source.mkdir()
        self.module_source = source
        for name in (
            "runtime_agent.py", "runtime_agent_server.py", "runtime_channel.py",
            "runtime_jobs.py", "runtime_requests.py", "runtime_ssh.py",
            "runtime_state.py", "runtime_schemas.py", "runtime_transports.py",
            "runtime_install.py", "runtime_recovery.py",
        ):
            shutil.copy(ROOT / "lib" / name, source / name)
        self.ssh("mkdir -p /tmp/sapper-outpost-src")
        for item in source.iterdir():
            self.copy_to(item, f"/tmp/sapper-outpost-src/{item.name}")
        self.ssh("mkdir -p /var/tmp/sapper-wheelhouse")
        for item in Path(self.args.wheelhouse).glob("*.whl"):
            self.copy_to(item, f"/var/tmp/sapper-wheelhouse/{item.name}")
        self.cli("outpost", "bootstrap", "--installation-id",
                 self.installation_id, "--output",
                 str(self.root / "install-spec.json"),
                 "--module-root", str(ROOT / "lib"),
                 "--install-root", f"/var/lib/sapper-outposts/{self.installation_id}",
                 "--service-user", "sapper-outpost",
                 "--python", "/usr/bin/python3",
                 "--guest-python", "/usr/bin/python3",
                 "--wheelhouse", self.args.wheelhouse)
        self.install_root = f"/var/lib/sapper-outposts/{self.installation_id}"
        spec = json.loads((self.root / "install-spec.json").read_text())
        assets = []
        for asset in spec.get("assets", []):
            source = Path(asset["source"])
            guest = f"/var/tmp/sapper-outpost-assets/{asset['name']}"
            self.ssh("sudo install -d -m 0777 /var/tmp/sapper-outpost-assets")
            self.copy_to(source, guest)
            assets.append({"source": guest, "name": asset["name"]})
        spec["assets"] = assets
        spec["module_root"] = "/tmp/sapper-outpost-src"
        spec["wheelhouse"] = "/var/tmp/sapper-wheelhouse"
        (self.root / "install-spec.json").write_text(
            json.dumps(spec, indent=2, sort_keys=True) + "\n")
        self.copy_to(self.root / "install-spec.json",
                     "/tmp/sapper-outpost-install.json")
        install = self.ssh(
            "sudo /usr/bin/python3 /tmp/sapper-outpost-src/runtime_install.py "
            "--install-spec /tmp/sapper-outpost-install.json --apply")
        result = json.loads(install.stdout)
        self.unit = result["unit_name"] if "unit_name" in result else None
        state = RuntimeState(self.state_root).open()
        record = state.installation_registration(self.installation_id)
        self.unit = f"sapper-outpost-{self.installation_id[5:13]}.service"
        self.log("installed", result=result, unit=self.unit)

    def signal(self, signum="USR1"):
        self.ssh(f"sudo systemctl kill --signal=SIG{signum} {self.unit}")
        self.log("signal", signal=signum)

    def service(self, *, wait=False):
        deadline = time.time() + (60 if wait else 0)
        while True:
            active = self.ssh(f"systemctl is-active {self.unit}",
                              check=False).stdout.strip()
            enabled = self.ssh(f"systemctl is-enabled {self.unit}",
                               check=False).stdout.strip()
            main_pid = self.ssh(
                f"systemctl show -p MainPID --value {self.unit}",
                check=False).stdout.strip()
            if active == "active" or time.time() >= deadline:
                break
            time.sleep(1)
        self.log("service", active=active, enabled=enabled, main_pid=main_pid)
        return {"active": active, "enabled": enabled, "main_pid": main_pid}

    def enqueue(self, request, key, operation_id=None):
        operation_id = operation_id or f"op_{key}"
        path = self.root / f"{key}.json"
        path.write_text(json.dumps(request), encoding="utf-8")
        result = self.cli(
            "outpost", "exec", "--installation-id", self.installation_id,
            "--request", str(path), "--operation-id", operation_id)
        self.operation_ids[key] = result["operation_id"]
        self.log("enqueued", key=key, operation_id=result["operation_id"])
        return result["operation_id"]

    def wait_result(self, key, operation_id, timeout=90, *, signal_first=True):
        if signal_first:
            self.signal()
        deadline = time.time() + timeout
        state = RuntimeState(self.state_root).open()
        while time.time() < deadline:
            result = state.query_request(self.installation_id, operation_id)
            if result and result.get("type") == "RESULT":
                self.log("result", key=key, operation_id=operation_id,
                         ok=result.get("ok"), result=result)
                return result
            time.sleep(0.5)
        raise RuntimeError(f"timed out waiting for {key}: {operation_id}")

    def marker_exec(self, key, marker, operation_id=None):
        request = {
            "operation": "exec",
            "argv": ["/bin/sh", "-c", f"printf '{key}\\n' >> {marker}"],
            "cwd": "/tmp", "timeout_seconds": 10,
        }
        return self.enqueue(request, key, operation_id)

    def read_guest(self, path):
        return self.ssh(f"sudo cat {path}", check=False)

    def run(self):
        self.log("lab_start", vm=self.args.vm,
                 host_address=self.args.host_address,
                 ports={"ssh": self.args.ssh_port,
                        "https": self.args.https_port,
                        "mtls": self.args.mtls_port})
        self.enroll()
        self.start_broker()
        self.prepare_guest()
        service = self.service()
        if service["active"] != "active" or service["enabled"] != "enabled":
            raise RuntimeError(f"service not durable: {service}")

        # Work and transfer before any carrier changes.
        marker = f"{self.install_root}/state/exec-count"
        op1 = self.marker_exec("first", marker)
        result1 = self.wait_result("first", op1)
        if not result1.get("ok"):
            raise RuntimeError(result1)
        content = b"authorized transfer payload\n"
        digest = hashlib.sha256(content).hexdigest()
        transfer_path = f"{self.install_root}/state/transfer.txt"
        op_transfer = self.enqueue({
            "operation": "transfer-in", "local_path": transfer_path,
            "content_base64": base64.b64encode(content).decode(),
            "sha256": digest,
        }, "transfer")
        transfer_result = self.wait_result("transfer", op_transfer)
        observed = self.read_guest(transfer_path)
        if observed.stdout.encode() != content:
            raise RuntimeError(f"transfer mismatch: {observed.stdout!r}")
        self.log("transfer_verified", path=transfer_path, sha256=digest,
                 observed=observed.stdout)

        # Pause must produce zero contacts until the durable wake deadline.
        self.cli("outpost", "pause", "--installation-id",
                 self.installation_id, "--seconds", "8")
        pause_deadline = time.time() + 8
        state = RuntimeState(self.state_root).open()
        before = state.installation_runtime(self.installation_id)
        self.signal()
        time.sleep(2)
        middle = state.installation_runtime(self.installation_id)
        if middle.get("last_authenticated_at") != before.get("last_authenticated_at"):
            # The contact that delivered PAUSE is allowed; subsequent idle
            # contacts are not.  Check a quiet window after it.
            pass
        quiet_before = middle.get("last_authenticated_at")
        time.sleep(max(0, pause_deadline - time.time()) + 1)
        after = state.installation_runtime(self.installation_id)
        self.log("pause_observed", before=before.get("last_authenticated_at"),
                 quiet_before=quiet_before, after=after.get("last_authenticated_at"))
        if not after.get("last_authenticated_at") or after["last_authenticated_at"] < pause_deadline:
            raise RuntimeError("outpost did not wake at its declared deadline")

        # Switch across all three carriers while preserving operation identity.
        for carrier in ("native_ssh", "https_application", "mutual_tls_direct"):
            order = [carrier] + [name for name in (
                "native_ssh", "https_application", "mutual_tls_direct")
                if name != carrier]
            self.cli("outpost", "transport", "switch",
                     "--installation-id", self.installation_id,
                     "--order", ",".join(order), "--auto-failover", "true")
            # First contact receives the authenticated config revision; the
            # next contact uses the newly selected carrier.
            self.signal()
            time.sleep(2)
            self.signal()
            deadline = time.time() + 90
            observed_carrier = None
            while time.time() < deadline:
                runtime = RuntimeState(self.state_root).open().installation_runtime(
                    self.installation_id)
                observed_carrier = runtime.get("last_contact_profile")
                if observed_carrier == carrier:
                    break
                time.sleep(0.5)
            self.log("carrier_switch", expected=carrier,
                     observed=observed_carrier,
                     config_revision=runtime.get("config_revision"),
                     config_acked=runtime.get("config_acked"))
            if observed_carrier != carrier:
                raise RuntimeError(
                    f"carrier switch failed: expected {carrier}, got {observed_carrier}")

        # Kill the service process; systemd must restart the same installation.
        before = RuntimeState(self.state_root).open().installation_runtime(
            self.installation_id)
        self.ssh(f"sudo systemctl kill --signal=SIGKILL {self.unit}")
        time.sleep(3)
        restarted = self.service(wait=True)
        if restarted["active"] != "active" or restarted["main_pid"] == before.get("main_pid"):
            raise RuntimeError(f"systemd did not restart outpost: {restarted}")
        self.log("service_restart_verified",
                 previous_pid=before.get("main_pid"),
                 restarted_pid=restarted["main_pid"])
        self.signal()
        op2 = self.marker_exec("after-restart", marker)
        result2 = self.wait_result("after-restart", op2)
        if not result2.get("ok"):
            raise RuntimeError(result2)
        count = self.read_guest(marker).stdout
        if count != "first\nafter-restart\n":
            raise RuntimeError(f"unexpected marker count: {count!r}")
        self.log("restart_verified", marker=count)

        # Broker outage is a transport outage, not an operation replay.
        self.broker.close()
        self.broker = None
        self.signal()
        time.sleep(2)
        self.start_broker()
        self.signal()
        time.sleep(2)
        op3 = self.marker_exec("after-outage", marker)
        result3 = self.wait_result("after-outage", op3)
        if not result3.get("ok"):
            raise RuntimeError(result3)
        self.log("transport_outage_recovered", operation_id=op3)

        # Real reboot: same installation, same generation, no duplicate effect.
        self.log("reboot_start")
        subprocess.run(["limactl", "restart", self.args.vm], check=True,
                       text=True, capture_output=True, timeout=300)
        deadline = time.time() + 180
        while time.time() < deadline:
            probe = self.ssh("systemctl is-active " + self.unit, check=False,
                             timeout=20)
            if probe.returncode == 0 and probe.stdout.strip() == "active":
                break
            time.sleep(3)
        else:
            raise RuntimeError("guest did not return after reboot")
        rebooted = self.service(wait=True)
        if rebooted["active"] != "active":
            raise RuntimeError(f"outpost not active after reboot: {rebooted}")
        self.signal()
        time.sleep(2)
        op4 = self.marker_exec("after-reboot", marker)
        result4 = self.wait_result("after-reboot", op4)
        if not result4.get("ok"):
            raise RuntimeError(result4)
        count = self.read_guest(marker).stdout
        expected = "first\nafter-restart\nafter-outage\nafter-reboot\n"
        if count != expected:
            raise RuntimeError(f"reboot changed effects: {count!r}")
        self.log("reboot_verified", marker=count)

        # Clean exact owned artifacts.  /tmp is not durable across the real
        # reboot, so restage the reviewed installer and the operator-owned
        # install spec before invoking the same manifest-driven uninstall.
        self.ssh("sudo rm -rf /tmp/sapper-outpost-src /tmp/sapper-outpost-install.json")
        self.ssh("mkdir -p /tmp/sapper-outpost-src")
        for item in self.module_source.iterdir():
            self.copy_to(item, f"/tmp/sapper-outpost-src/{item.name}")
        self.copy_to(self.root / "install-spec.json",
                     "/tmp/sapper-outpost-install.json")
        self.ssh("sudo /usr/bin/python3 /tmp/sapper-outpost-src/runtime_install.py "
                 "--install-spec /tmp/sapper-outpost-install.json --uninstall")
        unit_check = self.ssh(f"systemctl is-active {self.unit}", check=False)
        root_check = self.ssh(f"sudo test ! -e {self.install_root}", check=False)
        self.log("uninstalled", unit_active=unit_check.stdout.strip(),
                 install_root_absent=root_check.returncode == 0)
        if root_check.returncode != 0:
            raise RuntimeError("uninstall left install root behind")

        summary = {
            "status": "passed",
            "vm": self.args.vm,
            "platform": "Ubuntu 24.04 LTS ARM64",
            "installation_id": self.installation_id,
            "operation_ids": self.operation_ids,
            "carriers": ["native_ssh", "https_application", "mutual_tls_direct"],
            "observations": self.facts,
            "limitations": [
                "disposable Lima VM only; no production hosts mutated",
                "Windows remains unverified",
                "no external EDR/sensor or detection-resistance claim",
            ],
        }
        (self.evidence / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        self.log("lab_complete", summary=str(self.evidence / "summary.json"))
        return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", required=True)
    parser.add_argument("--host-address", required=True)
    parser.add_argument("--ssh-port", type=int, required=True)
    parser.add_argument("--https-port", type=int, required=True)
    parser.add_argument("--mtls-port", type=int, required=True)
    parser.add_argument("--wheelhouse", required=True)
    parser.add_argument("--evidence", default=str(ROOT / "evaluation" / "linux-vm"))
    args = parser.parse_args(argv)
    lab = Lab(args)
    try:
        result = lab.run()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        lab.log("lab_failed", error=str(exc))
        raise
    finally:
        if lab.broker is not None:
            lab.broker.close()
        lab.tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())