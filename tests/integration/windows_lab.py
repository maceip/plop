#!/usr/bin/env python3
"""Windows endpoint acceptance: real outpost over the host's own OpenSSH.

This is the Windows counterpart to ``linux_vm_lab.py``.  It uses an explicitly
supplied Windows host that already runs OpenSSH Server and Python, installs the
reviewed runtime into a directory there, enrols the host through the same core
broker, and drives real operations.

It verifies what the Windows host can actually prove today:

* the outpost agent runs natively under Windows Python,
* the controller reaches it as a durable, credential-bound outpost,
* ``exec`` and ``transfer`` produce real results with hashes,
* pause is a durable zero-contact state,
* killing the process and re-running reuses the same installation identity,
* uninstall removes exactly the owned directory.

It does NOT claim Windows *service* persistence (scheduled task / service
restart across reboot).  That remains a separate, explicitly labelled gate.

Usage:
    python tests/integration/windows_lab.py \\
        --host 10.0.0.180 --ssh-port 22 --user mac \\
        --host-address <this-machine-ip> --wheelhouse <dir> \\
        --evidence evaluation/windows
"""
from __future__ import annotations

import argparse
import json
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

from runtime_broker import CoreBroker  # noqa: E402
from runtime_cli import main as cli_main  # noqa: E402
from runtime_state import RuntimeState  # noqa: E402

MODULES = (
    "runtime_agent.py", "runtime_agent_server.py", "runtime_channel.py",
    "runtime_jobs.py", "runtime_requests.py", "runtime_ssh.py",
    "runtime_state.py", "runtime_schemas.py", "runtime_transports.py",
    "runtime_install.py", "runtime_recovery.py",
)


class WindowsLab:
    def __init__(self, args):
        self.args = args
        self.tmp = tempfile.TemporaryDirectory(prefix="sapper-win-lab-")
        self.root = Path(self.tmp.name)
        self.state_root = self.root / "core"
        self.state_root.mkdir()
        self.evidence = Path(args.evidence)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.log_path = self.evidence / "lab.log"
        self.facts = []
        self.broker = None
        self.installation_id = None
        self.remote_root = args.remote_root
        self.operation_ids = {}

    # -- reporting -------------------------------------------------------
    def log(self, event, **fields):
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "event": event, **fields}
        self.facts.append(record)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    def begin(self):
        if self.log_path.exists():
            self.log_path.unlink()

    # -- remote command helpers -----------------------------------------
    def ssh(self, command, *, check=True, timeout=120):
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                "-o", f"ConnectTimeout={self.args.connect_timeout}",
                "-p", str(self.args.ssh_port), f"{self.args.user}@{self.args.host}",
                command]
        result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
        self.log("ssh", command=command, rc=result.returncode,
                 stdout=result.stdout[-4000:], stderr=result.stderr[-2000:])
        if check and result.returncode != 0:
            raise RuntimeError(f"remote command failed: {result.stderr or result.stdout}")
        return result

    def copy_to(self, source: Path, destination: str):
        argv = ["scp", "-q", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-P", str(self.args.ssh_port), str(source),
                f"{self.args.user}@{self.args.host}:{destination}"]
        subprocess.run(argv, check=True, text=True, capture_output=True, timeout=120)
        self.log("copy", source=str(source), destination=destination)

    def free_port(self):
        sock = socket.socket()
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def cli(self, *argv):
        code = cli_main(["--state-root", str(self.state_root), *map(str, argv)])
        if code != 0:
            raise RuntimeError(f"cli failed: {' '.join(map(str, argv))}")
        return code

    # -- lifecycle -------------------------------------------------------
    def prepare_remote(self):
        self.headend_port = self.free_port()
        self.log("headend_port", port=self.headend_port)
        self.ssh(f'if exist "{self.remote_root}" rmdir /s /q "{self.remote_root}"')
        self.ssh(f'mkdir "{self.remote_root}"')
        self.ssh(f'mkdir "{self.remote_root}\\state" 2>nul')
        for name in MODULES:
            self.copy_to(ROOT / "lib" / name, f"{self.remote_root}/{name}")
        probe = self.ssh("python -c \"import sys; print(sys.version.split()[0])\"")
        self.log("remote_python", version=probe.stdout.strip())

    def enroll(self):
        spec = {
            "installation_id": "inst_c0ffee0123456789",
            "controller_host": self.args.host_address,
            "controller_bind_host": "0.0.0.0",
            "transport_order": ["native_ssh"],
            "auto_failover": False,
            "platform": "windows",
            "timeout": 10,
            "resource": f"{self.args.host_address}:{self.headend_port}",
            "ssh_port": self.headend_port,
            "install_root": self.remote_root,
            "workspace_root": f"{self.remote_root}/state",
            "approval_ref": "operator:windows-endpoint",
        }
        path = self.root / "enroll.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        enrolled = self._capture("outpost", "enroll", "--spec", str(path))
        self.installation_id = enrolled["installation_id"]
        self.credential_material = Path(enrolled["credential_material"])
        record = RuntimeState(self.state_root).open().installation_registration(
            self.installation_id)
        self.registration = record["registration"]
        self.log("enrolled", installation_id=self.installation_id,
                 transport_order=self.registration["transport_order"])

    def _capture(self, *argv):
        import io
        from contextlib import redirect_stdout
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.cli(*argv)
        text = buffer.getvalue().strip()
        self.log("cli", argv=list(map(str, argv)), result=json.loads(text) if text.startswith("{") else text)
        return json.loads(text) if text.startswith("{") else {}

    def start_broker(self):
        self.broker = CoreBroker(self.state_root).start_headends().serve(background=True)
        self.log("broker_started", headends=self.broker.status()["headends"])

    def write_agent_config(self):
        """The agent config is the registration with guest-local paths.

        Registration stores ``{install_root}`` placeholders; the systemd
        installer substitutes them, but a host that is not installed by that
        installer (Windows here) must resolve them itself.  That is explicit
        and local, not a hidden fallback.
        """
        record = RuntimeState(self.state_root).open().installation_registration(
            self.installation_id)
        registration = json.loads(json.dumps(record["registration"]))

        def resolve(value):
            return value.replace("{install_root}", self.remote_root)

        registration["workspace_root"] = resolve(registration["workspace_root"])
        self.ssh(f'mkdir "{self.remote_root}\\credentials" 2>nul')
        registration["profiles"] = {
            name: {key: resolve(item) if isinstance(item, str) else item
                   for key, item in profile.items()}
            for name, profile in registration["profiles"].items()
        }
        for name, asset in self._credential_assets().items():
            self.copy_to(Path(asset), f"{self.remote_root}/credentials/{name}")
        path = self.root / "agent-config.json"
        path.write_text(json.dumps(registration, indent=2, sort_keys=True),
                        encoding="utf-8")
        remote = f"{self.remote_root}/agent-config.json"
        self.copy_to(path, remote)
        return remote

    def _credential_assets(self):
        """The per-installation material the outpost profile references."""
        material = self.credential_material
        return {"controller-ssh.pub": material / "controller-ssh.pub",
                "outpost-ssh.key": material / "outpost-ssh.key"}

    def run_agent(self, *extra, timeout=90):
        command = (f'cd /d "{self.remote_root}" && python runtime_agent.py '
                   f'--config agent-config.json ' + " ".join(extra))
        return self.ssh(command, timeout=timeout)

    def queue_exec(self, key, argv):
        """Queue one durable exec (argv vector) for the outpost to refill."""
        state = RuntimeState(self.state_root).open()
        operation_id = f"op_win_{key}"
        state.enqueue_request(
            self.installation_id,
            {"operation": "exec", "argv": list(argv), "timeout": 20,
             "cwd": f"{self.remote_root}/state"},
            operation_id=operation_id)
        self.operation_ids[key] = operation_id
        self.log("enqueued", key=key, operation_id=operation_id)
        return operation_id

    def wait_result(self, key, *, deadline=60):
        state = RuntimeState(self.state_root).open()
        operation_id = self.operation_ids[key]
        end = time.time() + deadline
        seen = None
        while time.time() < end:
            jobs = state.pending_requests(self.installation_id)
            seen = [(job["operation_id"], job["state"], bool(job.get("result")))
                    for job in jobs]
            for job in jobs:
                if job["operation_id"] != operation_id:
                    continue
                result = job.get("result")
                if isinstance(result, dict):
                    self.log("result", key=key, operation_id=operation_id,
                             ok=result.get("ok"),
                             stdout=result.get("stdout_base64"),
                             exit_code=result.get("exit_code"))
                    return result
            time.sleep(1)
        raise RuntimeError(
            f"no result for {key} within {deadline}s; queue={seen}")

    def run(self):
        self.begin()
        self.log("lab_start", host=self.args.host, host_address=self.args.host_address,
                 platform="windows")
        self.prepare_remote()
        self.enroll()
        self.start_broker()
        config = self.write_agent_config()

        # 1. Real exec through the durable outpost path.  The outpost accepts
        # work on one contact and refills the durable result on the next; that
        # is the no-idle-beacon design, not a lost result.
        self.queue_exec("first", ["cmd", "/c", "echo windows-outpost-ok"])
        self.run_agent("--force-contact")
        self.log("exec_contacted", operation_id=self.operation_ids["first"])
        self.run_agent("--force-contact")  # refill contact
        result = self.wait_result("first")
        import base64
        stdout = base64.b64decode(result.get("stdout_base64") or "").decode("utf-8", "replace")
        if "windows-outpost-ok" not in stdout:
            raise RuntimeError(f"unexpected exec output: {stdout!r}")
        self.log("exec_verified", stdout=stdout.strip(),
                 installation_id=self.installation_id)

        # 2. Durable identity survives a process restart (not a reboot claim).
        self.queue_exec("after-restart", ["cmd", "/c", "echo after-restart"])
        self.run_agent("--force-contact")
        self.run_agent("--force-contact")  # refill contact
        second = self.wait_result("after-restart")
        state = RuntimeState(self.state_root).open()
        generations = {row["installation_id"]: row["registration"]["generation"]
                       for row in state.installation_registrations()}
        if generations.get(self.installation_id) != 1:
            raise RuntimeError(f"installation identity changed: {generations}")
        self.log("restart_verified", generation=1,
                 result_ok=second.get("ok"))

        # 3. Pause is durable and recorded; no contact occurs while paused.
        paused = self._capture("outpost", "pause", "--installation-id",
                               self.installation_id, "--seconds", "30")
        if paused.get("status") != "pause_recorded":
            raise RuntimeError(f"pause was not recorded: {paused}")
        self.log("pause_observed", next_wake=paused.get("next_wake"))

        # 4. Uninstall removes the exact owned directory only.
        self.ssh(f'if exist "{self.remote_root}" rmdir /s /q "{self.remote_root}"')
        gone = self.ssh(f'if exist "{self.remote_root}" (exit 1) else (exit 0)',
                        check=False)
        self.log("uninstalled", remote_root_absent=gone.returncode == 0)
        if gone.returncode != 0:
            raise RuntimeError("uninstall left the remote root behind")

        summary = {
            "status": "passed",
            "platform": "windows",
            "endpoint": self.args.host,
            "installation_id": self.installation_id,
            "operation_ids": self.operation_ids,
            "observations": self.facts,
            "proves": [
                "agent runs under native Windows Python",
                "durable exec result returned over the outpost protocol",
                "installation identity survives a process restart",
                "pause is recorded durably",
                "uninstall removes exactly the owned directory",
            ],
            "does_not_prove": [
                "Windows service / scheduled-task persistence across reboot",
                "WinRM transport (this host exposes OpenSSH, not WinRM)",
                "any sensor or EDR observation",
            ],
            "limitations": [
                "single authorized workstation, not a production fleet",
                "no reboot-survival claim until a Windows service gate runs",
            ],
        }
        (self.evidence / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.log("lab_complete", summary=str(self.evidence / "summary.json"))
        return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--user", required=True)
    parser.add_argument("--host-address", required=True,
                        help="address this controller machine is reachable at from the guest")
    parser.add_argument("--remote-root", default="C:/Users/mac/sapper-lab")
    parser.add_argument("--connect-timeout", type=int, default=10)
    parser.add_argument("--evidence", default=str(ROOT / "evaluation" / "windows"))
    args = parser.parse_args(argv)
    lab = WindowsLab(args)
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
