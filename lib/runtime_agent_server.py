"""Bounded local execution primitives used after outpost authentication."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import select
import signal
import socket
import subprocess
import time
from pathlib import Path


class RemoteExecutorError(RuntimeError):
    pass


POSIX_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "TZ": "UTC"}


def _child_env() -> dict:
    """The sanitized environment, adapted to the host it runs on.

    POSIX keeps the fixed PATH/HOME contract.  Windows name resolution and
    executables need SystemRoot and a real PATH, so those are passed through
    and nothing else.
    """
    if os.name == "posix":
        return dict(POSIX_ENV)
    env = {"TZ": "UTC"}
    for name in ("SystemRoot", "SystemDrive", "COMSPEC", "PATHEXT", "PATH",
                 "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


class RemoteExecutor:
    """Run one explicit argv with bounded time, environment, and output."""

    @staticmethod
    def terminate(process):
        if process.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:  # Windows: no process groups in the POSIX sense.
                process.terminate()
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except OSError:
                pass
        except OSError:
            pass

    @classmethod
    def execute(cls, request, *, process_sink=None, cancel=None):
        if request.get("operation") != "exec":
            raise RemoteExecutorError("unsupported remote operation")
        argv = request.get("argv")
        if (not isinstance(argv, list) or not argv or len(argv) > 128
                or any(not isinstance(value, str) or not value
                       or len(value.encode()) > 4096 or "\0" in value
                       for value in argv)):
            raise RemoteExecutorError("bounded non-empty argv required")
        timeout = request.get("timeout_seconds", 30)
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not 0 < timeout <= 3600):
            raise RemoteExecutorError("invalid execution timeout")
        cwd = request.get("cwd")
        if not cwd or not Path(cwd).is_absolute() or not Path(cwd).is_dir():
            raise RemoteExecutorError("explicit existing absolute cwd required")
        stdout_limit = request.get("stdout_bytes", 1024 * 1024)
        stderr_limit = request.get("stderr_bytes", 64 * 1024)
        if any(type(value) is not int or not 0 <= value <= 1024 * 1024
               for value in (stdout_limit, stderr_limit)):
            raise RemoteExecutorError("invalid output bound")
        input_data = b""
        if request.get("stdin_base64"):
            input_data = base64.b64decode(request["stdin_base64"], validate=True)
        if len(input_data) > 1024 * 1024:
            raise RemoteExecutorError("input exceeds bound")

        child = subprocess.Popen(
            argv, cwd=cwd, env=_child_env(),
            stdin=subprocess.PIPE if input_data else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
            bufsize=0,
        )
        if process_sink:
            process_sink(child)
        stdout = bytearray()
        stderr = bytearray()
        streams = {
            child.stdout.fileno(): [child.stdout, stdout, stdout_limit],
            child.stderr.fileno(): [child.stderr, stderr, stderr_limit],
        }
        started = time.monotonic()
        truncated = cancelled = timed_out = False
        if input_data:
            try:
                child.stdin.write(input_data)
                child.stdin.close()
            except OSError:
                pass
        try:
            while streams:
                if cancel and cancel():
                    cancelled = True
                    cls.terminate(child)
                    break
                if time.monotonic() - started > timeout:
                    timed_out = True
                    cls.terminate(child)
                    break
                if os.name != "posix":
                    # select() cannot wait on Windows pipes, so drain whatever
                    # is available without blocking and yield briefly.
                    for fd in list(streams):
                        _, buffer, limit = streams[fd]
                        try:
                            block = os.read(fd, 8192)
                        except BlockingIOError:
                            continue
                        except OSError:
                            del streams[fd]
                            continue
                        if not block:
                            del streams[fd]
                            continue
                        buffer.extend(block)
                        if len(buffer) > limit:
                            del buffer[limit:]
                            truncated = True
                            cls.terminate(child)
                    if time.monotonic() - started > timeout:
                        timed_out = True
                        cls.terminate(child)
                    elif streams:
                        time.sleep(0.02)
                    continue
                readable, _, _ = select.select(list(streams), [], [], .05)
                for fd in readable:
                    _, buffer, limit = streams[fd]
                    block = os.read(fd, 8192)
                    if not block:
                        del streams[fd]
                        continue
                    buffer.extend(block)
                    if len(buffer) > limit:
                        del buffer[limit:]
                        truncated = True
                        cls.terminate(child)
                        break
            exit_code = child.wait(timeout=5)
        finally:
            child.stdout.close()
            child.stderr.close()
        return {
            "exit_code": exit_code,
            "ok": exit_code == 0 and not cancelled and not timed_out and not truncated,
            "cancel_requested": cancelled,
            "bounded_terminated": timed_out or truncated,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout_base64": base64.b64encode(bytes(stdout)).decode(),
            "stderr_base64": base64.b64encode(bytes(stderr)).decode(),
        }


# Backward-compatible alias used by relay tests.
RemoteExecutor.terminate_process = RemoteExecutor.terminate


class BoundedArtifactWriter:
    """Write one bounded file atomically, refusing to overwrite foreign files."""

    @staticmethod
    def install_bytes(path, content, *, digest, overwrite=False, mode=0o600):
        if not isinstance(content, bytes) or not content or len(content) > 256 * 1024 * 1024:
            raise RemoteExecutorError("transfer bounded nonempty content required")
        if hashlib.sha256(content).hexdigest() != digest:
            raise RemoteExecutorError("transfer SHA-256 mismatch")
        path = Path(path)
        if not path.is_absolute() or not path.parent.is_dir():
            raise RemoteExecutorError("transfer parent must be absolute existing directory")
        if path.exists() and not overwrite:
            raise RemoteExecutorError("refuse overwrite of unowned remote file")
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RemoteExecutorError("transfer target is not owned regular file")
        temporary = path.parent / (".sapper." + os.urandom(12).hex())
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return {"path": str(path), "bytes": len(content), "sha256": digest}

class NetworkDiscovery:
    """Bounded explicit-target discovery from the outpost's own vantage point.

    Only operator-authorized IP addresses/CIDRs and ports may be probed.  No
    broadcast, multicast, ARP sweep, DNS fallback, or arbitrary port range is
    implied by a target list.
    """

    @staticmethod
    def _targets(raw, limit):
        if not isinstance(raw, list) or not raw or len(raw) > limit:
            raise RemoteExecutorError("discovery targets must be a bounded list")
        hosts = []
        for item in raw:
            if not isinstance(item, str) or not item:
                raise RemoteExecutorError("discovery target must be an IP or CIDR")
            try:
                if "/" in item:
                    network = ipaddress.ip_network(item, strict=False)
                    if network.num_addresses > limit:
                        raise RemoteExecutorError("discovery CIDR exceeds host bound")
                    hosts.extend(str(addr) for addr in network.hosts())
                else:
                    hosts.append(str(ipaddress.ip_address(item)))
            except ValueError as exc:
                raise RemoteExecutorError(f"invalid discovery target: {item}") from exc
            if len(hosts) > limit:
                raise RemoteExecutorError("discovery target expansion exceeds bound")
        return list(dict.fromkeys(hosts))

    @staticmethod
    def _ports(raw):
        if not isinstance(raw, list) or not raw or len(raw) > 32:
            raise RemoteExecutorError("discovery ports must be a bounded list")
        ports = []
        for port in raw:
            if type(port) is not int or not 1 <= port <= 65535:
                raise RemoteExecutorError("discovery port must be in [1, 65535]")
            if port not in ports:
                ports.append(port)
        return ports

    @classmethod
    def discover(cls, request, config):
        if not isinstance(config, dict):
            raise RemoteExecutorError(
                "discovery is not authorized by this installation")
        targets = cls._targets(
            request.get("targets", config.get("targets")),
            int(config.get("max_hosts", 16)))
        ports = cls._ports(request.get("ports", config.get("ports")))
        max_probes = config.get("max_probes", 64)
        if type(max_probes) is not int or not 1 <= max_probes <= 256:
            raise RemoteExecutorError("max_probes must be in [1, 256]")
        timeout = request.get("timeout_seconds", 3)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
            raise RemoteExecutorError("discovery timeout must be in (0, 30]")
        probes = [(host, port) for host in targets for port in ports]
        if len(probes) > max_probes:
            raise RemoteExecutorError("discovery probe count exceeds authorization")
        hosts = []
        for host, port in probes:
            entry = {"host": host, "port": port, "reachable": False}
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    entry["reachable"] = True
            except OSError as exc:
                entry["error"] = str(exc)[:160]
            if entry["reachable"] and port == 22:
                try:
                    from runtime_ssh import ssh_host_key
                    entry["ssh"] = ssh_host_key(host, port, timeout)
                except Exception as exc:
                    entry["ssh_error"] = str(exc)[:160]
            hosts.append(entry)
        return {"hosts": hosts, "probed": len(probes),
                "targets": targets, "ports": ports,
                "vantage": "outpost"}
