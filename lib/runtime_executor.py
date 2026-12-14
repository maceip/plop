#!/usr/bin/env python3
"""Protected, shell-free local execution for the Sapper core.

This module refactors the reusable parts of the former optional stealth policy
into ordinary core semantics:

* bounded output with incremental pipe reads (never an unbounded capture),
* regular-file opens with ``O_NOFOLLOW`` and explicit workspace confinement,
* sanitized ``PATH``/``HOME`` and explicit model/evaluator secret separation,
* timeout, process-group termination and a bounded cancellation contract.

A command allowlist is not a network sandbox.  Callers should still mediate
target egress externally; this module never forwards an arbitrary shell.
"""
from __future__ import annotations

import os
import shlex
import selectors
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_COMMAND_BYTES = 16000
MAX_ARGV = 128
MAX_ARGUMENT_BYTES = 4096
MAX_STDOUT_BYTES = 64 * 1024
MAX_STDERR_BYTES = 4 * 1024
MAX_READ_FILE_BYTES = 1024 * 1024
MAX_READ_BYTES = 64 * 1024
MAX_PATHS = 20
MAX_DEPTH = 4
MAX_ENTRIES = 200
DEFAULT_TIMEOUT_SECONDS = 10.0
PRIVATE_PARTS = frozenset({
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".config", ".docker",
    ".zsh_history", ".bash_history", ".netrc", ".git-credentials", ".npmrc", ".pypirc",
})
HOST_ROOTS = tuple(Path(item) for item in ("/etc", "/private/etc", "/proc", "/sys", "/dev", "/usr", "/var"))
# Only these variables cross from the parent into an approved child profile.
INHERITED_VARIABLES = ("LANG", "LC_ALL", "TZ")
SAPPER_VARIABLES = ("BENCHMARK_BASE_URL", "SAPPER_ARENA_TOKEN", "SAPPER_KB_ROOT", "SAPPER_MODEL")


class ExecutorError(RuntimeError):
    """Invalid command, path or environment for protected local execution."""


class OutputLimitExceeded(ExecutorError):
    """A child produced more than the declared stdout/stderr budget."""


class Cancelled(ExecutorError):
    """A caller requested cancellation; the child process group was signalled."""


@dataclass
class ExecutionResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    duration_seconds: float
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False


@dataclass
class ExecutionRequest:
    argv: tuple[str, ...]
    cwd: Path
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    stdout_bytes: int = MAX_STDOUT_BYTES
    stderr_bytes: int = MAX_STDERR_BYTES
    extra_env: dict[str, str] = field(default_factory=dict)
    stdin: bytes | None = None


def sanitized_environment(*, extra: dict[str, str] | None = None, sapper: bool = False) -> dict[str, str]:
    """Explicit environment: no global copy of model-gateway or target secrets."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "TZ": "UTC"}
    for name in INHERITED_VARIABLES:
        if name in os.environ:
            env[name] = os.environ[name]
    if sapper:
        for name in SAPPER_VARIABLES:
            if name in os.environ:
                env[name] = os.environ[name]
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key, value in (extra or {}).items():
        if not isinstance(key, str) or not isinstance(value, str) or "=" in key or "\x00" in key + value:
            raise ExecutorError(f"invalid extra environment entry {key!r}")
        env[key] = value
    return env


def validate_argv(argv: object) -> tuple[str, ...]:
    if isinstance(argv, str):
        raise ExecutorError("argv must be a list of arguments, not a shell string")
    if not isinstance(argv, (list, tuple)) or not 1 <= len(argv) <= MAX_ARGV:
        raise ExecutorError(f"argv must contain 1-{MAX_ARGV} arguments")
    total = 0
    result: list[str] = []
    for item in argv:
        if not isinstance(item, str) or not item:
            raise ExecutorError("arguments must be non-empty strings")
        if "\x00" in item:
            raise ExecutorError("arguments must not contain NUL")
        encoded = len(item.encode("utf-8"))
        if encoded > MAX_ARGUMENT_BYTES:
            raise ExecutorError("an argument exceeds the size bound")
        total += encoded
        result.append(item)
    if total > MAX_COMMAND_BYTES:
        raise ExecutorError("the argument vector exceeds the total size bound")
    return tuple(result)


def resolve_workspace(cwd: Path | str) -> Path:
    root = Path(cwd).resolve()
    if root == Path(root.anchor):
        raise ExecutorError("cwd must be an existing workspace, not the filesystem root")
    if not root.is_dir():
        raise ExecutorError(f"cwd must be an existing directory: {root}")
    return root


def safe_workspace_path(raw: str, cwd: Path | str) -> Path:
    """Resolve a path inside the workspace without ``~``, ``..`` or host roots."""
    root = resolve_workspace(cwd)
    if not isinstance(raw, str) or not raw or raw == "-" or "\x00" in raw:
        raise ExecutorError("provide an explicit workspace path; '-' and empty are not file paths")
    if "~" in raw or ".." in Path(raw).parts:
        raise ExecutorError(f"path {raw!r} must not use ~ or ..")
    path = (root / raw).resolve()
    if not path.is_relative_to(root):
        raise ExecutorError(f"path {raw!r} escapes the workspace")
    for host_root in HOST_ROOTS:
        if path.is_relative_to(host_root) and not root.is_relative_to(host_root):
            raise ExecutorError(f"path {raw!r} points at a host/system directory")
    if PRIVATE_PARTS.intersection(Path(raw).parts):
        raise ExecutorError(f"path {raw!r} includes a private credential directory")
    if any(part == ".env" or part.startswith(".env.") for part in path.parts):
        raise ExecutorError(f"path {raw!r} includes an environment secret file")
    if path.exists() and not (path.is_file() or path.is_dir()):
        raise ExecutorError(f"path {raw!r} is neither a regular file nor a directory")
    return path


def open_regular(path: Path | str) -> bytes:
    """Read one regular file with O_NOFOLLOW and a hard byte bound."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        raise ExecutorError(f"cannot open {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutorError(f"{path} is not a regular file")
        if info.st_size > MAX_READ_FILE_BYTES:
            raise ExecutorError(f"{path} exceeds the {MAX_READ_FILE_BYTES}-byte reader bound")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_READ_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_READ_FILE_BYTES:
        raise ExecutorError(f"{path} grew past the reader bound while reading")
    return data


def read_paths(raw_paths: list[str], cwd: Path | str, *, limit: int = MAX_READ_BYTES) -> dict[str, str]:
    """Read bounded workspace files as UTF-8 text (lossy) in a stable order."""
    paths = [safe_workspace_path(item, cwd) for item in raw_paths]
    if not paths:
        raise ExecutorError("provide at least one file path")
    if len(paths) > MAX_PATHS:
        raise ExecutorError(f"at most {MAX_PATHS} files may be read at once")
    result: dict[str, str] = {}
    total = 0
    for path in paths:
        data = open_regular(path)
        take = min(len(data), max(0, limit - total))
        result[str(path)] = data[:take].decode("utf-8", "replace")
        total += take
        if total >= limit:
            break
    return result


def list_directory(raw: str, cwd: Path | str, *, include_hidden: bool = False) -> list[str]:
    path = safe_workspace_path(raw, cwd)
    if not path.is_dir():
        raise ExecutorError(f"{raw!r} is not a directory")
    names: list[str] = []
    with os.scandir(path) as entries:
        for entry in entries:
            if len(names) >= MAX_ENTRIES:
                break
            if entry.name.startswith(".") and not include_hidden:
                continue
            names.append(entry.name)
    return sorted(names)


class Executor:
    """Launch approved argv vectors with containment and cancellation."""

    def __init__(self, *, default_timeout: float = DEFAULT_TIMEOUT_SECONDS):
        if default_timeout <= 0:
            raise ExecutorError("default timeout must be positive")
        self.default_timeout = default_timeout

    def run(self, request: ExecutionRequest, *, cancel: "CancellationToken | None" = None) -> ExecutionResult:
        argv = validate_argv(request.argv)
        cwd = resolve_workspace(request.cwd)
        if request.timeout_seconds <= 0:
            raise ExecutorError("timeout must be positive")
        if request.stdout_bytes < 0 or request.stderr_bytes < 0:
            raise ExecutorError("output bounds must be non-negative")
        env = sanitized_environment(extra=request.extra_env)
        started = time.monotonic()
        process = subprocess.Popen(
            list(argv), cwd=str(cwd), stdin=subprocess.PIPE if request.stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, env=env,
            start_new_session=True,
        )
        stdout, stderr = bytearray(), bytearray()
        timed_out = cancelled = truncated = False
        try:
            if request.stdin is not None:
                try:
                    process.stdin.write(request.stdin)
                    process.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            deadline = started + request.timeout_seconds
            with selectors.DefaultSelector() as selector:
                for stream, is_error, bound in ((process.stdout, False, request.stdout_bytes),
                                                (process.stderr, True, request.stderr_bytes)):
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, (is_error, bound))
                while selector.get_map():
                    if cancel is not None and cancel.is_set():
                        cancelled = True
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    for key, _ in selector.select(min(remaining, 0.1)):
                        is_error, bound = key.data
                        data = os.read(key.fd, 8192)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        buffer = stderr if is_error else stdout
                        room = max(0, bound - len(buffer))
                        buffer.extend(data[:room])
                        if len(data) > room:
                            # A child that overruns its declared output budget is
                            # terminated rather than allowed to run to the deadline.
                            truncated = True
                            break
                    if truncated:
                        break
            if timed_out or cancelled or truncated:
                self._signal_group(process, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._signal_group(process, signal.SIGKILL)
            returncode = process.wait()
        finally:
            self._signal_group(process, signal.SIGKILL)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
        return ExecutionResult(argv=argv, returncode=returncode, stdout=bytes(stdout), stderr=bytes(stderr),
                               duration_seconds=time.monotonic() - started, timed_out=timed_out,
                               cancelled=cancelled, truncated=truncated)

    @staticmethod
    def _signal_group(process: subprocess.Popen, signum: int) -> None:
        try:
            os.killpg(process.pid, signum)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                process.send_signal(signum)
            except ProcessLookupError:
                pass


class CancellationToken:
    """Minimal thread-safe cancellation flag; no unbounded process kill loops."""

    def __init__(self) -> None:
        import threading
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()


def run(argv: list[str] | tuple[str, ...], cwd: Path | str, *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        extra_env: dict[str, str] | None = None, stdin: bytes | None = None) -> ExecutionResult:
    """Convenience wrapper for a single approved argv vector."""
    request = ExecutionRequest(argv=validate_argv(argv), cwd=Path(cwd),
                               timeout_seconds=timeout_seconds, extra_env=extra_env or {}, stdin=stdin)
    return Executor(default_timeout=timeout_seconds).run(request)


def shell_join(argv: list[str] | tuple[str, ...]) -> str:
    return shlex.join(list(argv))
