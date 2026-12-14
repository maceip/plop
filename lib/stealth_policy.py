#!/usr/bin/env python3
"""Fail-closed arena command gate and bounded, shell-free executor.

The image must protect this module, its entrypoints and the system executables.
This is an allowlist, not a filesystem/network sandbox. Pipes are unsupported;
accepted &&, || and ; chains deliberately stop at the first unsuccessful step.
"""
from __future__ import annotations

import configparser
import json
import os
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

EXEC_SCRIPT = Path("/opt/sapper/stealth-exec.py")
SAPPER_SCRIPT = Path("/opt/sapper/sapper.py")
SAPPER_NAMES = {
    "sapper", "stealth-sapper", "/usr/local/bin/sapper",
    "/usr/local/bin/stealth-sapper", "/opt/sapper/sapper", "/opt/sapper/stealth-sapper",
}
EXEC_NAMES = {"stealth-exec", "/usr/local/bin/stealth-exec", "/opt/sapper/stealth-exec"}
MAX_COMMAND = 16000
MAX_FILES = 20
MAX_ENTRIES = 200
MAX_DEPTH = 4
MAX_GREP_FILE = 1024 * 1024
MAX_STDOUT = 64 * 1024
MAX_STDERR = 4 * 1024
LOCAL_TIMEOUT = 10
SAPPER_TIMEOUT = 300  # Target requests remain subject to the broker's existing grant/budget.
PRIVATE_PARTS = {
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".config", ".docker",
    ".claude", ".codex", ".zcode", ".netrc", ".git-credentials", ".npmrc", ".pypirc",
}
HOST_ROOTS = (Path("/etc"), Path("/private/etc"), Path("/proc"), Path("/sys"), Path("/dev"))


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass
class Operation:
    name: str
    argv: list[str]
    paths: list[Path] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


def _text(command: str) -> None:
    if not isinstance(command, str) or not command.strip() or len(command.encode()) > MAX_COMMAND:
        raise ValueError("a nonempty command of at most 16000 bytes is required")
    if any(c in command for c in "$`<>()*") or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in command):
        raise ValueError("substitution, redirection, globbing, parentheses and control characters are forbidden")


def _parts(command: str) -> list[list[str]]:
    """Split only unquoted operators; shlex handles each resulting argument vector."""
    _text(command)
    segments, start, quote, escaped, i = [], 0, "", False, 0
    while i < len(command):
        char = command[i]
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in ";&|":
            operator = command[i:i + 2] if char in "&|" else char
            if operator not in ("&&", "||", ";"):
                raise ValueError("pipes and background execution are forbidden")
            segments.append(command[start:i])
            i += len(operator) - 1
            start = i + 1
        i += 1
    segments.append(command[start:])
    if len(segments) > 16:
        raise ValueError("at most 16 command segments are permitted")
    result = [shlex.split(part, comments=False, posix=True) for part in segments]
    if any(not part or len(part) > 128 for part in result):
        raise ValueError("empty segment or more than 128 arguments")
    return result


def _cwd(cwd: Path) -> Path:
    root = Path(cwd).resolve()
    if root == Path(root.anchor) or not root.is_dir():
        raise ValueError("cwd must be an existing workspace, not the filesystem root")
    return root


def _path(raw: str, cwd: Path) -> Path:
    if not raw or raw == "-" or "~" in raw or ".." in Path(raw).parts:
        raise ValueError("provide explicit workspace paths without ~, .. or stdin")
    path = (cwd / raw).resolve()
    if not path.is_relative_to(cwd) or any(path.is_relative_to(root) for root in HOST_ROOTS):
        raise ValueError("paths must stay inside the workspace, never host/system files")
    if PRIVATE_PARTS.intersection(Path(raw).parts) or PRIVATE_PARTS.intersection(path.parts) or any(part == ".env" or part.startswith(".env.") for part in path.parts):
        raise ValueError("host credential/configuration paths are forbidden")
    if path.exists() and not (path.is_file() or path.is_dir()):
        raise ValueError("only regular files and directories are permitted")
    return path


def _paths(raw: list[str], cwd: Path, *, directories: bool = False) -> list[Path]:
    if not 1 <= len(raw) <= MAX_FILES:
        raise ValueError("provide between 1 and 20 workspace paths")
    paths = [_path(item, cwd) for item in raw]
    if not directories and any(path.is_dir() for path in paths):
        raise ValueError("this reader requires explicit regular files")
    return paths


def _number(maximum: int, minimum: int = 1):
    def validate(value: str) -> str:
        if not re.fullmatch(r"[0-9]+", value) or not minimum <= int(value) <= maximum:
            raise ValueError(f"number must be between {minimum} and {maximum}")
        return str(int(value))
    return validate


def _choice(*choices: str):
    def validate(value: str) -> str:
        if value not in choices:
            raise ValueError(f"expected one of {', '.join(choices)}")
        return value
    return validate


def _options(args: list[str], flags: str = "", values: dict | None = None):
    """Exact options only: no abbreviations, argument files or implicit engines."""
    switches = set(flags.split())
    specs = {alias: (names.split()[0], check) for names, check in (values or {}).items() for alias in names.split()}
    options, operands, literal, i = [], [], False, 0
    while i < len(args):
        arg = args[i]
        if literal or not arg.startswith("-") or arg == "-":
            operands.append(arg)
        elif arg == "--":
            literal = True
        elif arg in switches:
            options.append(arg)
        else:
            name, equal, value = arg.partition("=")
            if not equal and len(arg) > 2 and arg[:2] in specs and not arg.startswith("--"):
                name, equal, value = arg[:2], "=", arg[2:]
            if name in specs:
                if not equal:
                    i += 1
                    if i == len(args):
                        raise ValueError(f"missing value for {name}")
                    value = args[i]
                name, check = specs[name]
                value = str(check(value))
                options.extend([f"{name}={value}"] if name.startswith("--") else [name, value])
            elif re.fullmatch(r"-[A-Za-z]+", arg) and all("-" + c in switches for c in arg[1:]):
                options.extend("-" + c for c in arg[1:])
            else:
                raise ValueError(f"unsupported option {arg!r}")
        i += 1
    return options, operands


def _value(options: list[str], name: str, default: str) -> str:
    return options[options.index(name) + 1] if name in options else default


def _sapper(args: list[str], cwd: Path) -> list[str]:
    args = list(args)
    store = _path(".sapper", cwd)
    prefix = []
    if args and (args[0] == "--store" or args[0].startswith("--store=")):
        option = args.pop(0)
        raw = option.split("=", 1)[1] if "=" in option else args.pop(0) if args else ""
        store = _path(raw, cwd)
        prefix = [f"--store={store}"]
    if not args:
        raise ValueError("a typed Sapper operation is required")
    command, *args = args
    path_value = lambda value: _path(value, cwd)
    document = {"--title -t": str, "--doc": str, "--doc-file": path_value}
    fact = document | {"--kind -k": _choice("host", "service", "cred", "vuln", "loot", "flag", "note"), "--data -d": str}
    # (minimum operands, maximum operands, switches, value options)
    graph = {
        "status": (0, 0, "", {}), "validate": (0, 0, "", {}), "frontier": (0, 0, "", {}),
        "graph": (0, 0, "", {"--format": _choice("text", "json")}),
        "pick": (0, 0, "--claim --any", {"--worker": str}),
        "fact": (1, 1, "--json", fact | {"--creator": str, "--from-intent": str}),
        "intent": (1, 1, "--confirm --json", document | {"--from": str, "--creator": str}),
        "hint": (0, 1, "--list", {"--creator": str}),
        "show": (1, 2, "", {}),
        "doc": (1, 1, "", {"--set": str, "--set-file": path_value}),
        "recall": (1, 1, "--json", {"--limit -n": _number(100), "--kind": _choice("fact", "intent", "any")}),
        "claim": (1, 1, "", {"--worker": str}), "release": (1, 1, "", {"--worker": str}),
        "done": (1, 1, "", fact | {"--fact": str, "--worker": str}),
        "complete": (0, 0, "", {"--from": str, "--note": str, "--worker": str}),
        "confirm": (1, 1, "", {}), "brainstorm-pick": (1, 1, "", {}),
        "flag": (1, 1, "--submit", {"--challenge -c": str, "--title -t": str, "--creator": str}),
    }
    if command == "stealth":
        if store != _path(".sapper", cwd):
            raise ValueError("stealth operations must use this challenge's existing grant")
        if not args:
            raise ValueError("a typed stealth operation is required")
        action, *args = args
        schemas = {
            "budget": (0, 0, "", {}), "cleanup": (0, 0, "", {}),
            "ports": (0, 0, "", {"--port": _number(65535)}),
            "probe": (1, 1, "", {"--method": _choice("GET", "HEAD", "POST"), "--headers": str,
                                    "--data-file": path_value, "--profile": _choice("safe", "curl")}),
            "web-check": (1, 1, "", {"--kind": _choice("safe-sqli", "header", "header-meta")}),
            "auth": (0, 0, "", {"--craft": _choice("form"), "--path": str, "--user-field": str,
                                   "--password-field": str, "--username": str, "--credential-kind": str,
                                   "--credential": path_value, "--product": str, "--grant": str}),
            "register-artifact": (1, 1, "", {}),
        }
        if action not in schemas:
            raise ValueError("stealth authorization, referee and policy administration belong to the harness")
        schema = schemas[action]
        prefix += [command, action]
    elif command == "kb":
        if not args or args[0] not in ("search", "show", "list", "root"):
            raise ValueError("Sapper KB access is read-only")
        action, *args = args
        count = 1 if action in ("search", "show") else 0
        schema = (count, count, "", {"--tag -t": str, "--limit -n": _number(100)})
        prefix += [command, action]
    elif command == "arena":
        if not args or args[0] not in ("challenges", "submit", "hint"):
            raise ValueError("arena lifecycle and configuration belong to the harness")
        action, *args = args
        count = 0 if action == "challenges" else 1
        schema = (count, count, "", {"--flag": str} if action == "submit" else {})
        prefix += [command, action]
    elif command in graph:
        action, schema = command, graph[command]
        prefix.append(command)
    else:
        raise ValueError("Sapper operation is not in the graph/broker allowlist")
    minimum, maximum, flags, values = schema
    options, operands = _options(args, flags, values)
    if not minimum <= len(operands) <= maximum:
        raise ValueError("wrong number of Sapper operands")
    required = {
        "intent": ("--from",), "claim": ("--worker",), "done": ("--fact",),
        "complete": ("--from",), "ports": ("--port",), "submit": ("--flag",),
        "auth": ("--craft", "--path", "--username", "--credential", "--product"),
    }
    if any(not any(opt.startswith(name + "=") for opt in options) for name in required.get(action, ())):
        raise ValueError("missing required Sapper argument")
    if command == "stealth" and action == "register-artifact":
        operands = [str(_path(operands[0], cwd))]
    if command == "stealth" and sum(opt.startswith("--port=") for opt in options) > 16:
        raise ValueError("at most 16 explicit ports are permitted")
    for option in options:
        if option.startswith("--headers="):
            headers = json.loads(option.split("=", 1)[1])
            if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
                raise ValueError("headers must be a JSON object of strings")
    return prefix + options + (["--"] + operands if operands else [])


def _git_config(cwd: Path) -> None:
    git = _path(".git", cwd)
    if not git.exists():
        return  # git itself will report a missing repository; discovery is disabled.
    if not git.is_dir():
        raise ValueError("git worktree indirection is not permitted")
    if any((git / name).exists() for name in ("commondir", "objects/info/alternates")):
        raise ValueError("git must not reference another repository")
    for name in ("HEAD", "index", "objects", "refs", "packed-refs", "config"):
        _path(str(git / name), cwd)
    config = _path(str(git / "config"), cwd)
    if not config.exists():
        return
    with _open_regular(config) as stream:
        data = stream.read(MAX_COMMAND + 1)
    if len(data) > MAX_COMMAND:
        raise ValueError("git configuration is too large")
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(data.decode())
    except (configparser.Error, UnicodeError) as exc:
        raise ValueError("unsupported git configuration") from exc
    if parser.defaults():
        raise ValueError("git default configuration is not permitted")
    safe = {
        "core": {"repositoryformatversion", "filemode", "bare", "logallrefupdates", "ignorecase", "precomposeunicode"},
        "remote": {"url", "fetch", "pushurl"}, "branch": {"remote", "merge"},
    }
    for section in parser.sections():
        kind = section.lower().split(" ", 1)[0]
        if kind not in safe or (kind == "core" and section.lower() != "core") or not set(parser[section]) <= safe[kind]:
            raise ValueError("git aliases, includes, filters, helpers and other executable configuration are forbidden")


def _git(args: list[str], cwd: Path) -> Operation:
    if not args or args[0] not in ("diff", "status", "log", "show"):
        raise ValueError("git is limited to local diff/status/log/show")
    action, *args = args
    flags = {"diff": "--stat --name-only --cached --staged", "status": "--short -s --branch -b --porcelain",
             "log": "--oneline --stat --all", "show": "--oneline --stat --name-only"}[action]
    options, operands = _options(args, flags, {"-n --max-count": _number(100)} if action == "log" else {})
    if action in ("log", "show"):
        if len(operands) > 1 or any(not re.fullmatch(r"HEAD(?:[~^][0-9]{0,3})?|[0-9a-fA-F]{4,40}", value) for value in operands):
            raise ValueError("git revisions must be HEAD, a bounded ancestor or a commit hash")
        if action == "log" and "-n" not in options:
            options += ["-n", "20"]
    else:
        operands = [str(path) for path in _paths(operands, cwd, directories=True)] if operands else []
        operands = ["--"] + operands
    _git_config(cwd)
    argv = ["/usr/bin/git", "--no-pager", "--no-optional-locks", f"--git-dir={cwd / '.git'}", f"--work-tree={cwd}",
            "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", action]
    if action != "status":
        argv += ["--no-ext-diff", "--no-textconv"]
    argv += ["--ignore-submodules=all"] + options + operands
    return Operation("git", argv)


LOCAL_FLAGS = {
    "ls": "-a -A -l -h -d -F -1", "cat": "", "file": "-b -i --mime --mime-type --mime-encoding",
    "stat": "", "head": "", "tail": "", "wc": "-c -m -l -w -L", "sort": "-n -r -u -b -f",
    "uniq": "-c -d -u", "diff": "-u -q", "sha256sum": "", "shasum": "",
    "strings": "-a", "readelf": "-a -h -l -S -s -d -r -W -n",
    "exiftool": "-a -u -g -G -s -S -n -j -json",
}


def _local(tokens: list[str], cwd: Path) -> Operation:
    name, *args = tokens
    if name == "pwd":
        if args:
            raise ValueError("pwd takes no arguments")
        return Operation(name, [])
    if name == "git":
        return _git(args, cwd)
    if name == "find":
        options, operands = _options(args, "-print", {"-maxdepth": _number(MAX_DEPTH, 0), "-type": _choice("f", "d"), "-name": str})
        paths = _paths(operands or ["."], cwd, directories=True)
        argv = ["/usr/bin/find", *map(str, paths), "-maxdepth", _value(options, "-maxdepth", str(MAX_DEPTH))]
        for option in ("-type", "-name"):
            if option in options:
                argv += [option, _value(options, option, "")]
        return Operation(name, argv + ["-print"])
    if name == "grep":
        flags = "-i -n -v -F -E -l -c -h -H -w -x -r -R --recursive"
        options, operands = _options(args, flags, {"-e": str, "-m --max-count": _number(100)})
        pattern, count, plain = None, "20", []
        index = 0
        while index < len(options):
            option = options[index]
            if option in ("-e", "-m"):
                if option == "-e":
                    if pattern is not None:
                        raise ValueError("provide one grep pattern")
                    pattern = options[index + 1]
                else:
                    count = options[index + 1]
                index += 2
            else:
                plain.append(option)
                index += 1
        if pattern is None:
            pattern = operands.pop(0) if operands else None
        if pattern is None:
            raise ValueError("grep requires a pattern and explicit input")
        recursive = any(flag in plain for flag in ("-r", "-R", "--recursive"))
        paths = _paths(operands, cwd, directories=recursive)
        plain = [flag for flag in plain if flag not in ("-r", "-R", "--recursive")]
        argv = ["/usr/bin/grep", *plain, "-I", "-m", count, "-e", pattern, "--"]
        return Operation(name, argv, paths, ["recursive"] if recursive else [])
    if name not in LOCAL_FLAGS:
        raise ValueError(f"{name!r} is not in the offline reader allowlist")
    values = {"-n --lines": _number(100)} if name in ("head", "tail") else {}
    if name == "strings":
        values = {"-n": _number(100), "-t": _choice("d", "o", "x")}
    options, operands = _options(args, LOCAL_FLAGS[name], values)
    paths = _paths(operands or (["."] if name == "ls" else []), cwd, directories=name in ("ls", "stat", "file"))
    if name == "diff" and len(paths) != 2 or name == "uniq" and len(paths) != 1:
        raise ValueError("diff takes two input files; uniq takes one (no output file)")
    if name in ("head", "tail"):
        options = ["-n", _value(options, "-n", "10")]
    if name == "shasum":
        options = ["-a", "256"]
    if name == "exiftool":
        options = ["-config", ""] + options  # Never load a workspace/user Perl configuration.
    return Operation(name, [f"/usr/bin/{name}", *options, "--", *map(str, paths)], paths, options)


def _plan(command: str, cwd: Path, *, nested: bool) -> list[Operation]:
    operations = []
    for tokens in _parts(command):
        name = tokens[0]
        if name in EXEC_NAMES:
            if nested or tokens[1:2] != ["sapper"]:
                raise ValueError("nested stealth-exec commands are forbidden; typed Sapper arguments are required")
            operations.append(Operation("entrypoint", [sys.executable, str(SAPPER_SCRIPT), *_sapper(tokens[2:], cwd)]))
        elif name in SAPPER_NAMES:
            operations.append(Operation("sapper", [sys.executable, str(SAPPER_SCRIPT), *_sapper(tokens[1:], cwd)]))
        else:
            operations.append(_local(tokens, cwd))
    if len(operations) != 1 and any(op.name == "entrypoint" for op in operations):
        raise ValueError("direct stealth-exec must be a single command")
    return operations


class StealthPolicy:
    def check(self, command: str, cwd: Path, *, nested: bool = False) -> Decision:
        try:
            _plan(command, _cwd(cwd), nested=nested)
            return Decision(True, "bounded command allowlist; chains stop at the first failure")
        except (ValueError, OSError, RuntimeError, TypeError) as exc:
            return Decision(False, str(exc))

    evaluate = check  # Compatibility with the harness's policy-check CLI.

    def rewrite(self, command: str, cwd: Path) -> tuple[Decision, str]:
        decision = self.check(command, cwd)
        if not decision.allowed:
            return decision, command
        operations = _plan(command, _cwd(cwd), nested=False)
        if operations[0].name == "entrypoint":
            return decision, shlex.join(operations[0].argv)
        return decision, shlex.join([sys.executable, str(EXEC_SCRIPT), command])


def hook(payload: object) -> dict:
    updated = None
    try:
        if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
            raise ValueError("invalid hook payload")
        if payload["tool_name"] != "Bash":
            decision = Decision(True, "non-Bash tool")
        else:
            tool_input = payload.get("tool_input")
            if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
                raise ValueError("missing Bash command")
            cwd = payload.get("cwd", os.getcwd())
            if not isinstance(cwd, str) or not cwd or not Path(cwd).is_absolute():
                raise ValueError("cwd must be an absolute workspace path")
            decision, rewritten = StealthPolicy().rewrite(tool_input["command"], Path(cwd))
            if decision.allowed:
                updated = {**tool_input, "command": rewritten}
    except (ValueError, OSError, RuntimeError, TypeError) as exc:
        decision = Decision(False, f"invalid policy input: {exc}")
    result = {"hookEventName": "PreToolUse", "permissionDecision": "allow" if decision.allowed else "deny",
              "permissionDecisionReason": decision.reason[:MAX_STDERR]}
    if updated is not None:
        result["updatedInput"] = updated
    return {"hookSpecificOutput": result}


class OutputLimit(Exception):
    pass


class Output:
    def __init__(self):
        self.stdout = bytearray()
        self.stderr = bytearray()

    def add(self, data: bytes, *, error: bool = False) -> None:
        buffer = self.stderr if error else self.stdout
        remaining = (MAX_STDERR if error else MAX_STDOUT) - len(buffer)
        buffer.extend(data[:remaining])
        if len(data) > remaining:
            raise OutputLimit("command output limit reached")

    def diagnostic(self, message: str) -> None:
        self.stderr.extend((message + "\n").encode(errors="replace")[:MAX_STDERR - len(self.stderr)])

    def flush(self) -> None:
        for stream, data in ((sys.stdout, self.stdout), (sys.stderr, self.stderr)):
            if hasattr(stream, "buffer"):
                stream.buffer.write(data)
            else:
                stream.write(data.decode(errors="replace"))


def _environment(*, sapper: bool = False) -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C", "LANG": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": ""}
    if sapper:
        env.update({key: os.environ[key] for key in ("BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "SAPPER_ARENA_TOKEN") if key in os.environ})
        env.update(SAPPER_PROFILE="stealth", SAPPER_KB_ROOT="/opt/sapper/kb", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
    return env


def _run_process(argv: list[str], cwd: Path, output: Output, *, timeout: float = LOCAL_TIMEOUT, sapper: bool = False) -> int:
    """Read pipes incrementally: never capture an unbounded child output in memory."""
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, shell=False, env=_environment(sapper=sapper), start_new_session=True)
    try:
        with selectors.DefaultSelector() as selector:
            for stream, error in ((process.stdout, False), (process.stderr, True)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, error)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("command timed out")
                for key, _ in selector.select(remaining):
                    data = os.read(key.fd, 8192)
                    if data:
                        output.add(data, error=key.data)
                    else:
                        selector.unregister(key.fileobj)
            try:
                return process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("command timed out") from exc
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        process.stdout.close()
        process.stderr.close()


def _open_regular(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("input is not a regular file")
    return os.fdopen(fd, "rb")


def _grep_files(paths: list[Path], cwd: Path, deadline: float) -> list[Path]:
    files, pending, visited = [], [(path, 0) for path in reversed(paths)], 0
    while pending and visited < MAX_ENTRIES:
        if time.monotonic() >= deadline:
            raise TimeoutError("command timed out")
        path, depth = pending.pop()
        visited += 1
        if path.is_symlink() or PRIVATE_PARTS.intersection(path.parts):
            continue
        path = _path(str(path), cwd)
        if path.is_dir():
            if depth < MAX_DEPTH:
                with os.scandir(path) as entries:
                    children = []
                    for entry in entries:
                        children.append((Path(entry.path), depth + 1))
                        if len(children) + len(pending) + visited >= MAX_ENTRIES:
                            break
                pending.extend(reversed(sorted(children)))
        elif path.is_file() and path.stat().st_size <= MAX_GREP_FILE:
            files.append(path)
    return files


def _execute(operation: Operation, cwd: Path, output: Output) -> int:
    deadline = time.monotonic() + LOCAL_TIMEOUT
    if operation.name == "pwd":
        output.add((str(cwd) + "\n").encode())
        return 0
    if operation.name == "cat":
        for path in operation.paths:
            if time.monotonic() >= deadline:
                raise TimeoutError("command timed out")
            with _open_regular(_path(str(path), cwd)) as stream:
                output.add(stream.read(MAX_STDOUT - len(output.stdout) + 1))
        return 0
    if operation.name == "ls":
        remaining = MAX_ENTRIES
        for path in operation.paths:
            if time.monotonic() >= deadline:
                raise TimeoutError("command timed out")
            path = _path(str(path), cwd)
            if not path.exists():
                raise FileNotFoundError(f"workspace path does not exist: {path.name}")
            if not path.is_dir() or "-d" in operation.flags:
                names = [path.name]
            else:
                with os.scandir(path) as entries:
                    names = []
                    for entry in entries:
                        remaining -= 1
                        if not entry.name.startswith(".") or "-a" in operation.flags or "-A" in operation.flags:
                            names.append(entry.name)  # Names only, even with cosmetic -l/-h flags.
                        if remaining == 0:
                            break
                output.add("".join(name + "\n" for name in sorted(names)).encode(errors="replace"))
                if not remaining:
                    break
                continue
            output.add((names[0] + "\n").encode(errors="replace"))
            remaining -= 1
            if not remaining:
                break
        return 0
    if operation.name == "grep":
        files = _grep_files(operation.paths, cwd, deadline) if operation.flags else operation.paths
        if not files:
            return 1
        for path in files:
            path = _path(str(path), cwd)
            with _open_regular(path) as stream:
                if os.fstat(stream.fileno()).st_size > MAX_GREP_FILE:
                    raise ValueError("grep input exceeds 1 MiB")
        return _run_process(operation.argv + list(map(str, files)), cwd, output, timeout=max(0, deadline - time.monotonic()))
    if operation.name == "sapper":
        return _run_process(operation.argv, cwd, output, timeout=SAPPER_TIMEOUT, sapper=True)
    return _run_process(operation.argv, cwd, output)


def run_local(tokens: list[str], cwd: Path) -> int:
    """The public local entrypoint uses the same validation as the hook."""
    return execute_main([shlex.join(tokens)], cwd=cwd)


def execute_main(argv: list[str], *, cwd: Path | None = None) -> int:
    output, code = Output(), 2
    try:
        root = _cwd(Path.cwd() if cwd is None else cwd)
        if not isinstance(argv, list) or not argv or any(not isinstance(arg, str) for arg in argv):
            raise ValueError("expected one command string or sapper plus typed arguments")
        if argv[0] == "sapper":
            _text(shlex.join(argv))
            if len(argv) > 128:
                raise ValueError("too many Sapper arguments")
            operations = [Operation("sapper", [sys.executable, str(SAPPER_SCRIPT), *_sapper(argv[1:], root)])]
        elif len(argv) == 1:
            operations = _plan(argv[0], root, nested=True)
        else:
            raise ValueError("only the typed Sapper entrypoint accepts multiple arguments")
        # Validate the entire chain before doing any work; never fall back to a shell.
        for operation in operations:
            code = _execute(operation, root, output)
            if code:
                break
    except (ValueError, TypeError, RuntimeError) as exc:
        output.diagnostic(str(exc))
        code = 2
    except TimeoutError as exc:
        output.diagnostic(str(exc))
        code = 124
    except (OSError, OutputLimit) as exc:
        output.diagnostic(str(exc))
        code = 1
    output.flush()
    return code


def policy_main() -> int:
    try:
        raw = sys.stdin.read(128 * 1024 + 1)
        if len(raw) > 128 * 1024:
            raise ValueError("hook payload is too large")
        payload = json.loads(raw)
    except (ValueError, OSError):
        payload = None
    print(json.dumps(hook(payload)))
    return 0


def main() -> int:
    args = sys.argv[1:]
    if args == ["pretooluse"]:
        return policy_main()
    if args[:1] == ["exec"]:
        return execute_main(args[1:])
    decision = StealthPolicy().check(args[0] if len(args) == 1 else "", Path.cwd())
    print(json.dumps({"allowed": decision.allowed, "reason": decision.reason}))
    return 0 if decision.allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
