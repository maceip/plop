#!/usr/bin/env python3
"""Authorized Linux systemd installation, reconciliation, and recovery.

The operator supplies one exact, declarative install spec: systemd unit name,
install root, service account, transport profiles, and per-installation
credential.  This module copies only reviewed runtime artifacts into an
operator-owned root, writes one ordinary systemd unit, and records exact
ownership hashes.  It never searches for hosts, downloads executables, or
treats a successful service start as proof of durable access.

Local Linux installation is the executable reference path.  Remote installation
over an already authenticated out-of-band bootstrap channel is a separate
operator action and must provide the payload and helper paths explicitly.
"""
from __future__ import annotations

import hashlib
import grp
import json
import os
import pwd
import re
import shutil
import subprocess
import time
import zipfile
from pathlib import Path, PurePosixPath

from runtime_channel import C2Error
from runtime_requests import RequestRefusal, load_registration

UNIT_NAME = re.compile(r"[a-z0-9][a-z0-9_.@-]{0,62}\.service\Z")
ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,30}\Z")
INSTALL_ROOT = re.compile(r"/(?:var/lib|opt|usr/local/lib)/[A-Za-z0-9_.@/-]{1,160}\Z")
ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\Z")
TEXT = re.compile(r"[^\x00-\x1f\x7f]+")
AGENT_FILES = (
    "runtime_agent.py", "runtime_agent_server.py", "runtime_channel.py",
    "runtime_jobs.py", "runtime_requests.py", "runtime_ssh.py",
    "runtime_state.py", "runtime_schemas.py", "runtime_transports.py",
    "runtime_install.py", "runtime_recovery.py",
)
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
SERVICE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class InstallError(C2Error):
    pass


def _text(value, label, limit=256):
    if (not isinstance(value, str) or not value or len(value) > limit
            or not TEXT.fullmatch(value) or value.strip() != value):
        raise InstallError(f"{label} must be bounded single-line text")
    return value


def _integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise InstallError(f"{label} must be in [{low}, {high}]")
    return value


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _artifact(path):
    path = Path(path)
    info = path.stat()
    return {
        "path": str(path), "sha256": _sha256(path.read_bytes()),
        "bytes": info.st_size, "mode": format(info.st_mode & 0o777, "04o"),
        "uid": info.st_uid, "gid": info.st_gid,
    }


def _atomic_write(path, data, mode=0o644, *, uid=-1, gid=-1):
    path = Path(path)
    temporary = path.parent / f".{path.name}.{os.urandom(8).hex()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        if uid >= 0 or gid >= 0:
            os.chown(temporary, uid, gid)
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def _read_json(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise InstallError(f"protected JSON must be a regular file: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise InstallError(f"cannot read protected JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise InstallError(f"protected JSON must be an object: {path}")
    return value


def _registration(path):
    try:
        return load_registration(path)
    except RequestRefusal as exc:
        raise InstallError(str(exc)) from exc


def _substitute(value, root):
    if isinstance(value, str):
        return value.replace("{install_root}", str(root))
    if isinstance(value, list):
        return [_substitute(item, root) for item in value]
    if isinstance(value, dict):
        return {key: _substitute(item, root) for key, item in value.items()}
    return value


def _create_service_account(spec):
    """Create only the declared system account, never a login-capable shell."""
    user = spec["service_user"]
    group = spec.get("service_group", user)
    try:
        grp.getgrnam(group)
    except KeyError:
        subprocess.run(["groupadd", "--system", group], check=True, timeout=30)
    try:
        pwd.getpwnam(user)
    except KeyError:
        subprocess.run(
            ["useradd", "--system", "--gid", group, "--no-create-home",
             "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", user],
            check=True, timeout=30)


def _account(spec):
    user = spec["service_user"]
    group = spec.get("service_group", user)
    try:
        user_info = pwd.getpwnam(user)
    except KeyError as exc:
        raise InstallError(f"service_user does not exist: {user}") from exc
    try:
        group_info = grp.getgrnam(group)
    except KeyError as exc:
        raise InstallError(f"service_group does not exist: {group}") from exc
    return user_info, group_info


def validate_install_spec(spec):
    """Validate the complete operator declaration before any local effect."""
    if not isinstance(spec, dict):
        raise InstallError("install spec must be an object")
    required = {
        "installation_id", "generation", "unit_name", "install_root",
        "service_user", "profiles", "transport_order", "auto_failover",
        "timeout", "request_policy", "python", "module_root", "credential",
    }
    optional = {
        "service_group", "routes", "interval_seconds", "pause_seconds",
        "retry_window_seconds", "retry_cap", "description", "credential_ref",
        "grant_id", "engagement_id", "persistence_level", "assets",
        "wheelhouse", "manifest", "create_service_user", "discovery",
        "relay_gateway", "relay_clients", "relay_client",
    }
    unknown = set(spec) - required - optional
    missing = required - set(spec)
    if missing or unknown:
        raise InstallError(
            f"install spec fields invalid: missing={sorted(missing)} "
            f"unknown={sorted(unknown)}")
    if not re.fullmatch(r"inst_[a-z0-9]{8,40}", spec["installation_id"]):
        raise InstallError("installation identity must be an exact inst_ identifier")
    _integer(spec["generation"], 1, 2**31 - 1, "generation")
    if not isinstance(spec["credential"], str) or len(spec["credential"]) < 43:
        raise InstallError("credential must be protected per-installation material")
    unit = spec["unit_name"]
    if not isinstance(unit, str) or not UNIT_NAME.fullmatch(unit):
        raise InstallError("unit_name must be one literal systemd .service name")
    root = spec["install_root"]
    if (not isinstance(root, str) or not INSTALL_ROOT.fullmatch(root)
            or "//" in root or "/../" in root or root.endswith("/")
            or any(part in ("", ".", "..") for part in PurePosixPath(root).parts)):
        raise InstallError(
            "install_root must be an absolute canonical operator-owned directory")
    if not isinstance(spec["service_user"], str) or not ACCOUNT.fullmatch(spec["service_user"]):
        raise InstallError("service_user must be one explicit local account")
    if "service_group" in spec and (
            not isinstance(spec["service_group"], str)
            or not ACCOUNT.fullmatch(spec["service_group"])):
        raise InstallError("service_group must be one explicit local group")
    python = spec["python"]
    if (not isinstance(python, str) or not python.startswith("/")
            or not Path(python).is_file()
            or not os.access(python, os.X_OK)):
        raise InstallError("python must be an explicit installed interpreter")
    modules = spec["module_root"]
    if (not isinstance(modules, str) or not Path(modules).is_absolute()
            or not Path(modules).is_dir()):
        raise InstallError("module_root must be an existing absolute directory")
    for name in AGENT_FILES:
        artifact = Path(modules) / name
        if not artifact.is_file() or artifact.is_symlink():
            raise InstallError(
                f"reviewed runtime module is missing or not regular: {artifact}")
    if type(spec["auto_failover"]) is not bool:
        raise InstallError("auto_failover must be boolean")
    if not isinstance(spec["profiles"], dict) or not spec["profiles"]:
        raise InstallError("at least one authorized transport profile is required")
    if not isinstance(spec["transport_order"], list) or not spec["transport_order"]:
        raise InstallError("transport_order must list at least one profile")
    if spec["request_policy"] not in ("direct_only", "relay_allowed"):
        raise InstallError("request policy must be direct_only or relay_allowed")
    _integer(spec["timeout"], 1, 3600, "timeout")
    for key in ("interval_seconds", "pause_seconds"):
        if key in spec:
            _integer(spec[key], 0, 7 * 86400, key)
    if "retry_window_seconds" in spec:
        _integer(spec["retry_window_seconds"], 1, 7 * 86400,
                "retry_window_seconds")
    if "retry_cap" in spec:
        _integer(spec["retry_cap"], 1, 1024, "retry_cap")
    if "description" in spec:
        _text(spec["description"], "description", 200)
    if "create_service_user" in spec and type(spec["create_service_user"]) is not bool:
        raise InstallError("create_service_user must be boolean")
    if spec.get("persistence_level", "reboot_persistent") not in (
            "memory_only", "process_recovery", "reboot_persistent",
            "recoverable_after_supported_faults"):
        raise InstallError("unknown persistence level")
    if "assets" in spec:
        if not isinstance(spec["assets"], list) or len(spec["assets"]) > 32:
            raise InstallError("assets must be a bounded list")
        names = set()
        for asset in spec["assets"]:
            if not isinstance(asset, dict) or set(asset) != {"source", "name"}:
                raise InstallError("each asset needs exactly source and name")
            source = asset["source"]
            if (not isinstance(source, str) or not source.startswith("/")
                    or not Path(source).is_file() or Path(source).is_symlink()):
                raise InstallError(f"asset source must be an absolute regular file: {source}")
            if Path(source).stat().st_size > MAX_ARTIFACT_BYTES:
                raise InstallError(f"asset exceeds byte bound: {source}")
            if not isinstance(asset["name"], str) or not ASSET_NAME.fullmatch(asset["name"]):
                raise InstallError("asset name must be one safe path component")
            if asset["name"] in names:
                raise InstallError(f"duplicate asset name: {asset['name']}")
            names.add(asset["name"])
    if "wheelhouse" in spec:
        wheelhouse = spec["wheelhouse"]
        if (not isinstance(wheelhouse, str)
                or not Path(wheelhouse).is_absolute()
                or not Path(wheelhouse).is_dir()):
            raise InstallError("wheelhouse must be an existing absolute directory")
        wheels = sorted(Path(wheelhouse).glob("*.whl"))
        if not wheels:
            raise InstallError("wheelhouse contains no wheels")
        for wheel in wheels:
            if wheel.is_symlink() or not wheel.is_file():
                raise InstallError(f"wheel must be a regular file: {wheel}")
            if wheel.stat().st_size > 64 * 1024 * 1024:
                raise InstallError(f"wheel exceeds byte bound: {wheel}")
    return spec


def render_unit(spec):
    """Render one deterministic system service with no shell or hidden options."""
    validate_install_spec(spec)
    root = spec["install_root"]
    user = spec["service_user"]
    group = spec.get("service_group", user)
    description = spec.get(
        "description", f"Sapper authorized outpost {spec['installation_id']}")
    pythonpath = (f"Environment=PYTHONPATH={root}/vendor\n"
                  if "wheelhouse" in spec else "")
    return f"""[Unit]
Description={description}
Documentation=file://{root}/install-manifest.json
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec={_integer(spec.get('retry_window_seconds', 3600), 1, 7 * 86400, 'retry_window_seconds')}
StartLimitBurst={_integer(spec.get('retry_cap', 8), 1, 1024, 'retry_cap')}

[Service]
Type=simple
User={user}
Group={group}
WorkingDirectory={root}
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONNOUSERSITE=1
Environment=PATH={SERVICE_PATH}
{pythonpath}ExecStart={spec['python']} {root}/runtime_agent.py --config {root}/registration.json --daemon
Restart=on-failure
# Service supervision and C2 transport pacing are different concerns.  The
# former should recover promptly; the latter is enforced by the durable
# retry window in the outpost ledger.
RestartSec=2
TimeoutStartSec={spec['timeout']}
TimeoutStopSec=15
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths={root}
ReadWritePaths={root}/state
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
"""


def _registration_data(spec):
    root = spec["install_root"]
    return {
        "installation_id": spec["installation_id"],
        "generation": spec["generation"],
        "credential": spec["credential"],
        "workspace_root": f"{root}/state",
        "profiles": _substitute(spec["profiles"], root),
        "transport_order": spec["transport_order"],
        "auto_failover": spec["auto_failover"],
        "platform": "linux",
        "timeout": spec["timeout"],
        "request_policy": spec["request_policy"],
        "routes": _substitute(spec.get("routes", {}), root),
        "interval_seconds": spec.get("interval_seconds", 0),
        "pause_seconds": spec.get("pause_seconds", 0),
        "retry_window_seconds": spec.get("retry_window_seconds", 3600),
        "retry_cap": spec.get("retry_cap", 8),
        "discovery": spec.get("discovery", {}),
        "relay_gateway": _substitute(spec.get("relay_gateway"), root),
        "relay_clients": _substitute(spec.get("relay_clients", {}), root),
        "relay_client": _substitute(spec.get("relay_client"), root),
    }


def _extract_wheels(wheelhouse, destination):
    """Extract only regular wheel members; never follow archive symlinks."""
    destination.mkdir(parents=True, exist_ok=True)
    extracted = []
    for wheel in sorted(Path(wheelhouse).glob("*.whl")):
        with zipfile.ZipFile(wheel) as archive:
            for member in archive.infolist():
                name = member.filename
                path = PurePosixPath(name)
                if path.is_absolute() or ".." in path.parts or "\\" in name:
                    raise InstallError(f"unsafe wheel member {name!r} in {wheel}")
                if member.is_dir():
                    continue
                mode = (member.external_attr >> 16) & 0o777
                target = destination / Path(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, open(target, "wb") as output:
                    shutil.copyfileobj(source, output)
                os.chmod(target, mode or 0o644)
                extracted.append(str(target))
    return extracted


def _unit_path(spec):
    return Path("/etc/systemd/system") / spec["unit_name"]


def _verify_owned_unit(path, manifest):
    if not path.is_file() or path.is_symlink():
        raise InstallError(f"installed unit missing or replaced by non-regular file: {path}")
    if _sha256(path.read_bytes()) != manifest["unit_sha256"]:
        raise InstallError(f"installed unit changed from operator-owned content: {path}")


def _service_state(unit):
    active = subprocess.run(
        ["systemctl", "is-active", unit], text=True, capture_output=True,
        timeout=30)
    enabled = subprocess.run(
        ["systemctl", "is-enabled", unit], text=True, capture_output=True,
        timeout=30)
    return {"active": active.stdout.strip(), "enabled": enabled.stdout.strip()}


def _install_record(spec, artifacts, unit_text, registration, wheels):
    return {
        "protocol": "sapper-install/1",
        "installation_id": spec["installation_id"],
        "generation": spec["generation"],
        "platform": "linux",
        "adapter": "linux-systemd",
        "persistence_level": spec.get(
            "persistence_level", "reboot_persistent"),
        "unit_name": spec["unit_name"],
        "install_root": spec["install_root"],
        "service_user": spec["service_user"],
        "service_group": spec.get("service_group", spec["service_user"]),
        "description": spec.get(
            "description", f"Sapper authorized outpost {spec['installation_id']}"),
        "python": spec["python"],
        "profiles": list(spec["transport_order"]),
        "auto_failover": spec["auto_failover"],
        "request_policy": spec["request_policy"],
        "artifacts": artifacts,
        "wheels": wheels,
        "unit_sha256": _sha256(unit_text.encode()),
        "registration_sha256": _sha256(registration),
        "state": "active",
    }


def _manifest(root):
    return _read_json(Path(root) / "install-manifest.json")


def install_local(spec, *, dry_run=False):
    """Install exactly the declared Linux service from local protected artifacts.

    Re-running with the same declaration reconciles the existing installation.
    A non-empty root without our manifest, or a foreign unit, fails rather
    than being claimed.
    """
    validate_install_spec(spec)
    root = Path(spec["install_root"])
    unit = _unit_path(spec)
    unit_text = render_unit(spec)
    if dry_run:
        return {
            "status": "planned",
            "unit": str(unit),
            "unit_content": unit_text,
            "install_root": str(root),
            "registration": {
                **{k: v for k, v in _registration_data(spec).items()
                   if k != "credential"},
                "credential": "redacted",
            },
            "artifacts": [str(root / name) for name in AGENT_FILES],
        }
    if os.geteuid() != 0:
        raise InstallError("local installation requires explicit root/system authorization")
    if root.exists() and not root.is_dir():
        raise InstallError("install_root exists and is not a directory")
    if unit.exists() and (unit.is_symlink() or not unit.is_file()):
        raise InstallError("unit target exists and is not a regular file")
    existing = None
    if (root / "install-manifest.json").is_file():
        existing = _manifest(root)
        if (existing.get("installation_id") != spec["installation_id"]
                or existing.get("unit_name") != spec["unit_name"]):
            raise InstallError("install_root is owned by another installation")
    elif root.exists() and any(root.iterdir()):
        raise InstallError(
            "install_root is non-empty without an owned manifest; refusing to claim it")
    elif unit.exists():
        raise InstallError("systemd unit already exists without an owned manifest")

    if spec.get("create_service_user"):
        _create_service_account(spec)
    user_info, group_info = _account(spec)
    root.mkdir(parents=True, exist_ok=True, mode=0o755)
    os.chmod(root, 0o755)
    for directory in (root / "state", root / "credentials", root / "vendor"):
        directory.mkdir(exist_ok=True)
    os.chown(root / "state", user_info.pw_uid, group_info.gr_gid)
    os.chmod(root / "state", 0o700)

    artifacts = []
    for name in AGENT_FILES:
        source = Path(spec["module_root"]) / name
        destination = root / name
        _atomic_write(destination, source.read_bytes(), 0o644)
        artifacts.append(_artifact(destination))
    for asset in spec.get("assets", []):
        destination = root / "credentials" / asset["name"]
        _atomic_write(destination, Path(asset["source"]).read_bytes(), 0o640,
                      uid=user_info.pw_uid, gid=group_info.gr_gid)
        artifacts.append(_artifact(destination))
    wheels = []
    if "wheelhouse" in spec:
        if existing is not None:
            # Reconcile only files the prior manifest owned.  Foreign files in
            # the operator-owned root are not silently adopted or erased.
            for artifact in existing.get("artifacts", []):
                path = Path(artifact.get("path", ""))
                try:
                    path.relative_to(root / "vendor")
                except ValueError:
                    continue
                if (path.is_file() and not path.is_symlink()
                        and artifact.get("sha256")
                        == _sha256(path.read_bytes())):
                    path.unlink()
            for directory in sorted((root / "vendor").rglob("*"), reverse=True):
                if directory.is_dir():
                    try:
                        directory.rmdir()
                    except OSError:
                        pass
        extracted = _extract_wheels(spec["wheelhouse"], root / "vendor")
        artifacts.extend(_artifact(Path(path)) for path in extracted)
        for wheel in sorted(Path(spec["wheelhouse"]).glob("*.whl")):
            wheels.append({"source": str(wheel), "sha256": _sha256(wheel.read_bytes())})
    for directory in (root / "credentials", root / "vendor"):
        for path in directory.rglob("*"):
            if path.is_file():
                os.chmod(path, os.stat(path).st_mode & 0o777)

    registration_bytes = _json_bytes(_registration_data(spec))
    _atomic_write(root / "registration.json", registration_bytes, 0o640,
                  uid=user_info.pw_uid, gid=group_info.gr_gid)
    artifacts.append(_artifact(root / "registration.json"))
    manifest = _install_record(
        spec, artifacts, unit_text, registration_bytes, wheels)
    manifest_bytes = _json_bytes(manifest)
    _atomic_write(root / "install-manifest.json", manifest_bytes, 0o644)
    _atomic_write(unit, unit_text.encode(), 0o644)
    _verify_owned_unit(unit, manifest)

    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30)
    subprocess.run(["systemctl", "enable", spec["unit_name"]], check=True,
                   timeout=30, capture_output=True)
    subprocess.run(["systemctl", "restart", spec["unit_name"]], check=True,
                   timeout=max(30, spec["timeout"]))
    deadline = time.monotonic() + max(30, spec["timeout"])
    state = _service_state(spec["unit_name"])
    while state["active"] != "active" and time.monotonic() < deadline:
        if state["active"] == "failed":
            break
        time.sleep(0.5)
        state = _service_state(spec["unit_name"])
    if state["active"] != "active":
        raise InstallError(f"installed service did not become active: {state}")
    if state["enabled"] not in ("enabled", "enabled-runtime", "linked",
                                "linked-runtime", "alias"):
        raise InstallError(
            f"installed service is not enabled for declared recovery: {state}")
    return {
        "status": "installed" if existing is None else "reconciled",
        "installation_id": spec["installation_id"],
        "generation": spec["generation"],
        "unit": str(unit),
        "unit_name": spec["unit_name"],
        "unit_sha256": manifest["unit_sha256"],
        "install_root": str(root),
        "service": state,
        "artifacts": artifacts,
        "manifest_sha256": _sha256(manifest_bytes),
        "persistent": spec.get("persistence_level") != "memory_only",
    }


def reconcile_local(install_root, *, expected_manifest=None, apply=False):
    """Read exact installed state, independently of the running service."""
    root = Path(install_root)
    manifest = _manifest(root)
    if manifest.get("protocol") != "sapper-install/1":
        raise InstallError("unsupported installation manifest")
    if expected_manifest is not None and manifest != expected_manifest:
        raise InstallError("installed manifest differs from operator-owned declaration")
    for artifact in manifest.get("artifacts", []):
        if not isinstance(artifact, dict) or "path" not in artifact:
            raise InstallError("malformed artifact entry")
        path = Path(artifact["path"])
        if not path.is_file() or path.is_symlink():
            raise InstallError(f"artifact missing or replaced: {path}")
        if "sha256" in artifact and _sha256(path.read_bytes()) != artifact["sha256"]:
            raise InstallError(f"artifact content differs from owned manifest: {path}")
    unit = Path("/etc/systemd/system") / manifest["unit_name"]
    _verify_owned_unit(unit, manifest)
    if apply:
        subprocess.run(["systemctl", "enable", manifest["unit_name"]],
                       check=True, timeout=30, capture_output=True)
        subprocess.run(["systemctl", "restart", manifest["unit_name"]],
                       check=True, timeout=60)
    state = _service_state(manifest["unit_name"])
    registration = _registration(root / "registration.json")
    result = {
        "status": "reconciled",
        "installation_id": manifest["installation_id"],
        "generation": manifest["generation"],
        "artifacts": len(manifest.get("artifacts", [])),
        "unit": str(unit),
        "unit_name": manifest["unit_name"],
        "unit_sha256": manifest["unit_sha256"],
        "service": state,
        "registration": {
            "installation_id": registration.installation_id,
            "generation": registration.generation,
            "profiles": list(registration.transport_order),
            "auto_failover": registration.auto_failover,
            "workspace_root": str(registration.workspace_root),
        },
        "job_ledger": ("outpost.sqlite3"
                       if (root / "state" / "outpost.sqlite3").exists()
                       else "not_contacted"),
    }
    if state["active"] != "active":
        result["status"] = "degraded"
    result["desired_state"] = "active"
    result["observed_state"] = (
        "active" if state["active"] == "active" else "degraded")
    result["residual_required"] = result["status"] != "reconciled"
    return result


def uninstall_local(install_root, *, expected_manifest=None, preserve_state=False):
    """Remove only exact owned files and the declared unit."""
    root = Path(install_root)
    manifest = _manifest(root)
    if expected_manifest is not None and manifest != expected_manifest:
        raise InstallError("manifest differs from operator-owned declaration")
    unit = Path("/etc/systemd/system") / manifest["unit_name"]
    _verify_owned_unit(unit, manifest)
    subprocess.run(["systemctl", "disable", "--now", manifest["unit_name"]],
                   check=True, timeout=30, capture_output=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30)
    removed = []
    for artifact in manifest.get("artifacts", []):
        path = Path(artifact["path"])
        if not path.is_file() or path.is_symlink():
            raise InstallError(f"refusing to remove missing or replaced artifact: {path}")
        if "sha256" in artifact and _sha256(path.read_bytes()) != artifact["sha256"]:
            raise InstallError(f"refusing to remove changed artifact: {path}")
    for artifact in manifest.get("artifacts", []):
        path = Path(artifact["path"])
        path.unlink()
        removed.append(str(path))
    unit.unlink()
    (root / "install-manifest.json").unlink()
    removed.append(str(unit))
    if preserve_state:
        return {"status": "uninstalled", "removed": removed,
                "retained": str(root / "state")}
    # state/ contains runtime-owned durable ledger/applied config plus any
    # operator-requested transfer artifacts.  Remove all of it before the
    # operator-owned root directory itself, then remove only known empty
    # directories.  Report residual paths instead of claiming success.
    for directory in (root / "state", root / "credentials", root / "vendor"):
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise InstallError(f"refusing to remove non-directory: {directory}")
        shutil.rmtree(directory, ignore_errors=True)
    try:
        root.rmdir()
    except OSError:
        pass
    residual = sorted(str(path) for path in root.rglob("*")) if root.exists() else []
    return {"status": "uninstalled", "removed": removed,
            "install_root_retained": root.exists(), "residual": residual,
            "residual_required": bool(residual),
            "observed_state": "removed" if not residual else "residual_required"}


def install_spec_from_engagement(state, installation_id, **overrides):
    """Build a validated spec from stored installation policy and overrides."""
    policy = state.installation_policy(installation_id)
    spec = {
        "installation_id": installation_id,
        "generation": policy["generation"],
        "profiles": policy["profiles"],
        "transport_order": policy["transport_order"],
        "auto_failover": policy["auto_failover"],
        "timeout": 5,
        "request_policy": "direct_only",
        "unit_name": f"sapper-outpost-{installation_id[5:13]}.service",
        "install_root": f"/var/lib/sapper-outposts/{installation_id}",
        "service_user": "sapper-outpost",
        "create_service_user": True,
        "python": "/usr/bin/python3",
        "module_root": str(Path(__file__).resolve().parent),
        "description": f"Sapper authorized outpost {installation_id}",
        "persistence_level": "reboot_persistent",
        "credential": overrides.pop("credential", ""),
    }
    spec.update(overrides)
    return validate_install_spec(spec)


def add_arguments(parser):
    parser.add_argument("--install-spec", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--reconcile", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--preserve-state", action="store_true")


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(
        description="Declarative authorized Linux systemd outpost lifecycle")
    add_arguments(parser)
    args = parser.parse_args(argv)
    try:
        spec = validate_install_spec(
            json.loads(args.install_spec.read_text(encoding="utf-8")))
        if args.uninstall:
            result = uninstall_local(
                spec["install_root"],
                expected_manifest=spec.get("manifest"),
                preserve_state=args.preserve_state)
        elif args.reconcile:
            result = reconcile_local(
                spec["install_root"], expected_manifest=spec.get("manifest"),
                apply=args.apply)
        else:
            result = install_local(spec, dry_run=not args.apply)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, InstallError, RequestRefusal) as exc:
        raise SystemExit(f"runtime_install: {exc}")


if __name__ == "__main__":
    main()