#!/usr/bin/env python3
"""Windows/WinRM adapter with explicitly bounded support claims.

The plan permits Linux to be the first executable reference platform.  This
module provides the Windows-side contract: a real WinRM client over HTTPS with
a pinned CA, explicit credentials, and the same operation/evidence semantics
as the Linux adapter.  It is deliberately **not** activated as release-ready
until a real authorized Windows endpoint has been exercised; ``capability()``
reports ``unverified`` until that gate is explicitly satisfied.

The adapter never disables certificate verification and never accepts a
model-supplied endpoint outside the stored resource/grant.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Mapping

from runtime_adapters import AdapterDenied, AdapterFailure, AdapterResult
from runtime_policy import Destination, authorize_request
from runtime_schemas import Operation, OperationRequest
from runtime_state import RuntimeState

WINRM_DEFAULT_PORT = 5986


class WinRMError(RuntimeError):
    pass


class WinRMAuthenticationError(WinRMError):
    pass


def capability(*, verified: bool = False,
               endpoint: str | None = None,
               evidence: str | None = None) -> dict:
    """Explicit platform capability state for release matrices.

    ``verified`` must be backed by an actual Windows endpoint.  Anything else
    remains ``unverified`` and cannot be called release-ready.
    """
    if verified:
        if not endpoint or not evidence:
            raise WinRMError(
                "verified Windows capability requires endpoint and evidence")
        return {"platform": "windows", "adapter": "winrm",
                "status": "working", "endpoint": endpoint,
                "evidence": evidence,
                "operations": ["exec", "transfer"],
                "transport": "https",
                "certificate_verification": "required"}
    return {"platform": "windows", "adapter": "winrm",
            "status": "unverified",
            "reason": "no real authorized Windows endpoint has been tested",
            "operations": [],
            "transport": "https",
            "certificate_verification": "required"}


def windows_ssh_capability(*, verified: bool = False,
                           endpoint: str | None = None,
                           evidence: str | None = None) -> dict:
    """Windows reached over the host's own OpenSSH, not WinRM.

    This is a separate claim from :func:`capability`: it states what a real
    Windows endpoint proved and keeps what it did not prove explicit.
    """
    base = {"platform": "windows", "adapter": "native_ssh",
            "transport": "ssh", "host_key_pinning": "required",
            "operations": ["exec"]}
    if not verified:
        return {**base, "status": "unverified",
                "reason": "no real authorized Windows SSH endpoint has been tested"}
    if not endpoint or not evidence:
        raise WinRMError(
            "verified Windows capability requires endpoint and evidence")
    return {**base, "status": "working", "endpoint": endpoint,
            "evidence": evidence,
            "verified": ["native Windows agent", "durable exec with real stdout",
                         "installation identity across process restart",
                         "durable pause", "exact uninstall"],
            "unclaimed": ["Windows service reboot persistence",
                          "WinRM transport", "sensor/EDR observation"]}


@dataclass(frozen=True)
class WinRMCredential:
    username: str
    password: str

    def basic_header(self) -> str:
        token = base64.b64encode(
            f"{self.username}:{self.password}".encode()).decode()
        return f"Basic {token}"


class WinRMAdapter:
    """One explicit HTTPS WinRM endpoint, pinned to a stored resource."""

    def __init__(self, state: RuntimeState, *,
                 credential: WinRMCredential | None = None,
                 ca_file: str | None = None,
                 server_hostname: str | None = None,
                 timeout: float = 30.0):
        self.state = state
        self.credential = credential
        self.ca_file = ca_file
        self.server_hostname = server_hostname
        self.timeout = timeout

    def _destination(self, request: OperationRequest) -> Destination:
        return authorize_request(
            self.state, request, self.state.load_grant(request.grant_id))

    def _context(self) -> ssl.SSLContext:
        if not self.ca_file:
            raise WinRMError("WinRM requires an explicit trusted CA file")
        context = ssl.create_default_context(cafile=self.ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def _envelope(self, request: OperationRequest,
                  destination: Destination) -> bytes:
        arguments = request.arguments
        command = arguments.get("command")
        if not isinstance(command, (list, tuple)) or not command:
            raise WinRMError("Windows exec requires an explicit command vector")
        script = " ".join(str(part) for part in command)
        body = f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
           xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"
           xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <wsman:ResourceURI s:mustUnderstand="true">winrm/cmd</wsman:ResourceURI>
    <wsman:OperationTimeout>PT{int(request.timeout_seconds)}S</wsman:OperationTimeout>
  </s:Header>
  <s:Body>
    <CommandLine>
      <Command>{_xml_escape(str(command[0]))}</Command>
      {''.join(f'<Arguments>{_xml_escape(str(part))}</Arguments>' for part in command[1:])}
    </CommandLine>
    <WorkDir>{_xml_escape(str(arguments.get("cwd", "C:\\")))}</WorkDir>
    <Operation>{_xml_escape(script)}</Operation>
  </s:Body>
</s:Envelope>"""
        return body.encode("utf-8")

    def execute(self, request: OperationRequest) -> AdapterResult:
        if request.operation is not Operation.SSH_EXEC:
            raise WinRMError("WinRM adapter only supports exec semantics")
        if not self.credential:
            raise WinRMError("explicit WinRM credentials required")
        destination = self._destination(request)
        body = self._envelope(request, destination)
        headers = {
            "Host": destination.host,
            "Authorization": self.credential.basic_header(),
            "Content-Type": "application/soap+xml;charset=UTF-8",
            "Content-Length": str(len(body)),
            "User-Agent": "SapperCore/1.0 (authorized-operation)",
        }
        host = destination.primary
        conn = http.client.HTTPSConnection(
            host, destination.port, timeout=self.timeout,
            context=self._context())
        started = time.monotonic()
        try:
            conn.request("POST", "/wsman", body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise AdapterFailure("WinRM response exceeds 1 MiB bound")
            elapsed = int((time.monotonic() - started) * 1000)
            text = raw.decode("utf-8", "replace")
            return AdapterResult(
                operation="ssh.exec", target=destination.authority,
                status=response.status, body=text,
                headers={k.lower(): v for k, v in response.getheaders()},
                elapsed_ms=elapsed, attempts=1,
                request_bytes=len(body), response_bytes=len(raw),
                truncated=False, redirect=None, redirect_url=None,
                budget_class="remote_jobs",
                error=None if response.status < 400 else f"WinRM HTTP {response.status}",
            )
        except (OSError, http.client.HTTPException) as exc:
            raise AdapterFailure(
                f"WinRM operation failed ({type(exc).__name__}); "
                f"no automatic retry") from exc
        finally:
            conn.close()

    def transfer(self, request: OperationRequest) -> AdapterResult:
        if request.operation is not Operation.SSH_TRANSFER:
            raise WinRMError("WinRM adapter only supports transfer semantics")
        # WinRM file transfer is intentionally not claimed as a native
        # primitive; it is a bounded base64 command operation with a digest.
        arguments = request.arguments
        direction = arguments.get("direction")
        if direction not in ("upload", "download"):
            raise WinRMError("WinRM transfer direction must be upload/download")
        raise WinRMError(
            "WinRM transfer is unverified until a real Windows endpoint "
            "has confirmed the command and digest round trip")


def _xml_escape(value: str) -> str:
    return (value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


__all__ = [
    "WINRM_DEFAULT_PORT", "WinRMAuthenticationError", "WinRMAdapter",
    "WinRMCredential", "WinRMError", "capability", "windows_ssh_capability",
]
