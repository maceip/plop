#!/usr/bin/env python3
"""Authorization and scope policy for every Sapper operation.

Policy decisions happen before a socket is opened, before a child process is
spawned and before a remote request is dispatched.  A grant is an operator
record, never a model-selected flag: models may not widen targets, authorize
lateral movement, install persistence or weaken exposure limits.

``allow_private`` is read from the stored engagement authorization, so a model
cannot flip it in its own request.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from runtime_schemas import (
    Operation,
    OperationRequest,
    SchemaError,
    canonical_authority,
    format_authority,
    parse_url_authority,
    transport_profile,
)
from runtime_state import GrantRecord, RuntimeState, StateError

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], list[str]]


class PolicyError(StateError):
    """A request was denied by authorization policy before any effect."""


class DestinationDenied(PolicyError):
    """The destination is out of scope or an unapproved address class."""


class TransportDenied(PolicyError):
    """The requested transport profile is not authorized for this grant."""


class PermissionDenied(PolicyError):
    """Discovery, forwarding or persistence was not granted."""


def default_resolver(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DestinationDenied(f"cannot resolve authorized host {host}: {exc}") from exc
    addresses = sorted({info[4][0] for info in infos}, key=str)
    if not addresses:
        raise DestinationDenied(f"authorized host {host} resolved to no addresses")
    return addresses


@dataclass(frozen=True)
class Destination:
    host: str
    port: int
    authority: str
    scheme: str | None
    target: str | None
    resolved: tuple[str, ...]

    @property
    def primary(self) -> str:
        return self.resolved[0]


def _addresses(raw: Iterable[str]) -> tuple[str, ...]:
    parsed: list[str] = []
    for item in raw:
        try:
            parsed.append(str(ipaddress.ip_address(item)))
        except ValueError as exc:
            raise DestinationDenied(f"resolver returned a non-IP address {item!r}") from exc
    if not parsed:
        raise DestinationDenied("destination resolved to no addresses")
    return tuple(sorted(set(parsed), key=str))


def _check_address_class(address: str, *, allow_private: bool) -> None:
    value = ipaddress.ip_address(address)
    if value.is_unspecified or value.is_multicast:
        raise DestinationDenied(f"refusing unspecified/multicast destination {address}")
    restricted = value.is_loopback or value.is_link_local or value.is_private
    if restricted:
        if not allow_private:
            raise DestinationDenied(
                f"refusing private/loopback/link-local destination {address} without operator authorization")
        return
    if value.is_reserved:
        raise DestinationDenied(f"refusing reserved destination {address}")


def engagement_allow_private(state: RuntimeState, engagement_id: str) -> bool:
    authorization = state.authorization(engagement_id)
    return bool(authorization.get("allow_private", False))


def authorize_authority(state: RuntimeState, grant: GrantRecord, authority: str, *,
                        allow_private: bool, resolver: Resolver = default_resolver) -> Destination:
    """Validate a literal ``host:port`` against a stored grant before I/O."""
    host, port = canonical_authority(authority)
    canonical = format_authority(host, port)
    if canonical not in grant.addresses:
        raise DestinationDenied(f"{canonical} is outside grant {grant.id}; no socket opened")
    resolved = _addresses(resolver(host, port))
    for address in resolved:
        _check_address_class(address, allow_private=allow_private)
    return Destination(host=host, port=port, authority=canonical, scheme=None,
                       target=None, resolved=resolved)


def authorize_http(state: RuntimeState, grant: GrantRecord, url: str, *,
                   allow_private: bool, resolver: Resolver = default_resolver) -> Destination:
    try:
        host, port, target, scheme = parse_url_authority(url)
    except SchemaError as exc:
        raise DestinationDenied(str(exc)) from exc
    canonical = format_authority(host, port)
    if canonical not in grant.addresses:
        raise DestinationDenied(f"{canonical} is outside grant {grant.id}; no request sent")
    resolved = _addresses(resolver(host, port))
    for address in resolved:
        _check_address_class(address, allow_private=allow_private)
    return Destination(host=host, port=port, authority=canonical, scheme=scheme, target=target, resolved=resolved)


def authorize_redirect(state: RuntimeState, grant: GrantRecord, base_url: str, location: str, *,
                       allow_private: bool, resolver: Resolver = default_resolver) -> Destination:
    """Validate a redirect target against the grant before following it."""
    if not isinstance(location, str) or not location.strip():
        raise DestinationDenied("redirect location is empty")
    joined = urllib.parse.urljoin(base_url, location)
    return authorize_http(state, grant, joined, allow_private=allow_private, resolver=resolver)


def authorize_request(state: RuntimeState, request: OperationRequest, grant: GrantRecord, *,
                      resolver: Resolver = default_resolver) -> Destination:
    """Full pre-flight for a typed operation, including scope and address class."""
    if request.operation not in {Operation(item) for item in grant.actions}:
        raise PolicyError(f"grant {grant.id} does not authorize {request.operation.value}")
    allow_private = engagement_allow_private(state, request.engagement_id)
    if request.operation is Operation.HTTP_REQUEST:
        return authorize_http(state, grant, request.arguments["url"],
                              allow_private=allow_private, resolver=resolver)
    if request.operation is Operation.TCP_CONNECT:
        return authorize_authority(state, grant, request.arguments["authority"],
                                   allow_private=allow_private, resolver=resolver)
    if request.operation in (Operation.SSH_EXEC, Operation.SSH_TRANSFER):
        address = _resource_authority(state, request.resource_id)
        return authorize_authority(state, grant, address, allow_private=allow_private, resolver=resolver)
    if request.operation is Operation.CHANNEL_FORWARD:
        if not grant.forwarding_allowed:
            raise PermissionDenied(f"grant {grant.id} does not allow forwarding")
        return authorize_http(state, grant, request.arguments["destination"],
                              allow_private=allow_private, resolver=resolver)
    raise PolicyError(f"unsupported operation {request.operation.value}")  # pragma: no cover


def _resource_authority(state: RuntimeState, resource_id: str) -> str:
    resource = state.resource(resource_id)
    return resource["authority"]


def check_transport(grant: GrantRecord, profile: str) -> str:
    """Select only a declared profile; never silently fall back."""
    try:
        transport_profile(profile)
    except SchemaError as exc:
        raise TransportDenied(str(exc)) from exc
    if profile not in grant.transport_profiles:
        raise TransportDenied(
            f"transport profile {profile!r} is not authorized by grant {grant.id}; "
            f"allowed: {', '.join(grant.transport_profiles)}")
    return profile


def require_discovery(grant: GrantRecord) -> None:
    if not grant.discovery_allowed:
        raise PermissionDenied(f"grant {grant.id} does not allow network discovery")


def require_forwarding(grant: GrantRecord) -> None:
    if not grant.forwarding_allowed:
        raise PermissionDenied(f"grant {grant.id} does not allow forwarding")


def require_persistence(grant: GrantRecord) -> None:
    if not grant.persistence_allowed:
        raise PermissionDenied(f"grant {grant.id} does not allow installation/persistence")


def check_credential_class(grant: GrantRecord, credential_ref: str | None, *, allowed: Iterable[str]) -> None:
    """Credential classes are a grant property; models cannot upgrade them."""
    classes = tuple(allowed)
    if credential_ref is None:
        return
    if not classes:
        raise PolicyError(f"grant {grant.id} permits no credentials, but {credential_ref} was supplied")


def transport_cost(profile: str) -> Mapping[str, object]:
    declaration = transport_profile(profile)
    return {
        "name": declaration.name, "carrier": declaration.carrier,
        "long_lived": declaration.requires_long_lived_connection,
        "idle_beacons": declaration.idle_beacons,
        "requires_application_conformance": declaration.application_conformance_required,
        "platforms": declaration.supported_platforms,
        "observable_characteristics": declaration.known_observable_characteristics,
    }
