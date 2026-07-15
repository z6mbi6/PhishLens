"""Optional, explicitly invoked TLS metadata probe with SSRF defenses.

This module is exposed only through the API's separate opt-in TLS route; passive
analysis never calls it. The probe resolves a host,
rejects the entire answer set if any address is non-public, and connects to a
validated IP (not the hostname) to prevent DNS rebinding between validation and
connection. Only TCP port 443 is accepted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol


class TlsProbeError(RuntimeError):
    """Base error for a failed TLS probe."""


class UnsafeTlsTarget(TlsProbeError, ValueError):
    """The target could reach a local, private, reserved, or malformed host."""


class TlsProbeTimeout(TlsProbeError, TimeoutError):
    """Name resolution or the TLS connection exceeded the caller's timeout."""


class SocketLike(Protocol):
    def __enter__(self) -> SocketLike: ...

    def __exit__(self, *args: object) -> object: ...


class TlsSocketLike(SocketLike, Protocol):
    def getpeercert(self, binary_form: bool = False) -> Any: ...

    def version(self) -> str | None: ...


class SslContextLike(Protocol):
    def wrap_socket(self, sock: SocketLike, *, server_hostname: str) -> TlsSocketLike: ...


Resolver = Callable[[str, int, int, int], Sequence[tuple[Any, ...]]]
Connector = Callable[[tuple[str, int], float], SocketLike]
ContextFactory = Callable[[], SslContextLike]


@dataclass(frozen=True, slots=True)
class TlsProbeResult:
    hostname: str
    resolved_ip: str
    port: int
    valid: bool
    hostname_matches: bool
    is_self_signed: bool | None
    issuer: str | None
    subject: str | None
    valid_from: datetime | None
    valid_to: datetime | None
    protocol: str | None
    fingerprint_sha256: str | None
    source: str = "PhishLens opt-in local TLS probe"

    def as_certificate_signal(self, *, now: datetime | None = None) -> dict[str, object]:
        """Return the subset accepted by PhishLens CertificateSignals."""

        current = now or datetime.now(timezone.utc)
        days_until_expiry: int | None = None
        if self.valid_to is not None:
            days_until_expiry = int((self.valid_to - current).total_seconds() // 86_400)
        return {
            "present": True,
            "valid": self.valid,
            "hostname_matches": self.hostname_matches,
            "self_signed": self.is_self_signed,
            "days_until_expiry": days_until_expiry,
            "issuer": self.issuer,
        }


_LOCAL_NAME_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".invalid", ".test")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def validate_tls_target(hostname: str, port: int = 443) -> str:
    """Normalize a bare hostname and enforce the probe's narrow destination policy."""

    if isinstance(port, bool) or not isinstance(port, int) or port != 443:
        raise UnsafeTlsTarget("TLS probing is restricted to TCP port 443")
    if not isinstance(hostname, str):
        raise UnsafeTlsTarget("hostname must be a string")
    candidate = hostname.strip().rstrip(".")
    if not candidate or len(candidate) > 253:
        raise UnsafeTlsTarget("hostname must contain 1 to 253 characters")
    if any(character in candidate for character in "/\\?#@") or "://" in candidate:
        raise UnsafeTlsTarget("provide a bare hostname without a scheme, port, path, or user information")
    if any(character.isspace() or ord(character) < 33 for character in candidate):
        raise UnsafeTlsTarget("hostname contains whitespace or control characters")

    # Literal addresses skip DNS but still pass through the public-address gate.
    literal_candidate = candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    try:
        address = ipaddress.ip_address(literal_candidate)
    except ValueError:
        address = None
    if address is not None:
        _require_public_address(address)
        return address.compressed

    try:
        normalized = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise UnsafeTlsTarget("hostname is not valid IDNA") from exc
    if normalized == "localhost" or normalized.endswith(_LOCAL_NAME_SUFFIXES):
        raise UnsafeTlsTarget("local and special-use hostnames cannot be probed")
    labels = normalized.split(".")
    if len(labels) < 2 or any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise UnsafeTlsTarget("hostname must be a valid fully qualified public name")
    return normalized


def _require_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    # is_global excludes loopback, link-local, private, multicast, unspecified,
    # documentation, and most other IANA special-purpose ranges.
    if not address.is_global:
        raise UnsafeTlsTarget(f"non-public address is not allowed: {address.compressed}")


def _default_resolver(hostname: str, port: int, socktype: int, protocol: int) -> Sequence[tuple[Any, ...]]:
    return socket.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socktype,
        proto=protocol,
    )


def _resolve_with_timeout(
    hostname: str,
    port: int,
    timeout: float,
    resolver: Resolver,
) -> Sequence[tuple[Any, ...]]:
    outcomes: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

    def run() -> None:
        try:
            outcomes.put((True, resolver(hostname, port, socket.SOCK_STREAM, socket.IPPROTO_TCP)))
        except BaseException as exc:  # preserve resolver exceptions for the caller
            outcomes.put((False, exc))

    worker = threading.Thread(target=run, name="phishlens-tls-dns", daemon=True)
    worker.start()
    try:
        succeeded, value = outcomes.get(timeout=timeout)
    except queue.Empty as exc:
        raise TlsProbeTimeout("DNS resolution timed out") from exc
    if not succeeded:
        if isinstance(value, BaseException):
            raise TlsProbeError(f"DNS resolution failed: {value}") from value
        raise TlsProbeError("DNS resolution failed")
    if not isinstance(value, Sequence):
        raise TlsProbeError("DNS resolver returned an invalid result")
    return value


def resolve_public_addresses(
    hostname: str,
    *,
    port: int = 443,
    timeout: float = 3.0,
    resolver: Resolver = _default_resolver,
) -> tuple[str, ...]:
    """Resolve once and reject the full response if any address is non-public."""

    normalized = validate_tls_target(hostname, port)
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if literal is not None:
        return (literal.compressed,)

    answers = _resolve_with_timeout(normalized, port, timeout, resolver)
    addresses: list[str] = []
    for answer in answers:
        try:
            raw_address = answer[4][0]
            if not isinstance(raw_address, str) or "%" in raw_address:
                raise ValueError("invalid or scoped address")
            address = ipaddress.ip_address(raw_address)
        except (IndexError, TypeError, ValueError) as exc:
            raise UnsafeTlsTarget("DNS returned a malformed address") from exc
        _require_public_address(address)
        if address.compressed not in addresses:
            addresses.append(address.compressed)
    if not addresses:
        raise TlsProbeError("DNS returned no addresses")
    return tuple(addresses)


def _default_connector(destination: tuple[str, int], timeout: float) -> SocketLike:
    return socket.create_connection(destination, timeout=timeout)


def _default_context_factory() -> SslContextLike:
    return ssl.create_default_context()


def _format_distinguished_name(value: object) -> str | None:
    if not isinstance(value, tuple):
        return None
    parts: list[str] = []
    for relative_name in value:
        if not isinstance(relative_name, tuple):
            continue
        for item in relative_name:
            if isinstance(item, tuple) and len(item) == 2:
                key, entry_value = item
                if isinstance(key, str) and isinstance(entry_value, str):
                    clean = " ".join(entry_value.split())
                    parts.append(f"{key}={clean[:200]}")
    return ", ".join(parts)[:500] or None


def _certificate_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)
    except (OverflowError, ValueError):
        return None


def _probe_validated_address(
    hostname: str,
    address: str,
    *,
    port: int,
    timeout: float,
    connector: Connector,
    context_factory: ContextFactory,
) -> TlsProbeResult:
    context = context_factory()
    # The socket destination is the already validated IP. server_hostname keeps
    # SNI and standard-library hostname verification bound to the requested name.
    with connector((address, port), timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            certificate = tls_socket.getpeercert()
            binary_certificate = tls_socket.getpeercert(binary_form=True)
            if not isinstance(certificate, dict):
                raise TlsProbeError("peer did not provide parsed certificate metadata")
            issuer = _format_distinguished_name(certificate.get("issuer"))
            subject = _format_distinguished_name(certificate.get("subject"))
            fingerprint = (
                hashlib.sha256(binary_certificate).hexdigest()
                if isinstance(binary_certificate, (bytes, bytearray)) and binary_certificate
                else None
            )
            return TlsProbeResult(
                hostname=hostname,
                resolved_ip=address,
                port=port,
                valid=True,
                hostname_matches=True,
                is_self_signed=issuer == subject if issuer and subject else None,
                issuer=issuer,
                subject=subject,
                valid_from=_certificate_time(certificate.get("notBefore")),
                valid_to=_certificate_time(certificate.get("notAfter")),
                protocol=tls_socket.version(),
                fingerprint_sha256=fingerprint,
            )


def probe_tls(
    hostname: str,
    *,
    port: int = 443,
    timeout: float = 3.0,
    resolver: Resolver = _default_resolver,
    connector: Connector = _default_connector,
    context_factory: ContextFactory = _default_context_factory,
) -> TlsProbeResult:
    """Perform an opt-in TLS handshake against a public host on port 443.

    Resolution and all connection attempts share one timeout budget. A normal
    verifying SSL context enforces certificate trust and hostname matching.
    """

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 10:
        raise ValueError("timeout must be greater than 0 and no more than 10 seconds")
    normalized = validate_tls_target(hostname, port)
    started = time.monotonic()
    addresses = resolve_public_addresses(
        normalized,
        port=port,
        timeout=float(timeout),
        resolver=resolver,
    )
    last_error: BaseException | None = None
    for address in addresses:
        remaining = float(timeout) - (time.monotonic() - started)
        if remaining <= 0:
            raise TlsProbeTimeout("TLS probe timed out") from last_error
        try:
            return _probe_validated_address(
                normalized,
                address,
                port=port,
                timeout=remaining,
                connector=connector,
                context_factory=context_factory,
            )
        except (TimeoutError, socket.timeout) as exc:
            last_error = exc
        except ssl.SSLCertVerificationError as exc:
            raise TlsProbeError(f"certificate verification failed: {exc.verify_message}") from exc
        except (OSError, ssl.SSLError, TlsProbeError) as exc:
            last_error = exc
    if isinstance(last_error, (TimeoutError, socket.timeout)):
        raise TlsProbeTimeout("TLS connection timed out") from last_error
    raise TlsProbeError(f"TLS connection failed: {last_error}") from last_error
