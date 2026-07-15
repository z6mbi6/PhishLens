from __future__ import annotations

import hashlib
import socket
import time
from datetime import datetime, timezone

import pytest

from app.tls_probe import (
    TlsProbeTimeout,
    UnsafeTlsTarget,
    probe_tls,
    resolve_public_addresses,
    validate_tls_target,
)


def answers(*addresses: str) -> list[tuple[object, ...]]:
    return [(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443)) for address in addresses]


def test_rejects_non_https_ports_and_local_names() -> None:
    with pytest.raises(UnsafeTlsTarget, match="port 443"):
        validate_tls_target("example.com", 8443)
    for hostname in ("localhost", "service.local", "metadata.internal", "singlelabel"):
        with pytest.raises(UnsafeTlsTarget):
            validate_tls_target(hostname)


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.7", "169.254.169.254", "192.0.2.1", "::1", "fc00::1", "fe80::1"],
)
def test_rejects_literal_non_public_addresses(address: str) -> None:
    with pytest.raises(UnsafeTlsTarget, match="non-public"):
        resolve_public_addresses(address)


def test_rejects_entire_dns_answer_when_one_address_is_private() -> None:
    resolver = lambda *_: answers("93.184.216.34", "10.0.0.5")
    with pytest.raises(UnsafeTlsTarget, match="non-public"):
        resolve_public_addresses("example.com", resolver=resolver)


def test_resolution_timeout_is_bounded() -> None:
    def slow_resolver(*_: object) -> list[tuple[object, ...]]:
        time.sleep(0.2)
        return answers("93.184.216.34")

    started = time.monotonic()
    with pytest.raises(TlsProbeTimeout, match="DNS"):
        resolve_public_addresses("example.com", resolver=slow_resolver, timeout=0.02)
    assert time.monotonic() - started < 0.15


class FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *_: object) -> None:
        return None


class FakeTlsSocket(FakeSocket):
    certificate = {
        "issuer": ((('commonName', 'Example CA'),),),
        "subject": ((('commonName', 'example.com'),),),
        "notBefore": "Jan  1 00:00:00 2025 GMT",
        "notAfter": "Jan  1 00:00:00 2030 GMT",
    }

    def getpeercert(self, binary_form: bool = False):
        return b"certificate bytes" if binary_form else self.certificate

    def version(self) -> str:
        return "TLSv1.3"


class FakeContext:
    def __init__(self) -> None:
        self.server_hostname: str | None = None

    def wrap_socket(self, _sock: FakeSocket, *, server_hostname: str) -> FakeTlsSocket:
        self.server_hostname = server_hostname
        return FakeTlsSocket()


def test_probe_pins_validated_ip_and_keeps_hostname_for_sni() -> None:
    destinations: list[tuple[tuple[str, int], float]] = []
    context = FakeContext()

    def connector(destination: tuple[str, int], timeout: float) -> FakeSocket:
        destinations.append((destination, timeout))
        return FakeSocket()

    result = probe_tls(
        "example.com",
        resolver=lambda *_: answers("93.184.216.34"),
        connector=connector,
        context_factory=lambda: context,
    )

    assert destinations[0][0] == ("93.184.216.34", 443)
    assert context.server_hostname == "example.com"
    assert result.valid is True
    assert result.protocol == "TLSv1.3"
    assert result.fingerprint_sha256 == hashlib.sha256(b"certificate bytes").hexdigest()
    signal = result.as_certificate_signal(now=datetime(2029, 12, 30, tzinfo=timezone.utc))
    assert signal["days_until_expiry"] == 2
