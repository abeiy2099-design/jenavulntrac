"""SSRF guard: only let the server talk to public internet addresses."""

import ipaddress
import socket
from urllib.parse import urlsplit

DOMAIN_RE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-.")


class BlockedAddress(ValueError):
    pass


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve_public(host: str) -> list[str]:
    """Resolve host; raise BlockedAddress if ANY address is non-public (blocks split-horizon tricks)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise BlockedAddress(f"Cannot resolve {host}") from e
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise BlockedAddress(f"Cannot resolve {host}")
    for ip in ips:
        if not is_public_ip(ip):
            raise BlockedAddress(f"{host} resolves to a private or reserved address")
    return ips


def check_url(url: str, schemes: tuple[str, ...] = ("https",), allow_hosts: tuple[str, ...] = ()) -> str:
    """Validate a URL is http(s) to a public host. Returns the lowercase hostname."""
    parts = urlsplit(url)
    if parts.scheme not in schemes:
        raise BlockedAddress(f"Only {', '.join(schemes)} URLs are allowed")
    if parts.username or parts.password:
        raise BlockedAddress("URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").lower()
    if not host or not set(host) <= DOMAIN_RE_CHARS | set(":[]"):
        raise BlockedAddress("Invalid host")
    if allow_hosts and host not in allow_hosts:
        raise BlockedAddress(f"Host {host} is not allowed on this instance")
    try:
        ipaddress.ip_address(host.strip("[]"))
        if not is_public_ip(host.strip("[]")):
            raise BlockedAddress("Private or reserved IP addresses are not allowed")
    except ValueError as e:
        if isinstance(e, BlockedAddress):
            raise
    resolve_public(host)
    return host


def normalize_domain(value: str) -> str:
    d = value.strip().lower().rstrip(".")
    if d.startswith(("http://", "https://")):
        d = urlsplit(d).hostname or ""
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not set(d) <= DOMAIN_RE_CHARS or any(
        not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-") for lbl in labels
    ):
        raise ValueError("Enter a valid domain name like example.com")
    return d
