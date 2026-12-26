"""Outgoing look-ups for the public pre-join scan.

Two kinds of request leave this file: queries to fixed public registries, and one visit to a website address
typed by a stranger. The visit is the dangerous one: it must never reach this machine, the private network or
a cloud metadata address. So names are resolved here, every address must be public, and the connection goes to
the address that was checked, not to a name that could resolve differently the second time."""

import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException, HTTPResponse
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

MAX_PAGE_BYTES = 512 * 1024
AGENT = "Mozilla/5.0 (compatible; LayerwatchCheck/1.0)"


class LookupFailed(Exception):
    """The answer is unknown. Never treat it as 'nothing found'."""


class Refused(Exception):
    """The address may not be visited."""


class BadCertificate(Exception):
    pass


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        # These carry an IPv4 address inside; judge that one.
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and ip in ipaddress.ip_network("64:ff9b::/96"):
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return is_public(str(inner))
        if ip in ipaddress.ip_network("64:ff9b:1::/48"):
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def resolve_public(host: str, port: int) -> str:
    try:
        found = {str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError) as error:
        raise LookupFailed("the address does not exist or cannot be found") from error
    if not found or not all(is_public(address) for address in found):
        raise Refused("this address is not on the public internet")
    return min(found, key=lambda a: (":" in a, a))  # IPv4 first: not every server has IPv6


class _Pinned(HTTPConnection):
    def __init__(self, host: str, port: int, address: str, tls: ssl.SSLContext | None, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._address, self._tls = address, tls

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(sock, server_hostname=self.host) if self._tls else sock
        except BaseException:
            sock.close()
            raise


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    location: str | None
    body: bytes


def get(url: str, deadline: float, limit: int = MAX_PAGE_BYTES, accept: str = "*/*") -> Page:
    """One GET without following redirects. Raises LookupFailed, Refused or BadCertificate."""
    parts = urlsplit(url)
    try:
        host, port = parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as error:
        raise Refused("the address is not valid") from error
    if parts.scheme not in ("http", "https") or not host or port not in (80, 443) or parts.username:
        raise Refused("only ordinary web addresses can be checked")
    left = deadline - time.monotonic()
    if left <= 0:
        raise LookupFailed("took too long")
    address = resolve_public(host, port)
    tls = ssl.create_default_context() if parts.scheme == "https" else None
    connection = _Pinned(host, port, address, tls, min(left, 8))
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._") + (
        "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?") if parts.query else ""
    )
    try:
        connection.request(
            "GET", path, headers={"User-Agent": AGENT, "Accept": accept, "Connection": "close"}
        )
        reply: HTTPResponse = connection.getresponse()
        body = b""
        while len(body) < limit and (chunk := reply.read1(min(65536, limit - len(body)))):
            body += chunk
            if time.monotonic() > deadline:
                break
        return Page(url, reply.status, reply.getheader("Location"), body)
    except ssl.SSLCertVerificationError as error:
        raise BadCertificate(error.verify_message) from error
    except (OSError, HTTPException, ValueError) as error:
        raise LookupFailed("the site did not answer") from error
    finally:
        connection.close()


def follow(url: str, deadline: float, limit: int = MAX_PAGE_BYTES, accept: str = "*/*") -> Page:
    """GET with at most five redirects; every hop passes the same checks."""
    for _ in range(6):
        page = get(url, deadline, limit, accept)
        if page.status not in (301, 302, 303, 307, 308) or not page.location:
            return page
        url = urljoin(url, page.location)
    raise LookupFailed("too many redirects")


def _json(url: str, deadline: float, accept: str = "application/json") -> tuple[int, Any]:
    """Ask a registry, twice if needed: the free ones sometimes refuse or stall for a moment."""
    for last in (False, True):
        try:
            page = follow(
                url, deadline if last else min(deadline, time.monotonic() + 5), 2 * 1024 * 1024, accept
            )
            if last or (page.status != 429 and page.status < 500):
                return page.status, json.loads(page.body) if page.status == 200 else None
        except (BadCertificate, Refused, ValueError) as error:
            raise LookupFailed("the registry did not give a usable answer") from error
        except LookupFailed:
            if last:
                raise
        time.sleep(0.3)
    raise AssertionError("unreachable")


# --- connection ---
_RIPE = "https://stat.ripe.net/data/{}/data.json?sourceapp=layerwatch&resource={}"


def _ripe(call: str, resource: str, deadline: float) -> dict[str, Any]:
    status, reply = _json(_RIPE.format(call, quote(resource)), deadline)
    if status != 200 or not isinstance(reply, dict) or not isinstance(reply.get("data"), dict):
        raise LookupFailed("the network registry did not answer")
    return dict(reply["data"])


def own_address(deadline: float) -> str:
    """This computer's address as the internet sees it. Only for a scan of the computer Layerwatch runs on."""
    address = str(_ripe("whats-my-ip", "", deadline).get("ip", ""))
    try:
        if is_public(address):
            return address
    except ValueError:
        pass
    raise LookupFailed("your internet address could not be found")


def network_owner(address: str, deadline: float) -> tuple[int, str]:
    origins = _ripe("prefix-overview", address, deadline).get("asns") or []
    if not origins:
        raise LookupFailed("the network of this address is not known")
    return int(origins[0]["asn"]), str(origins[0].get("holder") or "")


def country(address: str, deadline: float) -> str:
    located = _ripe("maxmind-geo-lite", address, deadline).get("located_resources") or []
    code = (
        str(located[0]["locations"][0].get("country") or "")
        if located and located[0].get("locations")
        else ""
    )
    if not re.fullmatch(r"[A-Z]{2}", code):
        raise LookupFailed("the country of this address is not known")
    return code


def is_tor_exit(address: str, deadline: float) -> bool:
    fields = "or_addresses,exit_addresses,flags"
    status, reply = _json(
        f"https://onionoo.torproject.org/details?running=true&fields={fields}&search={quote(address)}",
        deadline,
    )
    if status != 200 or not isinstance(reply, dict) or not isinstance(reply.get("relays"), list):
        raise LookupFailed("the Tor directory did not answer")
    wanted = ipaddress.ip_address(address)
    for relay in reply["relays"]:
        listed = list(relay.get("exit_addresses", []))
        if "Exit" in relay.get("flags", []):
            listed += [a.rsplit(":", 1)[0].strip("[]") for a in relay.get("or_addresses", [])]
        if any(ipaddress.ip_address(a) == wanted for a in listed):
            return True
    return False


# --- website ---
def registered_on(domain: str, deadline: float) -> datetime:
    """When the domain was registered, from its registry (RDAP)."""
    ending = domain.rsplit(".", 1)[-1]
    registry = f"https://rdap.verisign.com/{ending}/v1" if ending in ("com", "net") else "https://rdap.org"
    status, reply = _json(f"{registry}/domain/{quote(domain)}", deadline, "application/rdap+json")
    if status == 200 and isinstance(reply, dict):
        for event in reply.get("events", []):
            if event.get("eventAction") == "registration":
                try:
                    when = datetime.fromisoformat(str(event["eventDate"]))
                except (KeyError, ValueError):
                    break
                return when if when.tzinfo else when.replace(tzinfo=UTC)
    raise LookupFailed("this kind of domain does not publish its registration date")
