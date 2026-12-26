"""Public pre-join scan. No key, no tenant, and nothing about the visitor is stored or logged."""

import ipaddress
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from .. import precheck, probe
from ..ratelimit import FailureGuard, RateLimited

router = APIRouter(prefix="/check")
_slots = threading.BoundedSemaphore(6)  # scans wait on other servers; keep threads free for the API
_pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="scan")
SECONDS = 12

Text = Annotated[str, StringConstraints(max_length=512)]


class Device(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timezone: Text
    automated: bool
    renderer: Text
    platform: Text
    user_agent: Annotated[str, StringConstraints(max_length=1024)]


class Address(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: Annotated[str, StringConstraints(min_length=3, max_length=2000)]


def _visitor(request: Request) -> str:
    return request.client.host if request.client else "-"


def _admit(request: Request) -> None:
    guard: FailureGuard = request.app.state.scans
    who = _visitor(request)
    try:
        ip = ipaddress.ip_address(who)
        if ip.version == 6:  # one home owns a whole /64
            who = str(ipaddress.ip_network(f"{ip}/64", strict=False))
    except ValueError:
        pass
    everyone: FailureGuard = request.app.state.all_scans
    if guard.blocked(who) or everyone.blocked("*"):
        raise RateLimited("scan", 60 - int(time.time() % 60))
    guard.record(who)
    everyone.record("*")


def _try[T](call: Callable[..., T], *args: Any) -> T | None:
    try:
        return call(*args)
    except (probe.LookupFailed, KeyError, IndexError, TypeError, ValueError):
        return None  # shown to the visitor as "could not check"


class _Slot:
    def __enter__(self) -> None:
        if not _slots.acquire(timeout=3):
            raise RateLimited("scan", 10)

    def __exit__(self, *_: object) -> None:
        _slots.release()


@router.post("/connection")
def connection(device: Device, request: Request) -> dict[str, Any]:
    _admit(request)
    with _Slot():
        deadline = time.monotonic() + SECONDS
        address: str | None = _visitor(request)
        try:
            public = probe.is_public(address or "")
        except ValueError:
            public = False
        if not public:
            # Only on the visitor's own computer is this machine's address also theirs.
            address = _try(probe.own_address, deadline) if request.app.state.settings.local_scan else None
        tor: bool | None = None
        owner: tuple[int, str] | None = None
        country: str | None = None
        if address:
            tor_job = _pool.submit(_try, probe.is_tor_exit, address, deadline)
            owner_job = _pool.submit(_try, probe.network_owner, address, deadline)
            country_job = _pool.submit(_try, probe.country, address, deadline)
            tor, owner, country = tor_job.result(), owner_job.result(), country_job.result()
    asn, network = owner if owner else (None, None)
    facts = precheck.Connection(
        tor=tor,
        asn=asn,
        network=network,
        country=country,
        timezone=device.timezone,
        automated=device.automated,
        renderer=device.renderer,
        platform=device.platform,
        user_agent=request.headers.get("user-agent", "")[:1024],
        page_user_agent=device.user_agent,
    )
    return precheck.judge_connection(facts)


@router.post("/site")
def site(body: Address, request: Request) -> dict[str, Any]:
    _admit(request)
    try:
        url, host = precheck.parse_address(body.address)
    except precheck.BadAddress as error:
        raise HTTPException(422, str(error)) from error
    with _Slot():
        deadline = time.monotonic() + SECONDS
        final, html, problem, bad = None, "", "", False
        try:
            page = probe.follow(url, deadline, accept="text/html")
            final, html = page.url, page.body.decode("utf-8", "replace")
            if page.status >= 400:
                html = ""  # an error page or a bot barrier says nothing about the site
        except probe.BadCertificate:
            bad = True
        except (probe.LookupFailed, probe.Refused) as error:
            if isinstance(error, probe.Refused):
                raise HTTPException(422, f"Cannot check it: {error}.") from error
            problem = str(error)
        end = (precheck.parse_address(final)[1] if final else host) if not bad else host
        registered = None
        if not precheck.is_ip(end):
            registered = _try(probe.registered_on, precheck.registrable(end), deadline)
    return precheck.judge_site(
        precheck.Site(
            host=host,
            registered=registered,
            now=datetime.now(UTC),
            final_url=final,
            html=html,
            problem=problem,
            bad_certificate=bad,
        )
    )
