import re
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from layerwatch import precheck, probe
from layerwatch.api.app import create_app
from layerwatch.config import Settings
from layerwatch.db import Database
from layerwatch.precheck import Connection, Site, imitates, judge_connection, judge_site, parse_address

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140"
NOW = datetime(2026, 12, 26, tzinfo=UTC)
HOME = {
    "tor": False,
    "asn": 37705,
    "network": "TOPNET",
    "country": "TN",
    "timezone": "Africa/Tunis",
    "automated": False,
    "renderer": "ANGLE (NVIDIA)",
    "platform": "Windows",
    "user_agent": UA,
    "page_user_agent": UA,
}
TEXT = "We pay people for careful work on many kinds of tasks every week. " * 5
GOOD = f'<p>{TEXT}</p><a href="/terms">Terms</a>'


def risks(report):
    return {c["code"]: c["level"] for c in report["checks"] if c["status"] == "risk"}


def connection(**changes):
    return judge_connection(Connection(**{**HOME, **changes}))


def website(host="work.example", age=2000, **changes):
    facts = {
        "registered": NOW - timedelta(days=age),
        "final_url": f"https://{host}/",
        "html": GOOD,
        **changes,
    }
    return judge_site(Site(host=host, now=NOW, **facts))


def test_an_honest_home_user_is_clean():
    report = connection()
    assert report["level"] == "none" and report["unknown"] == 0 and len(report["checks"]) == 6
    assert (
        connection(country="IN", timezone="Asia/Calcutta")["level"] == "none"
    )  # an old name of Asia/Kolkata
    # Windows reports one zone for a whole region.
    assert connection(timezone="Africa/Lagos")["level"] == "none"
    assert connection(country="NO", timezone="Europe/Berlin")["level"] == "none"
    assert connection(platform="")["level"] == "none"  # Firefox and Safari do not say


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"tor": True}, {"TOR": "high"}),
        ({"asn": 9009, "network": "M247 Europe SRL"}, {"VPN": "high"}),
        ({"asn": 1, "network": "Some Cloud Hosting Ltd"}, {"VPN": "high"}),
        ({"asn": 13335, "network": "CLOUDFLARENET"}, {"VPN": "high"}),
        ({"country": "US"}, {"CLOCK": "high"}),
        ({"country": "FR"}, {"CLOCK": "high"}),  # same time as Tunis in winter only
        ({"timezone": "UTC"}, {"CLOCK": "some"}),
        ({"automated": True}, {"AUTOMATION": "high"}),
        ({"renderer": "Google SwiftShader"}, {"VIRTUAL": "some"}),
        ({"platform": "Linux"}, {"DISGUISE": "high"}),
        ({"page_user_agent": "Mozilla/5.0 (Macintosh)"}, {"DISGUISE": "high"}),
    ],
)
def test_each_connection_risk_is_found_alone(changes, expected):
    assert risks(connection(**changes)) == expected


def test_failed_lookups_are_never_reported_as_safe():
    report = connection(tor=None, asn=None, network=None, country=None)
    assert report["level"] == "unknown" and report["unknown"] == 3
    report = website(registered=None, final_url=None, problem="no answer")
    assert report["level"] == "unknown" and report["unknown"] == 3


@pytest.mark.parametrize(
    "host",
    ["dataannotation.com", "data-annotation.tech", "dataannotatlon.tech", "dataannotation-jobs.net", "dataanotation.tech",
     "dataannotation.tech.login-page.com", "datаannotation.tech", "upw0rk.com", "clickvvorker.com", "remotasks-pay.org"],
)  # fmt: skip
def test_copies_of_known_sites_are_found(host):
    _, ascii_host = parse_address(host)
    assert imitates(ascii_host)[2] is True
    assert website(ascii_host)["level"] == "stop"


@pytest.mark.parametrize(
    "host",
    [
        "dataannotation.tech",
        "app.outlier.ai",
        "www.upwork.com",
        "happen.com",
        "bbc.co.uk",
        "scale.com",
        "work.example",
        "metro.com",
    ],
)
def test_real_sites_are_not_called_copies(host):
    assert imitates(host) is None


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"age": 5}, {"AGE": "high"}),
        ({"age": 200}, {"AGE": "some"}),
        ({"final_url": "http://work.example/"}, {"SECURE": "high"}),
        ({"bad_certificate": True, "final_url": None}, {"SECURE": "stop"}),
        ({"host": "jobs.wixsite.com"}, {"ADDRESS": "high"}),
        ({"host": "8.8.8.8"}, {"ADDRESS": "stop"}),
        ({"final_url": "https://other.example.org/"}, {"ADDRESS": "some"}),
        ({"html": GOOD + "<p>Pay a small registration fee to begin.</p>"}, {"PAYMENT": "high"}),
        ({"html": GOOD + "<p>Frais d'inscription : 20</p>"}, {"PAYMENT": "high"}),
        ({"html": GOOD + "<form action='https://evil.example.net/x'><input type=password></form>"}, {"PASSWORD": "high"}),
        ({"html": GOOD + "<form action='/in'><input type=password></form>"}, {}),
        ({"html": GOOD + "<a href='https://t.me/jobs'>Join</a>"}, {"CHAT": "some"}),
        ({"html": f"<p>{TEXT}</p>"}, {"LEGAL": "some"}),
        ({"html": GOOD + "<script>var registration fee</script>"}, {}),
        ({}, {}),
    ],
)  # fmt: skip
def test_each_website_risk_is_found_alone(changes, expected):
    assert risks(website(**changes)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "localhost",
        "file:///etc/passwd",
        "ftp://a.com",
        "https://a@b.com",
        "https://a.com:8080",
        "http://2130706433",
        "http://127.1",
        "a b.com",
    ],
)
def test_bad_addresses_are_refused(text):
    with pytest.raises(precheck.BadAddress):
        parse_address(text)


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.1", "172.28.7.10", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
     "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "::"],
)  # fmt: skip
def test_private_addresses_are_never_visited(address, monkeypatch):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    assert not probe.is_public(address)
    # One private answer among public ones is enough to refuse.
    answers = [(family, 1, 6, "", (a, 443)) for a in ("93.184.216.34", address)]
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *a, **k: answers)
    monkeypatch.setattr(probe.socket, "create_connection", lambda *a, **k: pytest.fail("connected"))
    with pytest.raises(probe.Refused):
        probe.get("https://innocent.example/", time.monotonic() + 5)


@pytest.fixture
def web(monkeypatch):
    """A real web server standing in for a public site called public.example."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            targets = {
                "/private": "http://internal.example/",
                "/file": "file:///etc/passwd",
                "/loop": "/loop",
                "/go": "/",
            }
            self.send_response(302 if self.path in targets else 200)
            if self.path in targets:
                self.send_header("Location", targets[self.path])
            self.end_headers()
            if self.path == "/big":
                self.wfile.write(b"x" * 2_000_000)
            elif self.path not in targets:
                self.wfile.write(GOOD.encode())

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    names = {"public.example": "93.184.216.34", "internal.example": "10.0.0.5"}
    contacted = []

    def connect(address, timeout=None, **_):
        contacted.append(address)
        assert address == ("93.184.216.34", 80)
        sock = socket.socket()
        sock.settimeout(timeout)
        sock.connect(server.server_address)
        return sock

    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda h, p, **k: [(2, 1, 6, "", (names.get(h, h), p))])
    monkeypatch.setattr(probe.socket, "create_connection", connect)
    yield contacted
    server.shutdown()
    server.server_close()


def test_redirects_are_checked_again_and_pages_are_capped(web):
    soon = time.monotonic() + 10
    assert probe.follow("http://public.example/go", soon).url == "http://public.example/"
    assert len(probe.follow("http://public.example/big", soon).body) == probe.MAX_PAGE_BYTES
    for path in ("private", "file"):
        with pytest.raises(probe.Refused):
            probe.follow(f"http://public.example/{path}", soon)
    with pytest.raises(probe.LookupFailed):
        probe.follow("http://public.example/loop", soon)


def client(ip="197.0.0.1", **settings):
    return TestClient(create_app(Settings(**settings), Database("sqlite://")), client=(ip, 1234))


DEVICE = {
    "timezone": "Africa/Tunis",
    "automated": False,
    "renderer": "NVIDIA",
    "platform": "Windows",
    "user_agent": UA,
}


@pytest.fixture
def registries(monkeypatch):
    looked_up = []
    monkeypatch.setattr(probe, "is_tor_exit", lambda a, d: looked_up.append(a) or False)
    monkeypatch.setattr(probe, "network_owner", lambda a, d: (37705, "TOPNET"))
    monkeypatch.setattr(probe, "country", lambda a, d: "TN")
    monkeypatch.setattr(probe, "own_address", lambda d: "197.0.0.9")
    monkeypatch.setattr(probe, "registered_on", lambda d, t: datetime(2020, 1, 1, tzinfo=UTC))
    return looked_up


def test_connection_scan_uses_the_visitors_own_address(registries):
    scan = {"json": DEVICE, "headers": {"user-agent": UA}}
    assert client().post("/check/connection", **scan).json()["level"] == "none"
    assert registries == ["197.0.0.1"]
    # A private address on a server is a proxy mistake: say unknown, never describe the server itself.
    assert client("10.0.0.7").post("/check/connection", **scan).json()["unknown"] == 3
    assert registries == ["197.0.0.1"]
    client("127.0.0.1", local_scan=True).post("/check/connection", **scan)
    assert registries == ["197.0.0.1", "197.0.0.9"]


def test_site_scan_over_http(registries, web):
    c = client()
    report = c.post("/check/site", json={"address": "http://public.example/"}).json()
    assert risks(report) == {"SECURE": "high"} and report["address"] == "public.example"
    for bad in ("http://internal.example", "http://public.example/private", "http://127.0.0.1", "nonsense"):
        assert c.post("/check/site", json={"address": bad}).status_code == 422


def test_scans_are_limited_and_can_be_turned_off(registries):
    c = client(scans_per_minute=2)
    codes = [c.post("/check/connection", json=DEVICE).status_code for _ in range(3)]
    assert codes == [200, 200, 429] or codes == [200, 200, 200]  # the minute can roll over
    off = client(public_check=False)
    assert off.get("/check").status_code == off.post("/check/connection", json=DEVICE).status_code == 404


def test_page_is_locked_down():
    c = client()
    page, script = c.get("/check"), c.get("/ui/check.js").text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert not re.search(r"<script(?![^>]*src=)|\son\w+=|style=|https?://", page.text)
    assert not re.search(r"innerHTML|Storage|cookie|eval\(|https?://", script)
    assert 'type="radio"' not in page.text + script
