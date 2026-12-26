"""Pre-join scan: what an honest person should know before joining a site that pays for online tasks.

Everything is detected, nothing is asked. The functions here only judge facts that were already collected, so
the same facts always give the same report. A look-up that failed is reported as unknown, never as safe.

The advice is always to be honest with the site. The scan reports what is visible; it must never explain how to
make a signal disappear while keeping what caused it."""

import re
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from html.parser import HTMLParser
from importlib import resources
from ipaddress import ip_address
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit
from zoneinfo import ZoneInfo

Status = Literal["ok", "risk", "unknown"]
STOP, HIGH, SOME = "stop", "high", "some"


@dataclass(frozen=True)
class Check:
    code: str
    name: str
    status: Status
    seen: str
    level: str | None = None
    risk: str = ""
    action: str = ""

    def view(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


def summary(checks: list[Check]) -> dict[str, Any]:
    order = {STOP: 0, HIGH: 1, SOME: 2}
    ranked = sorted(checks, key=lambda c: (order.get(c.level or "", 3), c.status != "unknown"))
    worst = ranked[0].level if ranked and ranked[0].level else None
    unknown = sum(c.status == "unknown" for c in checks)
    return {
        "level": worst or ("unknown" if unknown else "none"),
        "unknown": unknown,
        "checks": [c.view() for c in ranked],
    }


# --- connection and device ---
# Networks that rent servers. Commercial VPNs run on these; homes and phones do not.
SERVER_NETWORKS = {
    9009, 60068, 212238, 62240, 60781, 28753, 7203, 30633, 11878, 20473, 14061, 16276, 24940, 213230, 63949,
    16509, 14618, 8075, 15169, 396982, 31898, 45102, 132203, 51167, 197540, 36352, 8100, 40676, 46562, 53667,
    49981, 43350, 202425, 200019, 39351, 31173, 62371, 209103, 208172, 136787, 147049, 207137, 141039, 206092,
    35913, 55286, 29802, 46606, 13213, 20860, 25369, 42831, 50304, 3223, 34549, 44066, 47583, 12876, 29066,
}  # fmt: skip
SERVER_WORDS = re.compile(
    r"\bvpn|hosting|\bhost\b|data ?cent(er|re)|datacamp|colo(cation)?\b|\bcloud|\bservers?\b|\bvps\b|dedicated|leaseweb"
    r"|digitalocean|\bovh\b|hetzner|linode|vultr|choopa|m247|contabo|\bproxy|packethub|mullvad",
    re.I,
)
RELAY_NETWORKS = {13335, 36183, 54113}  # Cloudflare WARP and the partners of iCloud Private Relay
VIRTUAL_GPU = re.compile(
    r"swiftshader|llvmpipe|softpipe|vmware|virtualbox|parallels|basic render|virgl|qxl", re.I
)


@dataclass(frozen=True)
class Connection:
    """None means the look-up failed."""

    tor: bool | None
    asn: int | None
    network: str | None
    country: str | None
    timezone: str
    automated: bool
    renderer: str
    platform: str
    user_agent: str
    page_user_agent: str


@lru_cache(maxsize=1)
def _zones() -> tuple[dict[str, frozenset[str]], dict[str, str]]:
    folder = resources.files("tzdata.zoneinfo")
    countries: dict[str, set[str]] = {}
    for name in ("zone.tab", "zone1970.tab"):
        for line in folder.joinpath(name).read_text("utf-8").splitlines():
            if line and not line.startswith("#"):
                codes, _, zone = line.split("\t")[:3]
                countries.setdefault(zone, set()).update(codes.split(","))
    links = {
        parts[2]: parts[1]
        for line in folder.joinpath("tzdata.zi").read_text("utf-8").splitlines()
        if (parts := line.split()) and parts[0] == "L"
    }
    return {zone: frozenset(codes) for zone, codes in countries.items()}, links


def zone_countries(zone: str) -> frozenset[str]:
    countries, links = _zones()
    return countries.get(zone) or countries.get(links.get(zone, ""), frozenset())


def _clock(zone: str) -> tuple[Any, ...]:
    """Winter and summer time: zones with the same pair show the same time all year."""
    return tuple(datetime(2026, month, 1, 12, tzinfo=ZoneInfo(zone)).utcoffset() for month in (1, 7))


def same_time(zone: str, country: str) -> bool:
    """Windows names one zone for a whole region: a computer in Tunis reports Africa/Lagos. Compare the time."""
    return any(_clock(zone) == _clock(z) for z, codes in _zones()[0].items() if country in codes)


def _system(text: str) -> str | None:
    for name, words in (
        ("Android", r"android"),
        ("iPhone or iPad", r"iphone|ipad|\bios\b"),
        ("Windows", r"windows"),
        ("Chrome OS", r"cros|chrome ?os"),
        ("Mac", r"mac"),
        ("Linux", r"linux|x11"),
    ):
        if re.search(words, text, re.I):
            return name
    return None


def judge_connection(c: Connection) -> dict[str, Any]:
    out: list[Check] = []

    name = "Tor network"
    if c.tor is None:
        out.append(Check("TOR", name, "unknown", "The Tor directory did not answer."))
    elif c.tor:
        out.append(
            Check("TOR", name, "risk", "Your address is a Tor exit.", HIGH,
                  "Sites treat Tor as someone hiding who and where they are. An account is likely to be refused or closed.",
                  "Do not use Tor for a paid-work site. Connect from your normal internet."))  # fmt: skip
    else:
        out.append(Check("TOR", name, "ok", "Your address is not a Tor exit."))

    name = "VPN or server network"
    network = f"{c.network or 'unnamed network'} (AS{c.asn})"
    if c.asn is None:
        out.append(Check("VPN", name, "unknown", "The owner of your network could not be found."))
    elif c.asn in RELAY_NETWORKS:
        out.append(
            Check("VPN", name, "risk", f"You come through a privacy relay: {network}.", HIGH,
                  "The site sees the relay, not your home. Honest people can be flagged for hiding their location.",
                  "Turn the relay off for this site, for example iCloud Private Relay or Cloudflare WARP."))  # fmt: skip
    elif c.asn in SERVER_NETWORKS or SERVER_WORDS.search(c.network or ""):
        out.append(
            Check("VPN", name, "risk", f"You come from a server network, not a home or phone: {network}.", HIGH,
                  "This is how a VPN, proxy or remote computer looks. It is a common reason for flagged accounts.",
                  "Turn off the VPN for this site. If your work or school requires one, ask the site's support before you join."))  # fmt: skip
    else:
        out.append(
            Check(
                "VPN",
                name,
                "ok",
                f"Looks like a normal internet provider: {network}. Some VPNs also look like this.",
            )
        )

    name = "Location and clock"
    homes = zone_countries(c.timezone)
    if c.country is None:
        out.append(Check("CLOCK", name, "unknown", "The country of your connection could not be found."))
    elif not homes:
        out.append(
            Check("CLOCK", name, "risk", f"Your connection is in {c.country}, but your device's time zone ({c.timezone[:40] or 'none'}) belongs to no country.", SOME,
                  "Normal devices use a local time zone. This one is typical of servers and disguised browsers.",
                  "Set your device to the time zone where you really are."))  # fmt: skip
    elif c.country not in homes and not same_time(c.timezone, c.country):
        out.append(
            Check("CLOCK", name, "risk", f"Your connection is in {c.country}, but your device's clock is set for {', '.join(sorted(homes)[:4])} ({c.timezone}).", HIGH,
                  "It looks as if you are somewhere else than you say. A VPN, or a clock left unchanged after travelling, causes this.",
                  "Turn off any VPN. If you are travelling, tell the site's support where you really live and where you are."))  # fmt: skip
    else:
        out.append(Check("CLOCK", name, "ok", f"Your clock shows the right time for {c.country}."))

    name = "Automated browser"
    if c.automated or re.search(r"headless|phantomjs|electron", c.user_agent + c.page_user_agent, re.I):
        out.append(
            Check("AUTOMATION", name, "risk", "This browser says that a program controls it.", HIGH,
                  "Sites close accounts that look like bots.", "Use a normal browser that you control yourself."))  # fmt: skip
    else:
        out.append(Check("AUTOMATION", name, "ok", "No sign of a program controlling this browser."))

    name = "Virtual or remote computer"
    if not c.renderer:
        out.append(Check("VIRTUAL", name, "unknown", "The browser does not say which graphics card it uses."))
    elif VIRTUAL_GPU.search(c.renderer):
        out.append(
            Check("VIRTUAL", name, "risk", f"No real graphics card: {c.renderer[:120]}.", SOME,
                  "Rented remote computers and virtual machines look like this. So does a normal computer with a graphics driver problem.",
                  "Join from your own computer, directly."))  # fmt: skip
    else:
        out.append(Check("VIRTUAL", name, "ok", "This looks like a real computer or phone."))

    name = "Disguised browser"
    claimed, real = _system(c.user_agent), _system(c.platform)
    if c.user_agent != c.page_user_agent or (claimed and real and claimed != real):
        seen = (
            f"It says {claimed} in one place and {real} in another."
            if claimed != real
            else "It gives two different descriptions of itself."
        )
        out.append(
            Check("DISGUISE", name, "risk", seen, HIGH,
                  "Tools that disguise a browser are used to run several accounts, so sites look for them.",
                  "Turn off extensions or tools that change how your browser looks, and use a normal browser."))  # fmt: skip
    else:
        out.append(Check("DISGUISE", name, "ok", "The browser describes itself consistently."))
    return summary(out)


# --- website ---
# name in an address -> (official domain, distinctive: nobody else would use this word)
OFFICIAL = {
    "dataannotation": ("dataannotation.tech", True),
    "clickworker": ("clickworker.com", True),
    "remotasks": ("remotasks.com", True),
    "oneforma": ("oneforma.com", True),
    "alignerr": ("alignerr.com", True),
    "crowdgen": ("crowdgen.com", True),
    "microworkers": ("microworkers.com", True),
    "welocalize": ("welocalize.com", True),
    "upwork": ("upwork.com", True),
    "fiverr": ("fiverr.com", True),
    "outlier": ("outlier.ai", False),
    "prolific": ("prolific.com", False),
    "appen": ("appen.com", False),
    "mercor": ("mercor.com", False),
    "toloka": ("toloka.ai", False),
    "mturk": ("mturk.com", False),
}
ANYONES = (
    "wixsite.com", "weebly.com", "blogspot.com", "wordpress.com", "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "herokuapp.com", "onrender.com", "webflow.io", "carrd.co",
    "my.canva.site", "square.site", "glitch.me", "replit.app", "sites.google.com", "docs.google.com", "forms.gle",
)  # fmt: skip
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "ow.ly",
}
PAYMENT = re.compile(
    r"(registration|activation|training|membership|verification|joining|onboarding|starter|enrol?lment) fee"
    r"|refundable (deposit|fee)|pay (a|the|your|an) (small |one-?time )?(fee|deposit)|(buy|purchase|sell|rent) (a |an |your )?(verified )?account"
    r"|(deposit|recharge|top ?up)[^.]{0,40}(unlock|activate|start (earning|working)|withdraw)"
    r"|frais (d['\u2019])?(inscription|activation|adh[ée]sion|formation|de dossier)",
    re.I,
)
CHAT_HOSTS = ("t.me", "telegram.me", "wa.me", "chat.whatsapp.com", "api.whatsapp.com")


class BadAddress(ValueError):
    pass


def parse_address(text: str) -> tuple[str, str]:
    """(url, host) of a typed address. The host is in its ASCII form."""
    text = text.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://", text, re.I):
        text = f"https://{text}"
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").encode("idna").decode().lower()
        port = parts.port
    except (UnicodeError, ValueError) as error:
        raise BadAddress("This is not a valid website address.") from error
    if (
        parts.scheme.lower() not in ("http", "https")
        or parts.username is not None
        or port not in (None, 80, 443)
    ):
        raise BadAddress("Only ordinary website addresses can be checked.")
    numeric = is_ip(host)
    if not numeric and not re.fullmatch(
        r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}", host
    ):
        raise BadAddress("This is not a valid website address.")
    shown = f"[{host}]" if ":" in host else host
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{shown}{f':{port}' if port else ''}{parts.path or '/'}{query}", host


def is_ip(host: str) -> bool:
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


def registrable(host: str) -> str:
    labels = host.split(".")
    second = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "gen", "web"}
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in second else 2
    return ".".join(labels[-keep:])


def _distance(a: str, b: str) -> int:
    """Edits between two names; swapping neighbours counts as one."""
    rows = [list(range(len(b) + 1))]
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            best = min(rows[-1][j] + 1, row[-1] + 1, rows[-1][j - 1] + (x != y))
            if i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                best = min(best, rows[-2][j - 2] + 1)
            row.append(best)
        rows.append(row)
    return rows[-1][-1]


def _plain(label: str) -> str:
    if label.startswith("xn--"):
        try:
            label = label.encode().decode("idna")
        except UnicodeError:
            pass
        label = label.translate(
            str.maketrans("аеорсухіјոοαıàáâäãåèéêëìíîïòóôöõùúûüñç", "aeopcyxijnoaiaaaaaaeeeeiiiiooooouuuunc")
        )
    return label.translate(str.maketrans("013457", "oieast")).replace("rn", "m").replace("vv", "w")


def imitates(host: str) -> tuple[str, str, bool] | None:
    """(name, official domain, certain) when the address looks like a known site but is not it."""
    if registrable(host) in {official for official, _ in OFFICIAL.values()}:
        return None
    labels = host.split(".")[:-1]
    for name, (official, distinctive) in OFFICIAL.items():
        for label in labels:
            plain = _plain(label)
            joined, words = plain.replace("-", ""), plain.split("-")
            if distinctive and _plain(name) in joined:
                return name, official, True
            if not distinctive and name in words:
                return name, official, False
            allowed = 2 if len(name) >= 10 else 1 if len(name) >= 6 else 0
            if allowed and joined != name and _distance(joined, name) <= allowed:
                return name, official, distinctive
    return None


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self.password = False
        self.actions: list[str] = []
        self._skip, self._form = 0, ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag in ("script", "style", "noscript", "template"):
            self._skip += 1
        elif tag == "a":
            self.links.append((a.get("href", ""), ""))
        elif tag == "form":
            self._form = a.get("action", "")
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password = True
            self.actions.append(self._form)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript", "template") and self._skip:
            self._skip -= 1
        elif tag == "form":
            self._form = ""

    def handle_data(self, data: str) -> None:
        if self._skip or not data.strip():
            return
        self.text.append(data.strip())
        if self.links and not self.links[-1][1]:
            self.links[-1] = (self.links[-1][0], data.strip())


@dataclass(frozen=True)
class Site:
    host: str
    registered: datetime | None
    now: datetime
    final_url: str | None = None  # None: the site could not be opened
    html: str = ""
    problem: str = ""  # why it could not be opened
    bad_certificate: bool = False


def judge_site(s: Site) -> dict[str, Any]:
    out: list[Check] = []
    final_host = (urlsplit(s.final_url).hostname or s.host) if s.final_url else s.host
    domain, final_domain = registrable(s.host), registrable(final_host)
    official = {o: n for n, (o, _) in OFFICIAL.items()}

    name = "Copy of a known site"
    fake = imitates(s.host) or imitates(final_host)
    if fake and fake[2]:
        out.append(
            Check("LOOKALIKE", name, "risk", f"The address resembles {fake[1]}, but it is a different site.", STOP,
                  "Copies of known sites are made to steal passwords and identity documents.",
                  f"Do not enter anything here. If you want that site, type {fake[1]} yourself."))  # fmt: skip
    elif fake:
        out.append(
            Check("LOOKALIKE", name, "risk", f"The name is like {fake[1]}, but it is a different site.", HIGH,
                  "It may be an unrelated company, or a copy made to steal your details.",
                  f"If you expected that site, leave and type {fake[1]} yourself."))  # fmt: skip
    elif final_domain in official and domain == final_domain:
        out.append(Check("LOOKALIKE", name, "ok", f"This is the known address {final_domain}."))
    else:
        out.append(
            Check(
                "LOOKALIKE",
                name,
                "ok",
                f"The address does not imitate any of the {len(OFFICIAL)} work sites we know.",
            )
        )

    name = "Type of address"
    shared = next((a for a in ANYONES for h in (s.host, final_host) if h == a or h.endswith(f".{a}")), None)
    if is_ip(s.host):
        out.append(
            Check("ADDRESS", name, "risk", "The address is a number instead of a name.", STOP,
                  "Real companies do not ask people to sign up on a bare number.", "Do not enter anything here."))  # fmt: skip
    elif shared:
        out.append(
            Check("ADDRESS", name, "risk", f"The page is on {shared}, where anyone can publish for free.", HIGH,
                  "It does not show that a real company is behind it.", "Look for the company's own website and join only there."))  # fmt: skip
    elif "xn--" in s.host:
        out.append(
            Check("ADDRESS", name, "risk", "The address uses special letters that can look like normal ones.", HIGH,
                  "This trick makes a false address look real.", "Type the address yourself instead of following a link."))  # fmt: skip
    elif s.host in SHORTENERS or domain != final_domain:
        out.append(
            Check("ADDRESS", name, "risk", f"The address sends you on to {final_host}.", SOME,
                  "The link hides where it really goes.", f"Judge {final_host}, not the address you were given."))  # fmt: skip
    else:
        out.append(Check("ADDRESS", name, "ok", f"It has its own name: {domain}."))

    name = "Age of the site"
    if s.registered is None:
        out.append(
            Check(
                "AGE",
                name,
                "unknown",
                "No registration date was found. The name may not exist, or its registry does not publish dates.",
            )
        )
    else:
        days = max(0, (s.now - s.registered).days)
        age = f"{final_domain} was registered on {s.registered:%d %B %Y} ({f'{days} days' if days < 730 else f'{days // 365} years'} ago)."
        if days < 90:
            out.append(
                Check("AGE", name, "risk", age, HIGH, "Most scam sites are only days or weeks old. Nobody has had time to report them.",
                      "Do not send documents or work for it yet. Look for proof that the company exists elsewhere."))  # fmt: skip
        elif days < 365:
            out.append(
                Check("AGE", name, "risk", age, SOME, "It is a young site with little history of paying people.",
                      "Start small, and withdraw your first earnings before doing more."))  # fmt: skip
        else:
            out.append(Check("AGE", name, "ok", age + " Old sites can still be dishonest."))

    name = "Secure connection"
    if s.bad_certificate:
        out.append(
            Check("SECURE", name, "risk", "The site's security certificate is not valid.", STOP,
                  "Someone could read or change what you send, or the site is not what it claims to be.", "Do not enter anything here."))  # fmt: skip
    elif s.final_url is None:
        out.append(
            Check("SECURE", name, "unknown", f"The site could not be opened: {s.problem or 'no answer'}.")
        )
    elif not s.final_url.startswith("https://"):
        out.append(
            Check("SECURE", name, "risk", "The site does not encrypt what you send.", HIGH,
                  "Others on the same network can read your password and documents.", "Do not sign up here."))  # fmt: skip
    else:
        out.append(Check("SECURE", name, "ok", "The connection is encrypted. Scam sites usually are too."))

    out += _judge_page(s, final_domain)
    return {"address": final_host, **summary(out)}


def _judge_page(s: Site, domain: str) -> list[Check]:
    name = "Text of the page"
    reader = _Reader()
    if s.final_url is not None:
        reader.feed(s.html)
    text = " ".join(" ".join(reader.text).split())
    if s.final_url is None or len(text) < 200:
        why = "could not be opened" if s.final_url is None else "shows almost no text to a scanner"
        return [Check("PAGE", name, "unknown", f"The page {why}, so its content was not checked.")]
    out: list[Check] = []
    if found := PAYMENT.search(text):
        start = max(0, found.start() - 50)
        out.append(
            Check("PAYMENT", "Asks for money", "risk", f"The page says: \u201c\u2026{text[start : found.end() + 50]}\u2026\u201d", HIGH,
                  "A site that pays you should not ask you to pay first. The page may also be warning about this, so read the sentence.",
                  "Never pay to get work or an account."))  # fmt: skip
    else:
        out.append(Check("PAYMENT", "Asks for money", "ok", "No request for payment found on this page."))
    away = [
        registrable(host)
        for action in reader.actions
        if (host := urlsplit(urljoin(s.final_url or "", action)).hostname) and registrable(host) != domain
    ]
    if away:
        out.append(
            Check("PASSWORD", "Where your password goes", "risk", f"The password box sends to another site: {away[0]}.", HIGH,
                  "This is how stolen-password pages work, though some companies use a separate sign-in service.",
                  "Do not type a password unless you know that site."))  # fmt: skip
    chats = {h for link, _ in reader.links if (h := (_host(link))) in CHAT_HOSTS}
    if chats:
        out.append(
            Check("CHAT", "Private chat", "risk", f"The page sends people to {', '.join(sorted(chats))}.", SOME,
                  "Many job scams move to private chat, where nobody else can see what happens.",
                  "Do not send money, codes or documents in a chat."))  # fmt: skip
    legal = " ".join(f"{link} {label}" for link, label in reader.links)
    if re.search(r"terms|privacy|legal|conditions|confidentialit|mentions", legal, re.I):
        out.append(
            Check(
                "LEGAL",
                "Terms and privacy",
                "ok",
                "The page links to its terms or privacy policy. Read who the company is.",
            )
        )
    else:
        out.append(
            Check("LEGAL", "Terms and privacy", "risk", "No link to terms or a privacy policy was found on this page.", SOME,
                  "You would not know who holds your data or when you get paid.", "Find them before you send any document."))  # fmt: skip
    return out


def _host(link: str) -> str:
    try:
        return (urlsplit(link).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""
