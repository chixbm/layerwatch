"""Registered-domain approximation. A small fixed suffix list keeps results reproducible; using the
live Public Suffix List would change past decisions whenever that list changes."""

_TWO_LEVEL = {
    f"{second}.{country}"
    for second in ("co", "com", "net", "org", "gov", "edu", "ac")
    for country in (
        "uk",
        "au",
        "nz",
        "jp",
        "kr",
        "br",
        "in",
        "za",
        "tr",
        "cn",
        "tw",
        "hk",
        "sg",
        "mx",
        "ar",
        "tn",
        "ma",
        "eg",
        "sa",
        "il",
        "id",
        "my",
        "th",
        "vn",
        "ua",
        "pl",
    )
}


def registered_domain(name: str) -> str:
    labels = name.rstrip(".").lower().split(".")
    size = 3 if ".".join(labels[-2:]) in _TWO_LEVEL else 2
    return ".".join(labels[-size:])
