"""Per-host baselines, computed as a pure function of earlier bucket summaries.

There is no mutable running average: baseline(window) = sum over earlier buckets of decay(age), so
the same history always gives the same baseline.
"""

from collections.abc import Iterable
from typing import Any

from ..util import DAY_US, HOUR_US, MINUTE_US
from .domains import registered_domain

BUCKET_US = 10 * MINUTE_US
WINDOW_BUCKETS = 6
WINDOW_US = BUCKET_US * WINDOW_BUCKETS
LOOKBACK_US = 7 * DAY_US
HALF_LIFE_US = 48 * HOUR_US
MAX_KEYS = 2000


def bucket_of(ts: int) -> int:
    return ts - ts % BUCKET_US


def basename(path: str | None) -> str:
    name = (path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.removesuffix(".exe")


def familiarity_key(event: dict[str, Any]) -> tuple[str, list[str]]:
    """(baseline key, entities that taint it)."""
    layer = event["layer"]
    if layer == "network":
        return f"dst:{event['dst_ip']}:{event['dst_port']}", [f"ip:{event['dst_ip']}"]
    if layer == "tls":
        return f"tlsfp:{event.get('client_fingerprint', '-')}", [f"ip:{event['dst_ip']}"]
    if layer == "dns":
        domain = registered_domain(event["qname"])
        return f"domain:{domain}", [f"domain:{domain}"]
    guid = event.get("process_guid")
    return (
        f"lineage:{basename(event.get('parent_image'))}>{basename(event['image'])}",
        [f"proc:{guid}"] if guid else [],
    )


def summarize(events: Iterable[dict[str, Any]], tainted: set[str]) -> dict[str, Any]:
    """What one bucket teaches the baseline. Entities in an active alert are not learned, so an
    attacker cannot become "normal" by persisting."""
    seen: set[str] = set()
    count = bytes_out = 0
    for event in events:
        key, entities = familiarity_key(event)
        if tainted.intersection(entities):
            continue
        seen.add(key)
        count += 1
        bytes_out += event.get("bytes_out", 0)
    return {"events": count, "bytes_out": bytes_out, "seen": sorted(seen)[:MAX_KEYS]}


def build(summaries: Iterable[tuple[int, dict[str, Any]]], window_start: int) -> dict[str, Any]:
    weights: dict[str, int] = {}
    buckets = total_weight = weighted_bytes = 0
    for start, summary in sorted(summaries, key=lambda s: s[0]):
        age = window_start - start
        if age <= 0 or age > LOOKBACK_US:
            continue
        weight = round(1000 * 2.0 ** (-age / HALF_LIFE_US))
        buckets += 1
        total_weight += weight
        weighted_bytes += weight * summary["bytes_out"]
        for key in summary["seen"]:
            weights[key] = weights.get(key, 0) + weight
    top = sorted(weights.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_KEYS]
    return {
        "buckets": buckets,
        "bytes_out_per_bucket": weighted_bytes // total_weight if total_weight else 0,
        "weights": dict(sorted(top)),
    }
