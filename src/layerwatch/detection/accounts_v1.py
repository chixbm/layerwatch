"""Account-integrity rules v1: a pure function of one account's stored snapshot.

The result is a recommendation for a person to review. Network and device signals, alone or together,
never score above "low": VPNs, shared connections and shared devices are normal in households, campuses
and offices. Country is never scored.

`low_case_layer_score` (from accounts-2026.12.2) opens a low case for any layer that reaches it.
"""

import math
from collections import defaultdict
from typing import Any

LAYERS = ("network", "device", "identity", "behaviour")
_ANONYMOUS = {"vpn", "proxy", "tor", "hosting"}


def _distance_km(a: list[int], b: list[int]) -> int:
    lat1, lon1, lat2, lon2 = (math.radians(v / 1000) for v in (*a, *b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return round(12742 * math.asin(math.sqrt(min(1.0, h))))


def _median(values: list[int]) -> int:
    return sorted(values)[(len(values) - 1) // 2]


def evaluate(inputs: dict[str, Any], p: dict[str, Any]) -> dict[str, Any]:
    events = sorted(inputs["events"], key=lambda e: (e["ts"], e["event_id"]))
    findings: list[dict[str, Any]] = []
    linked: set[str] = set()

    def add(
        layer: str, code: str, score: int, evidence: dict[str, Any], accounts: list[str] | None = None
    ) -> None:
        linked.update(accounts or [])
        findings.append(
            {
                "layer": layer,
                "code": code,
                "score": min(100, score),
                "evidence": evidence,
                "accounts": (accounts or [])[:20],
            }
        )

    # --- network ---
    access = [e for e in events if e["kind"] in ("signup", "login")]
    hidden = [e for e in access if e["network_type"] in _ANONYMOUS]
    if len(hidden) >= p["anonymous_min"] and len(hidden) * 2 >= len(access):
        add(
            "network",
            "ACCT_ANONYMOUS_NETWORK",
            35,
            {
                "sessions": len(access),
                "anonymous": len(hidden),
                "types": sorted({e["network_type"] for e in hidden}),
            },
        )
    # Anonymous exits are left out: their location says nothing about the person.
    located = [e for e in access if "location" in e and e["network_type"] not in _ANONYMOUS]
    jumps = []
    for a, b in zip(located, located[1:], strict=False):
        km, minutes = _distance_km(a["location"], b["location"]), max(1, (b["ts"] - a["ts"]) // 60_000_000)
        if km >= p["travel_min_km"] and km * 60 > p["travel_max_kmh"] * minutes:
            jumps.append({"km": km, "minutes": minutes, "event_ids": [a["event_id"], b["event_id"]]})
    if jumps:
        add(
            "network",
            "ACCT_IMPOSSIBLE_TRAVEL",
            55 + min(25, 5 * (len(jumps) - 1)),
            {"count": len(jumps), "examples": jumps[:5]},
        )

    # --- shared identifiers ---
    shared: dict[str, set[str]] = defaultdict(set)
    counts: dict[str, int] = defaultdict(int)
    for item in inputs["shared"]:
        if item["signal"] == "ip" and item["others"] > p["ip_hub"]:
            continue
        shared[item["signal"]].update(item["accounts"])
        counts[item["signal"]] = max(counts[item["signal"]], item["others"])
    for signal, layer, code, one, many in (
        ("ip", "network", "ACCT_SHARED_IP", 15, 25),
        ("device", "device", "ACCT_SHARED_DEVICE", 50, 80),
        ("document", "identity", "ACCT_SHARED_DOCUMENT", 95, 100),
        ("payout", "identity", "ACCT_SHARED_PAYOUT", 80, 95),
        ("phone", "identity", "ACCT_SHARED_PHONE", 60, 80),
        ("email", "identity", "ACCT_SHARED_EMAIL", 60, 80),
    ):
        if counts[signal]:
            add(
                layer,
                code,
                one if counts[signal] == 1 else many,
                {"other_accounts": counts[signal]},
                sorted(shared[signal]),
            )

    # --- behaviour ---
    work = [e for e in events if e["kind"] == "work"]
    timed = [e for e in work if e.get("expected_seconds")]
    fast = [e for e in timed if e["seconds_spent"] * 1000 < e["expected_seconds"] * p["fast_permille"]]
    if len(timed) >= p["work_min"] and len(fast) * 2 >= len(timed):
        add(
            "behaviour",
            "ACCT_IMPLAUSIBLE_SPEED",
            60,
            {"timed_tasks": len(timed), "implausibly_fast": len(fast)},
        )
    pasted = [e["pasted_permille"] for e in work if "pasted_permille" in e]
    if len(pasted) >= p["work_min"] and _median(pasted) >= p["paste_permille"]:
        add(
            "behaviour",
            "ACCT_MOSTLY_PASTED",
            35,
            {"tasks": len(pasted), "median_pasted_permille": _median(pasted)},
        )
    quality = [e["quality_permille"] for e in work if "quality_permille" in e]
    if len(quality) >= p["work_min"] and _median(quality) < p["quality_permille"]:
        add(
            "behaviour",
            "ACCT_LOW_QUALITY",
            30,
            {"reviewed_tasks": len(quality), "median_quality_permille": _median(quality)},
        )
    if inputs["copied"]:
        # Only answers that came after the other account's count, so the original author is not accused.
        tasks = sorted({c["task_id"] for c in inputs["copied"]})
        if len(tasks) >= p["copied_min"]:
            add(
                "behaviour",
                "ACCT_COPIED_ANSWERS",
                min(95, 65 + 5 * len(tasks)),
                {"tasks": len(tasks), "examples": tasks[:10]},
                sorted({c["account_id"] for c in inputs["copied"]}),
            )

    scores: dict[str, int] = {}
    for layer in LAYERS:
        values = sorted((f["score"] for f in findings if f["layer"] == layer), reverse=True)
        if values:
            scores[layer] = min(100, values[0] + sum(values[1:]) * p["secondary_finding_pct"] // 100)
    remaining = 10_000
    for layer, value in scores.items():
        remaining = remaining * (10_000 - p["layer_weight_pct"][layer] * value) // 10_000
    strong = sum(1 for v in scores.values() if v >= p["strong_layer_score"])
    score = min(100, (10_000 - remaining) // 100 + p["link_bonus"] * max(0, strong - 1))
    if max(scores.get("identity", 0), scores.get("behaviour", 0)) < p["strong_layer_score"]:
        score = min(score, p["case_threshold"] - 1)  # circumstances only: never above "low"
    return {
        "score": score,
        "review_recommended": score >= p["case_threshold"]
        or max(scores.values(), default=0) >= p.get("low_case_layer_score", 101),
        "severity": next(name for name, floor in p["severity"].items() if score >= floor),
        "layer_scores": scores,
        "rule_codes": sorted(f["code"] for f in findings),
        "linked_accounts": sorted(linked)[:100],
        "findings": sorted(findings, key=lambda f: (-f["score"], f["code"])),
    }
