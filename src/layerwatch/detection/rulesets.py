"""Published rule sets. A published version is immutable: tests pin its digest. To change detection,
add a new version (and, if logic changes, a new engine module) and point LW_RULE_SET_VERSION at it."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..util import digest
from . import accounts_v1, engine_v1


@dataclass(frozen=True)
class RuleSet:
    version: str
    engine: str
    params: dict[str, Any]
    evaluate: Callable[..., Any]

    @property
    def digest(self) -> str:
        return digest({"version": self.version, "engine": self.engine, "params": self.params})


RULE_SETS = {
    "2026.12.1": RuleSet(
        version="2026.12.1",
        engine="v1",
        evaluate=engine_v1.evaluate,
        params={
            # How much a layer at score 100 can contribute alone. None can reach "high" by itself.
            "layer_weight_pct": {"network": 60, "tls": 40, "dns": 55, "host": 60},
            "alert_threshold": 50,
            "severity": {"critical": 85, "high": 70, "medium": 50, "low": 0},
            "link_bonus": 8,
            "link_bonus_max": 20,
            "link_min_layer_score": 20,
            "temporal_pct": 50,
            "temporal_min_own_score": 30,
            "secondary_finding_pct": 25,
            "baseline_min_buckets": 144,
            "familiar_weight": 3000,
            "familiar_pct": 40,
            "beacon_min_connections": 10,
            "beacon_min_interval_us": 5_000_000,
            "beacon_min_span_us": 300_000_000,
            "beacon_max_jitter_permille": 350,
            "egress_min_bytes": 52_428_800,
            "egress_baseline_factor": 4,
            "tls_new_cert_us": 604_800_000_000,
            "tunnel_min_subdomains": 25,
            "tunnel_min_label_length": 18,
            "tunnel_min_entropy_millibits": 3300,
            "txt_min_queries": 30,
            "dga_min_domains": 15,
            "dga_min_entropy_millibits": 2800,
            "hub_fanout": 25,
            "ip_domain_fanout": 10,
            "cooldown_us": 14_400_000_000,
        },
    ),
}


ACCOUNT_RULE_SETS = {
    "accounts-2026.12.1": RuleSet(
        version="accounts-2026.12.1",
        engine="accounts_v1",
        evaluate=accounts_v1.evaluate,
        params={
            "layer_weight_pct": {"network": 40, "device": 50, "identity": 70, "behaviour": 65},
            "case_threshold": 50,
            "severity": {"critical": 85, "high": 70, "medium": 50, "low": 0},
            "strong_layer_score": 40,
            "link_bonus": 6,
            "secondary_finding_pct": 25,
            "anonymous_min": 3,
            "travel_min_km": 500,
            "travel_max_kmh": 1000,
            "ip_hub": 10,
            "work_min": 10,
            "fast_permille": 200,
            "paste_permille": 800,
            "quality_permille": 400,
            "copied_min": 2,
        },
    ),
}


# Every layer can open a case by itself. A shared IP address alone still cannot: any home would match.
ACCOUNT_RULE_SETS["accounts-2026.12.2"] = RuleSet(
    version="accounts-2026.12.2",
    engine="accounts_v1",
    evaluate=accounts_v1.evaluate,
    params={**ACCOUNT_RULE_SETS["accounts-2026.12.1"].params, "low_case_layer_score": 30},
)


def get_account(version: str) -> RuleSet:
    if version not in ACCOUNT_RULE_SETS:
        raise ValueError(f"unknown account rule set version {version!r}")
    return ACCOUNT_RULE_SETS[version]


def get(version: str) -> RuleSet:
    if version not in RULE_SETS:
        raise ValueError(f"unknown rule set version {version!r}")
    return RULE_SETS[version]
