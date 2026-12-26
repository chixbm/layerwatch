"""Correlation engine v1: a pure function of (events, baseline, params).

No clock, randomness, I/O or set-order dependence, and integer arithmetic for every score, so a
stored decision can be recomputed bit for bit.
"""

import ipaddress
import math
import re
from collections import Counter, defaultdict
from statistics import median_low
from typing import Any

from .baseline import WINDOW_BUCKETS, basename
from .domains import registered_domain

Event = dict[str, Any]
Finding = dict[str, Any]
LAYERS = ("network", "tls", "dns", "host")

_OFFICE = {
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "onenote",
    "msaccess",
    "acrord32",
    "acrobat",
    "soffice.bin",
}
_BROWSER = {"chrome", "msedge", "firefox", "brave", "opera", "iexplore"}
_SERVER = {"w3wp", "httpd", "apache2", "nginx", "php-fpm", "tomcat", "sqlservr", "postgres", "mysqld"}
_SHELL = {
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "sh",
    "bash",
    "dash",
    "zsh",
}
_USER_PATH = re.compile(r"(?i)[\\/](appdata|temp|tmp|downloads|public|dev[\\/]shm)[\\/]")
_ENCODED = re.compile(r"(?i)\s[-/](e|ec|en|enc|encod\w*)\s+\S{16,}")
_CRADLE = re.compile(
    r"(?i)(downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|-urlcache|bitsadmin\s+/transfer"
    r"|(curl|wget)\b[^|]{0,2000}\|\s*(ba|z|da)?sh\b)"
)


def _entropy_millibits(text: str) -> int:
    counts = sorted(Counter(text).values())
    total = len(text)
    return round(-1000 * sum(c / total * math.log2(c / total) for c in counts)) if total else 0


def _spread_permille(values: list[int]) -> tuple[int, int]:
    """Median and median absolute deviation (per mille of the median): robust to a few outliers."""
    middle = median_low(sorted(values))
    deviation = median_low(sorted(abs(v - middle) for v in values))
    return middle, deviation * 1000 // middle if middle else (0 if deviation == 0 else 1000)


class _Context:
    def __init__(self, baseline: dict[str, Any], params: dict[str, Any]):
        self.baseline, self.p = baseline, params
        self.mature = baseline["buckets"] >= params["baseline_min_buckets"]
        self.findings: list[Finding] = []

    def familiar(self, key: str) -> bool:
        return self.mature and self.baseline["weights"].get(key, 0) >= self.p["familiar_weight"]

    def unseen(self, key: str) -> bool:
        return self.mature and key not in self.baseline["weights"]

    def add(
        self,
        layer: str,
        code: str,
        score: int,
        entities: list[str],
        events: list[Event],
        evidence: dict[str, Any],
        familiar_key: str | None = None,
    ) -> None:
        familiar = familiar_key is not None and self.familiar(familiar_key)
        if familiar:
            score = score * self.p["familiar_pct"] // 100
        self.findings.append(
            {
                "layer": layer,
                "code": code,
                "score": min(100, score),
                "entities": sorted(set(entities)),
                "familiar": familiar,
                "evidence": evidence,
                "event_count": len(events),
                "sample_event_ids": [e["event_id"] for e in events[:10]],
            }
        )


def _proc(event: Event) -> list[str]:
    return [f"proc:{event['process_guid']}"] if event.get("process_guid") else []


def _procs(events: list[Event]) -> list[str]:
    return sorted({p for e in events for p in _proc(e)})[:5]


def _group(events: list[Event], *fields: str) -> list[tuple[tuple[Any, ...], list[Event]]]:
    groups: dict[tuple[Any, ...], list[Event]] = defaultdict(list)
    for event in events:
        groups[tuple(event.get(f) for f in fields)].append(event)
    return sorted(groups.items(), key=lambda kv: repr(kv[0]))


def _network(ctx: _Context, events: list[Event]) -> None:
    p = ctx.p
    for (ip, port, protocol), group in _group(events, "dst_ip", "dst_port", "protocol"):
        times = [group[0]["ts"]]
        for event in group[1:]:
            if event["ts"] - times[-1] >= 1_000_000:  # one burst of sockets is one check-in
                times.append(event["ts"])
        if len(times) < p["beacon_min_connections"] or times[-1] - times[0] < p["beacon_min_span_us"]:
            continue
        intervals = [b - a for a, b in zip(times, times[1:], strict=False)]
        interval, jitter = _spread_permille(intervals)
        near = sum(1 for i in intervals if abs(i - interval) * 10 <= interval * 6)
        if (
            interval < p["beacon_min_interval_us"]
            or jitter > p["beacon_max_jitter_permille"]
            or near * 10 < len(intervals) * 7
        ):
            continue
        size, size_spread = _spread_permille([e["bytes_out"] for e in group])
        score = (
            45
            + 25 * (p["beacon_max_jitter_permille"] - jitter) // p["beacon_max_jitter_permille"]
            + min(15, len(times) - p["beacon_min_connections"])
            + (10 if size_spread <= 100 else 0)
        )
        ctx.add(
            "network",
            "NET_BEACON",
            score,
            [f"ip:{ip}", *_procs(group)],
            group,
            {
                "destination": f"{ip}:{port}/{protocol}",
                "check_ins": len(times),
                "median_interval_ms": interval // 1000,
                "jitter_permille": jitter,
                "median_bytes_out": size,
                "size_spread_permille": size_spread,
            },
            familiar_key=f"dst:{ip}:{port}",
        )
    usual = ctx.baseline["bytes_out_per_bucket"] * WINDOW_BUCKETS if ctx.mature else 0
    limit = max(p["egress_min_bytes"], usual * p["egress_baseline_factor"])
    for (ip,), group in _group(events, "dst_ip"):
        sent, received = sum(e["bytes_out"] for e in group), sum(e["bytes_in"] for e in group)
        if sent > limit and sent > received * 3:
            ctx.add(
                "network",
                "NET_EGRESS_SPIKE",
                60 + min(30, 10 * (sent // limit - 1)),
                [f"ip:{ip}", *_procs(group)],
                group,
                {"destination": ip, "bytes_out": sent, "bytes_in": received, "limit_bytes": limit},
            )


def _tls(ctx: _Context, events: list[Event]) -> None:
    for (ip, port, name), group in _group(events, "dst_ip", "dst_port", "server_name"):
        entities = [f"ip:{ip}", *_procs(group)] + ([f"domain:{registered_domain(name)}"] if name else [])
        private = not ipaddress.ip_address(ip).is_global
        where = {"destination": f"{ip}:{port}", "server_name": name}

        def add(
            code: str,
            score: int,
            hits: list[Event],
            extra: dict[str, Any],
            private: bool = private,
            entities: list[str] = entities,
            where: dict[str, Any] = where,
        ) -> None:
            if hits:
                ctx.add("tls", code, score // 2 if private else score, entities, hits, {**where, **extra})

        def certs(hits: list[Event]) -> dict[str, Any]:
            return {
                "issuers": sorted({e["issuer"] for e in hits if e.get("issuer")})[:5],
                "cert_sha256": sorted({e["cert_sha256"] for e in hits if e.get("cert_sha256")})[:5],
            }

        hits = [e for e in group if e.get("self_signed")]
        add("TLS_SELF_SIGNED", 50, hits, certs(hits))
        hits = [e for e in group if e.get("validation_ok") is False and not e.get("self_signed")]
        add("TLS_VALIDATION_FAILED", 35, hits, certs(hits))
        hits = [e for e in group if e.get("not_after") is not None and e["not_after"] < e["ts"]]
        add("TLS_EXPIRED_CERT", 30, hits, certs(hits))
        hits = [
            e
            for e in group
            if e.get("not_before") is not None and 0 <= e["ts"] - e["not_before"] <= ctx.p["tls_new_cert_us"]
        ]
        add("TLS_NEW_CERT", 20, hits, certs(hits))
        if name is None:
            add("TLS_NO_SNI", 15, group, {})
        hits = [
            e for e in group if e.get("client_fingerprint") and ctx.unseen(f"tlsfp:{e['client_fingerprint']}")
        ]
        add(
            "TLS_NEW_CLIENT_FINGERPRINT",
            25,
            hits,
            {"client_fingerprints": sorted({e["client_fingerprint"] for e in hits})[:5]},
        )


def _dns(ctx: _Context, events: list[Event]) -> None:
    p = ctx.p
    domains: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        domains[registered_domain(event["qname"])].append(event)
    failed: list[str] = []
    for domain, group in sorted(domains.items()):
        entities = [f"domain:{domain}", *_procs(group)]
        subs = sorted({e["qname"][: -len(domain)].rstrip(".") for e in group} - {""})
        joined = "".join(subs).replace(".", "")
        mean_length = len(joined) // len(subs) if subs else 0
        entropy = _entropy_millibits(joined)
        if (
            len(subs) >= p["tunnel_min_subdomains"]
            and mean_length >= p["tunnel_min_label_length"]
            and entropy >= p["tunnel_min_entropy_millibits"]
        ):
            ctx.add(
                "dns",
                "DNS_TUNNEL",
                65 + min(35, len(subs) // 5),
                entities,
                group,
                {
                    "domain": domain,
                    "unique_subdomains": len(subs),
                    "mean_subdomain_length": mean_length,
                    "entropy_millibits": entropy,
                },
                familiar_key=f"domain:{domain}",
            )
        bulk = [e for e in group if e["qtype"] in ("TXT", "NULL")]
        if len(bulk) >= p["txt_min_queries"]:
            ctx.add(
                "dns",
                "DNS_TXT_VOLUME",
                45,
                entities,
                bulk,
                {"domain": domain, "queries": len(bulk)},
                familiar_key=f"domain:{domain}",
            )
        if ctx.unseen(f"domain:{domain}"):
            ctx.add("dns", "DNS_NEW_DOMAIN", 20, entities, group, {"domain": domain})
        if all(e["rcode"] == "NXDOMAIN" for e in group) and len(domain.split(".")[0]) >= 8:
            failed.append(domain)
    if len(failed) >= p["dga_min_domains"]:
        entropy = sum(_entropy_millibits(d.split(".")[0]) for d in failed) // len(failed)
        if entropy >= p["dga_min_entropy_millibits"]:
            group = [e for d in failed for e in domains[d]]
            ctx.add(
                "dns",
                "DNS_DGA",
                70 + min(20, len(failed) - p["dga_min_domains"]),
                [f"domain:{failed[0]}", *_procs(group)],
                group,
                {"failed_domains": len(failed), "mean_entropy_millibits": entropy, "examples": failed[:10]},
            )


def _host(ctx: _Context, events: list[Event]) -> None:
    for event in events:
        parent, child = basename(event.get("parent_image")), basename(event["image"])
        command = event.get("command_line") or ""
        entities = _proc(event)
        where = {
            "image": event["image"],
            "parent_image": event.get("parent_image"),
            "command_line": command[:512],
        }
        key = f"lineage:{parent}>{child}"
        if child in _SHELL:
            for kind, parents, score in (
                ("office", _OFFICE, 75),
                ("server", _SERVER, 65),
                ("browser", _BROWSER, 45),
            ):
                if parent in parents:
                    ctx.add(
                        "host",
                        "HOST_SUSPICIOUS_LINEAGE",
                        score,
                        entities,
                        [event],
                        {**where, "parent_kind": kind},
                        familiar_key=key,
                    )
        if child in ("powershell", "pwsh") and _ENCODED.search(command):
            ctx.add("host", "HOST_ENCODED_COMMAND", 55, entities, [event], where)
        if _CRADLE.search(command):
            ctx.add("host", "HOST_DOWNLOAD_CRADLE", 45, entities, [event], where)
        if event.get("signed") is False and _USER_PATH.search(event["image"]):
            ctx.add("host", "HOST_UNSIGNED_USER_PATH", 35, entities, [event], where)
        if parent and ctx.unseen(key):
            ctx.add("host", "HOST_NEW_LINEAGE", 20, entities, [event], where)


class _Links:
    """Union-find over entities seen together in one event. Hubs (a browser, a CDN address) touch
    everything, so they do not connect unrelated activity."""

    def __init__(self, events: list[Event], params: dict[str, Any]):
        self._parent: dict[str, str] = {}
        pairs: set[tuple[str, str]] = set()
        for event in events:
            proc, others = _proc(event), []
            if event["layer"] in ("network", "tls"):
                others.append(f"ip:{event['dst_ip']}")
            if event["layer"] == "tls" and event.get("server_name"):
                others.append(f"domain:{registered_domain(event['server_name'])}")
            if event["layer"] == "dns":
                others.append(f"domain:{registered_domain(event['qname'])}")
                others += [f"ip:{ip}" for ip in event.get("answers", [])]
            if event["layer"] == "host" and event.get("parent_process_guid"):
                others.append(f"proc:{event['parent_process_guid']}")
            nodes = proc + others
            pairs.update((nodes[0], n) for n in nodes[1:])
            if proc and len(others) > 1:
                pairs.update((others[0], n) for n in others[1:])
        neighbours: dict[str, set[str]] = defaultdict(set)
        for a, b in pairs:
            neighbours[a].add(b)
            neighbours[b].add(a)
        self.hubs = {
            n
            for n, near in neighbours.items()
            if len(near) > params["hub_fanout"]
            or (
                n.startswith("ip:")
                and sum(x.startswith("domain:") for x in near) > params["ip_domain_fanout"]
            )
        }
        for a, b in sorted(pairs):
            if a not in self.hubs and b not in self.hubs:
                self.join(a, b)

    def root(self, node: str) -> str:
        while (up := self._parent.get(node, node)) != node:
            self._parent[node] = self._parent.get(up, up)
            node = up
        return node

    def join(self, a: str, b: str) -> None:
        low, high = sorted((self.root(a), self.root(b)))
        if low != high:
            self._parent[high] = low


def _layer_scores(findings: list[Finding], params: dict[str, Any]) -> dict[str, int]:
    scores = {}
    for layer in LAYERS:
        # One code counts once per layer, however many processes or hosts it fired on.
        best: dict[str, int] = {}
        for f in findings:
            if f["layer"] == layer:
                best[f["code"]] = max(best.get(f["code"], 0), f["score"])
        if best:
            top, *rest = sorted(best.values(), reverse=True)
            scores[layer] = min(100, top + sum(rest) * params["secondary_finding_pct"] // 100)
    return scores


def _combine(scores: dict[str, int], params: dict[str, Any]) -> int:
    remaining = 10_000
    for layer in LAYERS:
        remaining = remaining * (10_000 - params["layer_weight_pct"][layer] * scores.get(layer, 0)) // 10_000
    return (10_000 - remaining) // 100


def _primary(findings: list[Finding], score_order: list[Finding]) -> str:
    for kind in ("ip:", "domain:", "proc:"):
        for finding in score_order:
            for entity in finding["entities"]:
                if entity.startswith(kind):
                    return entity
    return f"rule:{findings[0]['code']}"


def evaluate(events: list[Event], baseline: dict[str, Any], params: dict[str, Any]) -> list[dict[str, Any]]:
    """`events` is one host's window. Returns alert candidates, strongest first."""
    events = sorted(events, key=lambda e: (e["ts"], e["event_id"]))
    ctx = _Context(baseline, params)
    for layer, rule in (("network", _network), ("tls", _tls), ("dns", _dns), ("host", _host)):
        rule(ctx, [e for e in events if e["layer"] == layer])

    links = _Links(events, params)
    for finding in ctx.findings:
        anchors = [e for e in finding["entities"] if e not in links.hubs]
        for other in anchors[1:]:
            links.join(anchors[0], other)
    clusters: dict[str, list[Finding]] = defaultdict(list)
    for finding in ctx.findings:
        anchors = [e for e in finding["entities"] if e not in links.hubs] or finding["entities"]
        clusters[links.root(anchors[0]) if anchors else f"unlinked:{finding['layer']}"].append(finding)

    ranked = []
    for root, findings in clusters.items():
        scores = _layer_scores(findings, params)
        strong = sum(1 for s in scores.values() if s >= params["link_min_layer_score"])
        linked = (
            0
            if root.startswith("unlinked:")
            else min(params["link_bonus_max"], params["link_bonus"] * max(0, strong - 1))
        )
        ranked.append((min(100, _combine(scores, params) + linked), root, scores, linked, findings))
    ranked.sort(key=lambda c: (-c[0], c[1]))

    alerts: list[dict[str, Any]] = []
    used: set[str] = set()  # clusters already explained by a stronger alert lend no further weight
    for own, root, scores, linked, findings in ranked:
        borrowed: dict[str, tuple[int, str]] = {}
        if own >= params["temporal_min_own_score"] and root not in used:
            for _, other_root, other_scores, _, _ in ranked:
                if other_root == root or other_root in used:
                    continue
                for layer, value in other_scores.items():
                    part = value * params["temporal_pct"] // 100
                    if layer not in scores and part > borrowed.get(layer, (0, ""))[0]:
                        borrowed[layer] = (part, other_root)
        temporal = {layer: part for layer, (part, _) in sorted(borrowed.items())}
        total = min(100, _combine({**scores, **temporal}, params) + linked)
        if total < params["alert_threshold"]:
            continue
        used.add(root)
        used.update(other for _, other in borrowed.values())
        context = [
            max((f for f in clusters[other] if f["layer"] == layer), key=lambda f: (f["score"], f["code"]))
            for layer, (_, other) in sorted(borrowed.items())
        ]
        ordered = sorted(findings, key=lambda f: (-f["score"], f["layer"], f["code"], f["entities"]))
        alerts.append(
            {
                "score": total,
                "severity": next(name for name, floor in params["severity"].items() if total >= floor),
                "primary_entity": _primary(ordered, ordered),
                "entities": sorted({e for f in findings for e in f["entities"]})[:100],
                "rule_codes": sorted({f["code"] for f in findings}),
                "score_breakdown": {
                    "linked_layers": scores,
                    "same_window_layers": temporal,
                    "link_bonus": linked,
                },
                "findings": ordered[:50],
                "same_window_findings": context,
                "finding_count": len(findings),
            }
        )
    return alerts
