"""Limits shared by every API replica through the database, plus a local guard for failed logins."""

import threading
import time
from collections import OrderedDict

from .db import Database
from .util import MINUTE_US, now_us


class RateLimited(Exception):
    def __init__(self, scope: str, retry_after: int):
        super().__init__(scope)
        self.scope, self.retry_after = scope, retry_after


def consume(db: Database, tenant_id: str, charges: list[tuple[str, int, int]]) -> None:
    """Charge (subject, cost, limit) entries together: a rejected request costs nothing.

    Sliding-window estimate: last minute's use is weighted by how much of it is still in view.
    """
    now = now_us()
    minute, elapsed = divmod(now, MINUTE_US)
    with db.tenant_tx(tenant_id) as tx:
        for subject, cost, limit in sorted(charges):
            row = tx.one(
                "INSERT INTO rate_counters (tenant_id, subject, minute, used) VALUES (:tenant_id, :s, :m, :c)"
                " ON CONFLICT (tenant_id, subject, minute) DO UPDATE SET used = rate_counters.used + :c RETURNING used",
                s=subject,
                m=minute,
                c=cost,
            )
            previous = tx.one(
                "SELECT used FROM rate_counters WHERE tenant_id = :tenant_id AND subject = :s AND minute = :m",
                s=subject,
                m=minute - 1,
            )
            assert row
            carried = previous["used"] * (MINUTE_US - elapsed) // MINUTE_US if previous else 0
            if row["used"] + carried > limit:
                raise RateLimited(subject.split(":")[0], (MINUTE_US - elapsed) // 1_000_000 + 1)


class FailureGuard:
    """Per-IP count of failed authentications in this process, bounded in memory."""

    def __init__(self, limit: int, max_ips: int = 10_000):
        self._limit, self._max = limit, max_ips
        self._seen: OrderedDict[str, tuple[int, int]] = OrderedDict()
        self._lock = threading.Lock()

    def blocked(self, ip: str) -> bool:
        with self._lock:
            minute, count = self._seen.get(ip, (0, 0))
            return minute == int(time.time() // 60) and count >= self._limit

    def record(self, ip: str) -> None:
        now = int(time.time() // 60)
        with self._lock:
            minute, count = self._seen.pop(ip, (now, 0))
            self._seen[ip] = (now, count + 1 if minute == now else 1)
            if len(self._seen) > self._max:
                self._seen.popitem(last=False)
