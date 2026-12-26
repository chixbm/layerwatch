"""Correlation worker. Run any number of them; the database hands each host to one at a time."""

import json
import logging
import signal
import threading
import time
import uuid

from . import accounts
from .config import Settings
from .correlate import evaluate_window
from .db import Database
from .telemetry import ACCOUNTS, QUEUE_HOSTS, QUEUE_LAG, WINDOW_SECONDS, WINDOWS, log, request_id_var
from .util import DAY_US, HOUR_US, MINUTE_US, US, now_us

logger = logging.getLogger("layerwatch.worker")


class LeaseLost(Exception):
    pass


class Worker:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings
        self.worker_id = uuid.uuid4().hex[:12]
        self.stop = threading.Event()
        self._accounts_next = False

    def run(self) -> None:
        log(logger, "worker started", worker_id=self.worker_id)
        last_beat = last_purge = 0.0
        while not self.stop.is_set():
            try:
                if time.monotonic() - last_beat >= 10 or not last_beat:
                    self.heartbeat()
                    last_beat = time.monotonic()
                if time.monotonic() - last_purge >= 3600 or not last_purge:
                    self.purge()
                    last_purge = time.monotonic()
                if not self.run_once():
                    self.stop.wait(self.settings.worker_poll_seconds)
            except Exception:
                logger.exception("worker loop error")
                self.stop.wait(5)
        log(logger, "worker stopped", worker_id=self.worker_id)

    def heartbeat(self) -> None:
        now = now_us()
        with self.db.system_tx() as tx:
            tx.run(
                "INSERT INTO worker_heartbeats (worker_id, beat_at) VALUES (:w, :now)"
                " ON CONFLICT (worker_id) DO UPDATE SET beat_at = :now",
                w=self.worker_id,
                now=now,
            )
            tx.run("DELETE FROM worker_heartbeats WHERE beat_at < :old", old=now - DAY_US)
            row = tx.one("SELECT COUNT(*) AS n, MIN(due_at) AS due FROM host_queue")
        assert row
        QUEUE_HOSTS.set(row["n"])
        QUEUE_LAG.set(max(0, now - row["due"]) / US if row["due"] is not None else 0)

    def run_once(self) -> bool:
        """Process one due host or account, taking turns. False when nothing is due."""
        self._accounts_next = not self._accounts_next
        first, second = (
            (self._run_account, self._run_host)
            if self._accounts_next
            else (self._run_host, self._run_account)
        )
        return first() or second()

    def _run_account(self) -> bool:
        now, s = now_us(), self.settings
        retry_at = now + s.worker_lease_seconds * US
        with self.db.system_tx() as tx:
            row = tx.one(
                "SELECT q.* FROM account_queue q JOIN tenants t ON t.tenant_id = q.tenant_id WHERE q.due_at <= :now"
                " AND q.attempts < :max ORDER BY t.last_claimed_at, q.due_at, q.account_id LIMIT 1"
                + (" FOR UPDATE OF q SKIP LOCKED" if tx.is_pg else ""),
                now=now,
                max=s.worker_max_attempts,
            )
            if not row:
                return False
            tenant_id, account_id, request_id = row["tenant_id"], row["account_id"], row["request_id"]
            # Moving due_at is the lease: a crash retries later, and new data moves it again.
            tx.run(
                "UPDATE account_queue SET due_at = :d, attempts = attempts + 1 WHERE tenant_id = :t AND account_id = :a",
                d=retry_at,
                t=tenant_id,
                a=account_id,
            )
            tx.run("UPDATE tenants SET last_claimed_at = :now WHERE tenant_id = :t", now=now, t=tenant_id)
        request_id_var.set(request_id)
        held = "SELECT 1 AS x FROM account_queue WHERE tenant_id = :tenant_id AND account_id = :a AND due_at = :d"
        try:
            with self.db.tenant_tx(tenant_id) as tx:
                if not tx.one(held + (" FOR UPDATE" if tx.is_pg else ""), a=account_id, d=retry_at):
                    return True  # newer data re-queued it
                linked = accounts.evaluate_account(
                    tx, account_id, request_id, s.account_rule_set_version, self.worker_id
                )
                state = tx.one(
                    "SELECT linked FROM accounts WHERE tenant_id = :tenant_id AND account_id = :a",
                    a=account_id,
                )
            # Whoever is evaluated second sees the link, so it wakes the other side. In its own
            # transaction, holding no other row, so two linked accounts cannot deadlock.
            new = sorted(set(linked) - set(json.loads(state["linked"]) if state else []))
            if new:
                with self.db.tenant_tx(tenant_id) as tx:
                    accounts.enqueue(tx, new, request_id, now_us())
            with self.db.tenant_tx(tenant_id) as tx:
                if tx.run(
                    "DELETE FROM account_queue WHERE tenant_id = :tenant_id AND account_id = :a AND due_at = :d",
                    a=account_id,
                    d=retry_at,
                ):
                    tx.run(
                        "UPDATE accounts SET linked = :l WHERE tenant_id = :tenant_id AND account_id = :a",
                        l=json.dumps(linked),
                        a=account_id,
                    )
        except Exception:
            ACCOUNTS.labels("failed").inc()
            logger.exception("account evaluation failed", extra={"fields": {"tenant_id": tenant_id}})
            return True
        ACCOUNTS.labels("ok").inc()
        return True

    def _run_host(self) -> bool:
        claimed = self._claim()
        if not claimed:
            return False
        tenant_id, host_id = claimed
        deadline = time.monotonic() + self.settings.worker_lease_seconds / 2
        try:
            while not self.stop.is_set() and time.monotonic() < deadline and self._step(tenant_id, host_id):
                pass
            self._release(tenant_id, host_id)
        except LeaseLost:
            log(logger, "lease lost", logging.WARNING, tenant_id=tenant_id, host_id=host_id)
        return True

    def _claim(self) -> tuple[str, str] | None:
        now = now_us()
        with self.db.system_tx() as tx:
            # Least recently served tenant first, so one busy tenant cannot starve the others.
            row = tx.one(
                "SELECT q.tenant_id, q.host_id FROM host_queue q JOIN tenants t ON t.tenant_id = q.tenant_id"
                " WHERE q.due_at <= :now AND q.lease_until < :now ORDER BY t.last_claimed_at, q.due_at, q.host_id"
                " LIMIT 1" + (" FOR UPDATE OF q SKIP LOCKED" if tx.is_pg else ""),
                now=now,
            )
            if not row:
                return None
            tx.run(
                "UPDATE host_queue SET lease_owner = :w, lease_until = :until WHERE tenant_id = :t AND host_id = :h",
                w=self.worker_id,
                until=now + self.settings.worker_lease_seconds * US,
                t=row["tenant_id"],
                h=row["host_id"],
            )
            tx.run(
                "UPDATE tenants SET last_claimed_at = :now WHERE tenant_id = :t", now=now, t=row["tenant_id"]
            )
        return row["tenant_id"], row["host_id"]

    def _step(self, tenant_id: str, host_id: str) -> bool:
        """Evaluate the host's oldest due window in one transaction."""
        bucket: int | None = None
        started = time.perf_counter()
        try:
            with self.db.tenant_tx(tenant_id) as tx:
                # Holding this row blocks ingest from re-queueing the host until we commit, so a record
                # arriving meanwhile always re-opens the window rather than being missed.
                held = tx.one(
                    "SELECT lease_owner FROM host_queue WHERE tenant_id = :tenant_id AND host_id = :h"
                    + (" FOR UPDATE" if tx.is_pg else ""),
                    h=host_id,
                )
                if not held or held["lease_owner"] != self.worker_id:
                    raise LeaseLost
                row = tx.one(
                    "SELECT bucket_start, request_id FROM host_buckets WHERE tenant_id = :tenant_id AND host_id = :h"
                    " AND state = 'pending' AND due_at <= :now ORDER BY bucket_start LIMIT 1",
                    h=host_id,
                    now=now_us(),
                )
                if not row:
                    return False
                bucket = row["bucket_start"]
                request_id_var.set(row["request_id"])
                decision_hash = evaluate_window(
                    tx,
                    host_id,
                    row["bucket_start"],
                    row["request_id"],
                    self.settings.rule_set_version,
                    self.worker_id,
                )
        except LeaseLost:
            raise
        except Exception as exc:
            if bucket is None:
                raise
            logger.exception(
                "window evaluation failed", extra={"fields": {"tenant_id": tenant_id, "host_id": host_id}}
            )
            self._fail(tenant_id, host_id, bucket, type(exc).__name__)
            return True
        finally:
            WINDOW_SECONDS.observe(time.perf_counter() - started)
        WINDOWS.labels("ok").inc()
        log(
            logger,
            "window evaluated",
            tenant_id=tenant_id,
            host_id=host_id,
            bucket=bucket,
            decision_hash=decision_hash,
        )
        return True

    def _fail(self, tenant_id: str, host_id: str, bucket: int, error: str) -> None:
        with self.db.tenant_tx(tenant_id) as tx:
            row = tx.one(
                "UPDATE host_buckets SET attempts = attempts + 1, last_error = :error WHERE tenant_id = :tenant_id"
                " AND host_id = :h AND bucket_start = :b RETURNING attempts",
                error=error,
                h=host_id,
                b=bucket,
            )
            attempts = row["attempts"] if row else 0
            dead = attempts >= self.settings.worker_max_attempts
            tx.run(
                "UPDATE host_buckets SET state = :state, due_at = :due WHERE tenant_id = :tenant_id AND host_id = :h"
                " AND bucket_start = :b",
                state="failed" if dead else "pending",
                due=now_us() + 5 * US * 2**attempts,
                h=host_id,
                b=bucket,
            )
        WINDOWS.labels("failed" if dead else "retry").inc()

    def _release(self, tenant_id: str, host_id: str) -> None:
        with self.db.tenant_tx(tenant_id) as tx:
            held = tx.one(
                "SELECT lease_owner FROM host_queue WHERE tenant_id = :tenant_id AND host_id = :h"
                + (" FOR UPDATE" if tx.is_pg else ""),
                h=host_id,
            )
            if not held or held["lease_owner"] != self.worker_id:
                raise LeaseLost
            row = tx.one(
                "SELECT MIN(due_at) AS due FROM host_buckets WHERE tenant_id = :tenant_id AND host_id = :h"
                " AND state = 'pending'",
                h=host_id,
            )
            if row and row["due"] is not None:
                tx.run(
                    "UPDATE host_queue SET lease_owner = NULL, lease_until = 0, due_at = :due"
                    " WHERE tenant_id = :tenant_id AND host_id = :h",
                    due=row["due"],
                    h=host_id,
                )
            else:
                tx.run("DELETE FROM host_queue WHERE tenant_id = :tenant_id AND host_id = :h", h=host_id)

    def purge(self) -> None:
        """Retention. Audit entries are never deleted, and events behind a kept alert stay replayable."""
        with self.db.system_tx() as tx:
            tenants = tx.all("SELECT tenant_id, retention_days FROM tenants")
        now, s = now_us(), self.settings
        for tenant in tenants:
            old = now - (tenant["retention_days"] or s.retention_days) * DAY_US
            alert_old = now - s.alert_retention_days * DAY_US
            statements = [
                ("DELETE FROM alerts WHERE tenant_id = :tenant_id AND created_at < :t", alert_old),
                (
                    "DELETE FROM decision_inputs WHERE tenant_id = :tenant_id AND NOT EXISTS (SELECT 1 FROM alerts a"
                    " WHERE a.tenant_id = :tenant_id AND a.input_hash = decision_inputs.input_hash) AND created_at < :t",
                    now,
                ),
                (
                    "DELETE FROM events WHERE tenant_id = :tenant_id AND ts < :t AND NOT EXISTS (SELECT 1 FROM"
                    " decision_inputs d WHERE d.tenant_id = :tenant_id AND d.host_id = events.host_id"
                    " AND events.ts >= d.window_start AND events.ts < d.window_end)",
                    old,
                ),
                ("DELETE FROM dead_letters WHERE tenant_id = :tenant_id AND created_at < :t", old),
                (
                    "DELETE FROM host_buckets WHERE tenant_id = :tenant_id AND state <> 'pending' AND bucket_start < :t",
                    min(old, now - 9 * DAY_US),
                ),
                ("DELETE FROM account_events WHERE tenant_id = :tenant_id AND ts < :t", old),
                ("DELETE FROM account_cases WHERE tenant_id = :tenant_id AND created_at < :t", alert_old),
                (
                    "DELETE FROM account_links WHERE tenant_id = :tenant_id AND last_seen < :t",
                    now - s.account_link_retention_days * DAY_US,
                ),
                (
                    "DELETE FROM accounts WHERE tenant_id = :tenant_id AND evaluated_at < :t",
                    now - s.account_link_retention_days * DAY_US,
                ),
                (
                    "DELETE FROM idempotency_keys WHERE tenant_id = :tenant_id AND created_at < :t",
                    now - s.idempotency_ttl_hours * HOUR_US,
                ),
                (
                    "DELETE FROM rate_counters WHERE tenant_id = :tenant_id AND minute < :t",
                    now // MINUTE_US - 5,
                ),
            ]
            for sql, cutoff in statements:
                with self.db.tenant_tx(tenant["tenant_id"]) as tx:
                    tx.run(sql, t=cutoff)

    def install_signals(self) -> None:
        for name in ("SIGTERM", "SIGINT"):
            signal.signal(getattr(signal, name), lambda *_: self.stop.set())
