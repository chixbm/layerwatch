import copy
import json
import subprocess
import sys

import pytest
from scenarios import intrusion, start_time

from layerwatch import audit, signing
from layerwatch.util import digest

RANGE = {"start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}


def test_every_action_is_logged_and_the_chain_verifies(service):
    t = service.tenant()
    t.send(intrusion(start_time()))
    service.drain()
    alert = t.alerts()[0]
    t.call("POST", f"/v1/alerts/{alert['alert_id']}/replay")
    entries = t.call("GET", "/v1/audit?limit=200", "admin").json()["items"]
    actions = {e["action"] for e in entries}
    assert {"tenant.create", "telemetry.ingest", "alerts.write", "alerts.list", "alerts.replay"} <= actions
    ingest = next(e for e in entries if e["action"] == "telemetry.ingest")
    assert (
        ingest["record_count"] == 42
        and ingest["endpoint"] == "POST /v1/ingest"
        and ingest["ip"] == "testclient"
    )
    assert (
        next(e for e in entries if e["action"] == "alerts.replay")["decision_hash"] == alert["decision_hash"]
    )
    previous = audit.GENESIS  # what a client can do with only the API's output
    for entry in entries:
        body = {k: v for k, v in entry.items() if k not in ("entry_hash", "time")}
        assert body["prev_hash"] == previous and digest(body) == entry["entry_hash"]
        previous = entry["entry_hash"]
    assert t.call("GET", "/v1/audit/verify", "admin").json()["valid"]


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_log SET actor = 'x' WHERE tenant_id = :tenant_id",
        "DELETE FROM audit_log WHERE tenant_id = :tenant_id",
    ],
)
def test_audit_log_cannot_be_changed(service, sql):
    t = service.tenant()
    with (
        pytest.raises(Exception, match="append-only|permission denied"),
        service.db.tenant_tx(t.tenant_id) as tx,
    ):
        tx.run(sql)


def test_tampering_by_someone_with_database_control_is_detected(service):
    if not service.db.is_sqlite:
        pytest.skip("needs to drop the trigger, which the PostgreSQL app role cannot")
    t = service.tenant()
    for _ in range(3):
        t.alerts()
    trigger = "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
    with service.db.engine.begin() as conn:
        conn.exec_driver_sql("DROP TRIGGER audit_log_no_update")
        conn.exec_driver_sql(
            "UPDATE audit_log SET ip = '6.6.6.6' WHERE tenant_id = ? AND seq = 2", (t.tenant_id,)
        )
        conn.exec_driver_sql(trigger)
    result = t.call("GET", "/v1/audit/verify", "admin").json()
    assert not result["valid"] and result["first_bad_seq"] == 2


def test_export_signature(service, tmp_path):
    t = service.tenant()
    t.send(intrusion(start_time()))
    service.drain()
    document = t.call("POST", "/v1/exports", json=RANGE).json()
    key = t.call("GET", "/v1/signing-key").json()["public_key"]
    assert document["bundle"]["alert_count"] == len(t.alerts()) > 0
    assert signing.verify_bundle(document, key)
    changed = copy.deepcopy(document)
    changed["bundle"]["alerts"][0]["severity"] = "low"
    assert not signing.verify_bundle(changed, key)
    path = tmp_path / "export.json"
    for doc, code in ((document, 0), (changed, 1)):
        path.write_text(json.dumps(doc))
        assert (
            subprocess.run(
                [sys.executable, "-m", "layerwatch", "verify-bundle", str(path), "--public-key", key],
                env={**__import__("os").environ, "PYTHONPATH": "src"},
            ).returncode
            == code
        )


def test_unsigned_when_not_configured(make_service):
    t = make_service(signing_key="").tenant()
    assert t.call("POST", "/v1/exports", json=RANGE).json()["signature"] is None
    assert t.call("GET", "/v1/signing-key").status_code == 404
