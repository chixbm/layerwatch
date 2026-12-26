import json
import re
import sys
from importlib import resources

import pytest
from fastapi.testclient import TestClient
from test_accounts import duplicate_pair

from layerwatch import signing
from layerwatch.api.app import create_app
from layerwatch.quickstart import SetupProblem, prepare


def scopes(settings, db, key):
    reply = TestClient(create_app(settings, db)).get("/v1/me", headers={"Authorization": f"Bearer {key}"})
    return reply.json()["scopes"] if reply.status_code == 200 else reply.status_code


def test_first_start_restart_and_new_key(tmp_path):
    settings, db, key = prepare(tmp_path)
    assert scopes(settings, db, key) == ["admin", "ingest", "read"]
    assert key not in (tmp_path / "secrets.json").read_text()
    assert len(settings.key_pepper) == 64 and signing.Signer(settings.signing_key)
    db.dispose()
    settings, db, again = prepare(tmp_path)
    assert again is None and scopes(settings, db, key) == ["admin", "ingest", "read"]
    db.dispose()
    settings, db, extra = prepare(tmp_path, new_key=True)
    assert extra != key and scopes(settings, db, extra) and scopes(settings, db, key)
    db.dispose()
    if sys.platform != "win32":
        assert (tmp_path / "secrets.json").stat().st_mode & 0o077 == 0


def test_lost_secrets_are_reported_not_replaced(tmp_path):
    prepare(tmp_path)[1].dispose()
    (tmp_path / "secrets.json").unlink()
    with pytest.raises(SetupProblem, match="backup"):
        prepare(tmp_path)
    assert not (tmp_path / "secrets.json").exists()


def test_dashboard_is_served_locked_down(service):
    for path, kind in (("/", "text/html"), ("/ui/app.js", "text/javascript"), ("/ui/style.css", "text/css")):
        reply = service.client.get(path)
        assert reply.status_code == 200 and reply.headers["content-type"].startswith(kind)
        policy = reply.headers.get_list("content-security-policy")
        assert len(policy) == 1 and "script-src 'self'" in policy[0] and "unsafe" not in policy[0]
    page = service.client.get("/").text
    assert not re.search(r"<script(?![^>]*src=)|\son\w+=|style=|https?://", page)
    script = service.client.get("/ui/app.js").text
    assert not re.search(
        r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|localStorage", script
    )
    assert (
        service.client.get("/healthz")
        .headers["content-security-policy"]
        .startswith("default-src 'none'; frame")
    )


def test_dashboard_explains_every_rule():
    source = resources.files("layerwatch.detection")
    engine = source.joinpath("engine_v1.py").read_text() + source.joinpath("accounts_v1.py").read_text()
    known = set(re.findall(r'"((?:NET|TLS|DNS|HOST|ACCT)_[A-Z_]+)"', engine))
    script = resources.files("layerwatch.ui").joinpath("app.js").read_text("utf-8")
    assert len(known) >= 28
    assert {code for code in known if f"{code}:" not in script} == set()


def test_me_accuracy_and_cases_in_signed_export(service):
    t = service.tenant("Acme")
    assert t.call("GET", "/v1/me", "ingest").json()["scopes"] == ["ingest"]
    assert t.call("GET", "/v1/me").json()["organisation"] == "Acme"
    case = duplicate_pair(t)
    body = {"decision": "confirmed", "note": "same person, admitted it"}
    t.call("POST", f"/v1/account-cases/{case['case_id']}/review", "admin", json=body)
    state = t.call("GET", "/v1/pipeline").json()
    assert (
        state["reviews_medium_and_above"] == {"confirmed": 1, "dismissed": 0}
        and state["accounts_evaluated"] == 2
    )
    period = {"start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}
    document = json.loads(t.call("POST", "/v1/exports", json=period).text)
    assert document["bundle"]["account_case_count"] == 2
    key = t.call("GET", "/v1/signing-key").json()["public_key"]
    assert signing.verify_bundle(document, key)
    document["bundle"]["account_cases"][0]["severity"] = "low"
    assert not signing.verify_bundle(document, key)
    assert service.tenant().call("POST", "/v1/exports", json=period).json()["bundle"]["account_cases"] == []
