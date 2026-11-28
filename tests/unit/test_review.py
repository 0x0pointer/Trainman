"""The review of a sealed run: links, the page, drill-down, the draft, sign-off, export."""
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from trainman.control.app import create_app
from trainman.report.manifest import verify_bundle
from trainman.review.links import ReviewLinks

from .test_control import PASS, approve, attach, env, sealed  # noqa: F401 - env is a fixture

RUN = "run-aaaa1111"


@pytest.fixture
def client(env):
    svc, seal = sealed(env)
    return svc, TestClient(create_app(svc, run_background=False))


def bearer(svc):
    return {"Authorization": f"Bearer {svc.auth.token}"}


def link(svc, c, run_id=RUN):
    r = c.post(f"/v1/runs/{run_id}/review-link", headers=bearer(svc), json={"ttl": 600})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["url"].startswith("http://127.0.0.1:8765/review/") and "#t=" in body["path"]
    return {"Authorization": "Review " + body["path"].split("#t=", 1)[1]}


def test_links_are_per_run_and_expire(tmp_path):
    now = [1000.0]
    links = ReviewLinks(tmp_path / "links.json", clock=lambda: now[0])
    token, expires = links.mint("run-a", 60)
    assert links.check(token, "run-a") and not links.check(token, "run-b") and not links.check("x" * 43, "run-a")
    assert token not in (tmp_path / "links.json").read_text()          # only a hash is stored
    assert oct((tmp_path / "links.json").stat().st_mode & 0o777) == "0o600"
    now[0] = expires + 1
    assert not links.check(token, "run-a")


def test_a_link_needs_the_service_token_and_a_sealed_run(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    c = TestClient(create_app(svc, run_background=False))
    assert c.post(f"/v1/runs/{RUN}/review-link").status_code == 401
    r = c.post(f"/v1/runs/{RUN}/review-link", headers=bearer(svc))
    assert r.status_code == 409 and "not sealed" in r.json()["error"]


def test_the_page_is_static_and_locked_down(client):
    svc, c = client
    page = c.get(f"/review/{RUN}")
    assert page.status_code == 200 and "Trainman review" in page.text and RUN not in page.text
    csp = page.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert page.headers["referrer-policy"] == "no-referrer"
    assert c.get("/review-assets/review.js").headers["content-type"].startswith("text/javascript")
    # The mark (header and favicon) comes from the page's own origin, as its CSP allows.
    logo = c.get("/review-assets/logo.svg")
    assert logo.headers["content-type"].startswith("image/svg+xml") and "<script" not in logo.text
    assert 'href="/review-assets/logo.svg"' in page.text
    assert c.get("/review-assets/../service.py").status_code == 404
    assert c.get("/review/..%2Fsecrets").status_code == 404


def test_data_needs_a_link_for_this_run(client, env):
    svc, c = client
    assert c.get(f"/v1/review/{RUN}/data").status_code == 401
    other = {"Authorization": "Review " + ReviewLinks(svc.state / "secrets" / "review-links.json").mint("run-bbbb2222")[0]}
    assert c.get(f"/v1/review/{RUN}/data", headers=other).status_code == 401
    d = c.get(f"/v1/review/{RUN}/data", headers=link(svc, c)).json()
    assert d["verification"]["status"] == "verified" and d["signoff"] is None
    flag_seqs = {f["seq"] for f in d["report"]["flags"]}
    assert flag_seqs and flag_seqs == {r["seq"] for r in d["flag_records"]}
    assert d["sources"]["172.30.10.5"]["name"] == "smith-nmap-1"


def test_records_drill_down(client):
    svc, c = client
    h = link(svc, c)
    trips = c.get(f"/v1/review/{RUN}/records?type=trip", headers=h).json()
    assert trips["total"] == 1 and trips["records"][0]["type"] == "trip"
    some = c.get(f"/v1/review/{RUN}/records?seq=0,1,2", headers=h).json()
    assert [r["seq"] for r in some["records"]] == [0, 1, 2]
    assert c.get(f"/v1/review/{RUN}/records?seq=a,b", headers=h).status_code == 400


def test_the_draft_keeps_decisions_and_checks_them(client):
    svc, c = client
    h = link(svc, c)
    flags = c.get(f"/v1/review/{RUN}/data", headers=h).json()["report"]["flags"]
    fid = flags[0]["id"]
    r = c.put(f"/v1/review/{RUN}/draft", headers=h, json={"reviewer": "glenn", "decisions": [
        {"flag_id": fid, "decision": "accept", "note": "expected"}]})
    assert r.status_code == 200 and r.json()["decisions"][fid] == {"decision": "accept", "note": "expected"}
    assert c.get(f"/v1/review/{RUN}/data", headers=h).json()["draft"]["reviewer"] == "glenn"
    bad = c.put(f"/v1/review/{RUN}/draft", headers=h, json={"decisions": [{"flag_id": "f-999999", "decision": "accept"}]})
    assert bad.status_code == 400
    bad = c.put(f"/v1/review/{RUN}/draft", headers=h, json={"decisions": [{"flag_id": fid, "decision": "ignore"}]})
    assert bad.status_code == 400
    cleared = c.put(f"/v1/review/{RUN}/draft", headers=h, json={"decisions": [{"flag_id": fid, "decision": None, "note": ""}]})
    assert fid not in cleared.json()["decisions"]


def test_signoff_from_the_page_needs_the_passphrase_and_is_final(client):
    svc, c = client
    h = link(svc, c)
    flags = c.get(f"/v1/review/{RUN}/data", headers=h).json()["report"]["flags"]
    body = {"reviewer": "glenn", "verdict": "incident_suspected", "comment": "trip on an unknown host",
            "decisions": [{"flag_id": f["id"], "decision": "escalate", "note": "x"} for f in flags]}
    assert c.post(f"/v1/review/{RUN}/signoff", headers=h, json={**body, "passphrase": "wrong passphrase!"}).status_code == 403
    ok = c.post(f"/v1/review/{RUN}/signoff", headers=h, json={**body, "passphrase": PASS})
    assert ok.status_code == 200 and ok.json()["verdict"] == "incident_suspected"
    again = c.post(f"/v1/review/{RUN}/signoff", headers=h, json={**body, "passphrase": PASS})
    assert again.status_code == 409 and "final" in again.json()["error"]
    assert c.put(f"/v1/review/{RUN}/draft", headers=h, json={"decisions": []}).status_code == 409
    d = c.get(f"/v1/review/{RUN}/data", headers=h).json()
    assert d["signoff"]["reviewer"] == "glenn" and d["verification"]["signoff"] == "verified"


def test_the_bundle_verifies_offline(client, tmp_path):
    svc, c = client
    h = link(svc, c)
    for records in (False, True):
        r = c.get(f"/v1/review/{RUN}/bundle?records={str(records).lower()}", headers=h)
        assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        z = zipfile.ZipFile(io.BytesIO(r.content))
        names = set(z.namelist())
        assert {"report.html", "report.json", "manifest.json", "trainman-install.pub", "README.txt"} <= names
        assert ("records.jsonl" in names) is records
        out = tmp_path / f"b{int(records)}"
        z.extractall(out)
        result = verify_bundle(out, (out / "trainman-install.pub").read_bytes(),
                               records=out / "records.jsonl" if records else None)
        assert result.status == "verified", result.problems


def test_the_cli_mints_a_link(env, capsys):
    from trainman.cli import main
    svc, seal = sealed(env)
    assert main(["--state", str(svc.state), "review-link", RUN, "--ttl", "120"]) == 0
    url = capsys.readouterr().out.strip()
    token = url.split("#t=", 1)[1]
    # The CLI uses the real clock, as the control daemon does in production.
    assert url.startswith(f"http://127.0.0.1:8765/review/{RUN}#t=")
    assert ReviewLinks(svc.state / "secrets" / "review-links.json").check(token, RUN)
    assert main(["--state", str(svc.state), "review-link", "run-nope"]) == 1
